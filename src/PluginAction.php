<?php
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

final class PluginAction
{
    public static function run(array $plan, string $archive): string
    {
        $job = $plan['job_id'] ?? null;
        $expires = $plan['expires'] ?? null;
        $action = $plan['action'] ?? '';
        if (!is_string($job) || !wp_is_uuid($job, 4) || !is_int($expires) || $expires <= time() || $expires > time()+600
            || !in_array($action, ['install','upload','activate','deactivate','delete'], true)
            || !is_string($plan['version'] ?? null) || $plan['version'] === '') {
            return 'invalid';
        }
        require_once ABSPATH.'wp-admin/includes/file.php';
        require_once ABSPATH.'wp-admin/includes/plugin.php';
        require_once ABSPATH.'wp-admin/includes/update.php';
        require_once ABSPATH.'wp-admin/includes/class-wp-upgrader.php';
        $lock = 'site_connector_v2_maintenance';
        if (!\WP_Upgrader::create_lock($lock, 300)) {
            return 'busy';
        }
        try {
            if (!add_option('site_connector_v2_update_'.$job, 1, '', false)) {
                return 'duplicate';
            }
            wp_schedule_single_event(time()+1200, 'site_connector_v2_expire_update', [$job]);
            if ((get_option('site_connector_v2_scan', [])['status'] ?? '') === 'running' || wp_is_recovery_mode()) {
                return 'busy';
            }
            wp_clean_plugins_cache(false);
            if (in_array($action, ['install','upload','delete'], true)
                && (!wp_is_file_mod_allowed('plugin') || get_filesystem_method([], WP_PLUGIN_DIR) !== 'direct' || !WP_Filesystem())) {
                return 'blocked';
            }
            if ($action === 'install' || $action === 'upload') {
                return self::install($plan, $archive);
            }

            $file = $plan['plugin_file'] ?? null;
            if (!is_string($file) || validate_file($file) !== 0 || $file === Release::FILE
                || str_starts_with(strtolower($file), 'site-connector/')
                || (get_plugins()[$file]['Version'] ?? null) !== $plan['version']
                || wp_normalize_path((string) realpath(WP_PLUGIN_DIR.'/'.$file)) !== wp_normalize_path(realpath(WP_PLUGIN_DIR)).'/'.$file
                || is_plugin_active($file) !== ($action === 'deactivate')) {
                return 'changed';
            }
            if ($action === 'activate') {
                if (is_wp_error(validate_plugin_requirements($file))) {
                    return 'blocked';
                }
                $result = activate_plugin($file);
                return !is_wp_error($result) && is_plugin_active($file) ? 'applied' : 'failed';
            }
            if (class_exists('\WP_Plugin_Dependencies')) {
                \WP_Plugin_Dependencies::initialize();
                if (\WP_Plugin_Dependencies::has_active_dependents($file)) {
                    return 'blocked';
                }
            }
            if ($action === 'deactivate') {
                deactivate_plugins($file);
                return !is_plugin_active($file) ? 'applied' : 'failed';
            }
            // Core removes the whole plugin directory. Never delete a shared directory.
            if (dirname($file) !== '.') {
                foreach (array_keys(get_plugins()) as $other) {
                    if ($other !== $file && dirname($other) === dirname($file)) {
                        return 'blocked';
                    }
                }
            }
            if (is_plugin_active($file)) {
                return 'changed';
            }
            $result = delete_plugins([$file]);
            wp_update_plugins();
            return $result === true && !file_exists(WP_PLUGIN_DIR.'/'.$file) ? 'applied' : 'failed';
        } catch (\Throwable) {
            return 'failed';
        } finally {
            \WP_Upgrader::release_lock($lock);
        }
    }

    private static function install(array $plan, string $archive): string
    {
        $slug = $plan['slug'] ?? '';
        if (!is_string($slug) || !preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,149}$/D', $slug)
            || strtolower($slug) === 'site-connector' || !class_exists('\ZipArchive')) {
            return 'blocked';
        }
        $dir = WP_PLUGIN_DIR.'/'.$slug;
        if (file_exists($dir) || is_link($dir) || file_exists($dir.'.php')) {
            return 'changed';
        }
        if ($plan['action'] === 'upload') {
            if (!$archive || strlen($archive) > 9*1024*1024 || hash('sha256', $archive) !== ($plan['sha256'] ?? null)) {
                return 'invalid';
            }
            $path = wp_tempnam('plugin.zip');
        } else {
            require_once ABSPATH.'wp-admin/includes/plugin-install.php';
            $info = plugins_api('plugin_information', ['slug'=>$slug,'fields'=>['sections'=>false]]);
            if (is_wp_error($info) || ($info->slug ?? null) !== $slug || ($info->version ?? null) !== $plan['version']
                || !str_starts_with($info->download_link ?? '', 'https://downloads.wordpress.org/plugin/'.$slug.'.')) {
                return 'changed';
            }
            $path = download_url($info->download_link, 20);
        }
        if (!$path || is_wp_error($path)) {
            return 'failed';
        }
        try {
            if ($plan['action'] === 'upload' && file_put_contents($path, $archive) !== strlen($archive)) {
                return 'failed';
            }
            $file = self::inspect($path, $slug, $plan['version']);
            if (!$file || ($plan['action'] === 'upload' && $file !== ($plan['plugin_file'] ?? null))
                || file_exists($dir) || is_link($dir) || time() >= $plan['expires'] || is_plugin_active($file)) {
                return 'blocked';
            }
            $upgrader = new \Plugin_Upgrader(new \Automatic_Upgrader_Skin());
            $result = $upgrader->install($path, ['overwrite_package'=>false]);
            wp_clean_plugins_cache(false);
            wp_update_plugins();
            return $result === true && (get_plugins()[$file]['Version'] ?? null) === $plan['version']
                && !is_plugin_active($file) ? 'applied' : 'failed';
        } finally {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    private static function inspect(string $path, string $slug, string $version): ?string
    {
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true || $zip->numFiles > 10000) {
            return null;
        }
        $total = 0;
        $main = null;
        $seen = [];
        for ($i=0; $i<$zip->numFiles; ++$i) {
            $entry = $zip->statIndex($i);
            $name = $entry['name'];
            $total += $entry['size'];
            if (!str_starts_with($name, $slug.'/') || strpbrk($name, "\\:\0") !== false
                || preg_match('~(?:^|/)\.{1,2}(?:/|$)|//~', $name) || $total > 150*1024*1024
                || isset($seen[strtolower($name)]) || !$zip->getExternalAttributesIndex($i, $os, $attrs)
                || (($attrs >> 16) & 0170000) === 0120000) {
                return null;
            }
            $seen[strtolower($name)] = true;
            if (dirname($name) === $slug && str_ends_with($name, '.php')) {
                $header = str_replace("\r", "\n", (string)$zip->getFromIndex($i, 8192));
                if (preg_match('~^[ \t/*#@]*Plugin Name:\s*\S~mi', $header)) {
                    if ($main || !preg_match('~^[ \t/*#@]*Version:[ \t]*([^\s*]+)~mi', $header, $m) || $m[1] !== $version) {
                        return null;
                    }
                    $main = $name;
                }
            }
        }
        return $main;
    }
}
