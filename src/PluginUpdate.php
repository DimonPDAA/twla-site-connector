<?php
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

final class PluginUpdate
{
    public static function run(array $data): string
    {
        $file = $data['plugin_file'] ?? null;
        $id = $data['job_id'] ?? null;
        $expires = $data['expires'] ?? null;
        if (!is_string($id) || !wp_is_uuid($id, 4) || !is_int($expires) || $expires <= time() || $expires > time()+600
            || !is_string($file) || validate_file($file) !== 0 || $file === Release::FILE
            || !is_string($data['from'] ?? null) || $data['from'] === '' || !is_string($data['to'] ?? null)
            || !version_compare($data['to'], $data['from'], '>') || !is_bool($data['active'] ?? null)) {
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
            $key = 'site_connector_v2_update_'.$id;
            if (!add_option($key, 1, '', false)) {
                return 'duplicate';
            }
            wp_schedule_single_event(time()+1200, 'site_connector_v2_expire_update', [$id]);
            if ((get_option('site_connector_v2_scan', [])['status'] ?? '') === 'running') {
                return 'busy';
            }
            if (wp_is_recovery_mode() || !wp_is_file_mod_allowed('plugin') || get_filesystem_method([], WP_PLUGIN_DIR) !== 'direct' || !WP_Filesystem()) {
                return 'blocked';
            }
            wp_clean_plugins_cache();
            $installed = get_plugins();
            if (($installed[$file]['Version'] ?? null) !== $data['from'] || is_plugin_active($file) !== $data['active']
                || wp_normalize_path((string) realpath(WP_PLUGIN_DIR.'/'.$file)) !== wp_normalize_path((string) realpath(WP_PLUGIN_DIR)).'/'.$file) {
                return 'changed';
            }
            wp_update_plugins();
            $offer = get_site_transient('update_plugins')->response[$file] ?? null;
            if (($offer->new_version ?? null) !== $data['to'] || ($offer->plugin ?? $file) !== $file || time() >= $expires) {
                return 'changed';
            }
            if (!str_starts_with($offer->package ?? '', 'https://')
                || !is_php_version_compatible($offer->requires_php ?? '')
                || !is_wp_version_compatible($offer->requires ?? '')) {
                return 'blocked';
            }
            // Recheck after contacting the update provider. A local admin may have changed the site.
            wp_clean_plugins_cache(false);
            if ((get_plugins()[$file]['Version'] ?? null) !== $data['from'] || is_plugin_active($file) !== $data['active']) {
                return 'changed';
            }
            // Pin the exact offer across the upgrader's second transient read.
            $pin = static function ($updates) use ($file, $offer) {
                if (is_object($updates)) {
                    $updates->response[$file] = $offer;
                }
                return $updates;
            };
            add_filter('site_transient_update_plugins', $pin, PHP_INT_MAX);
            // WordPress skips deactivation during background upgrades.
            $background = static fn () => true;
            add_filter('wp_doing_cron', $background);
            try {
                $ok = (new \Plugin_Upgrader(new \Automatic_Upgrader_Skin()))->upgrade($file);
            } finally {
                remove_filter('wp_doing_cron', $background);
                remove_filter('site_transient_update_plugins', $pin, PHP_INT_MAX);
                wp_clean_plugins_cache();
            }
            // Repopulate offers for the other plugins before Hub reads inventory.
            wp_update_plugins();
            return $ok === true && (get_plugins()[$file]['Version'] ?? null) === $data['to']
                && is_plugin_active($file) === $data['active'] ? 'updated' : 'failed';
        } catch (\Throwable) {
            return 'failed';
        } finally {
            \WP_Upgrader::release_lock($lock);
        }
    }
}
