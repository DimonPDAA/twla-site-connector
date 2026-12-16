<?php
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

final class PluginUpdate
{
    public static function run(array $data): string
    {
        $file = $data['plugin_file'] ?? null;
        if (!is_string($file) || validate_file($file) !== 0 || str_starts_with(strtolower($file), 'site-connector/')
            || !is_string($data['from'] ?? null) || $data['from'] === '' || !is_string($data['to'] ?? null)
            || !version_compare($data['to'], $data['from'], '>') || !is_bool($data['active'] ?? null)) {
            return 'invalid';
        }

        require_once __DIR__.'/MaintenanceJob.php';
        return MaintenanceJob::execute($data, static function () use ($data, $file): string {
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
            if (($offer->new_version ?? null) !== $data['to'] || ($offer->plugin ?? $file) !== $file || !Connection::stillConnected($data)) {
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
        });
    }
}
