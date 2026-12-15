<?php
namespace SiteConnector\Agent;

use WP_Error;

final class SelfUpdater
{
    private const CACHE = 'site_connector_v2_release';
    private const STATUS = 'site_connector_v2_update_status';

    public static function register(): void
    {
        add_filter('update_plugins_updates.plainbase.fyi', [self::class, 'offer'], 10, 3);
        add_filter('plugins_api', [self::class, 'details'], 20, 3);
        add_filter('upgrader_pre_download', [self::class, 'download'], PHP_INT_MAX, 4);
        add_action('admin_post_site_connector_v2_check', [self::class, 'check']);
        add_action('upgrader_process_complete', static function ($upgrader, $extra) {
            if (in_array(Release::FILE, $extra['plugins'] ?? [], true) || ($extra['plugin'] ?? null) === Release::FILE) {
                delete_transient(self::CACHE);
            }
        }, 10, 2);
    }

    public static function version(): string
    {
        return get_file_data(dirname(__DIR__).'/site-connector.php', ['v' => 'Version'])['v'];
    }

    private static function manifest(bool $force = false): ?array
    {
        $data = $force ? false : get_transient(self::CACHE);
        if ($data === false) {
            $response = wp_safe_remote_get(Release::MANIFEST, [
                'timeout' => 8, 'redirection' => 0, 'limit_response_size' => 8192,
            ]);
            $data = wp_remote_retrieve_response_code($response) === 200
                ? json_decode(wp_remote_retrieve_body($response), true, 8) : null;
            $valid = is_array($data) && Release::verified($data);
            $data = $valid ? $data : [];
            set_transient(self::CACHE, $data, $valid ? HOUR_IN_SECONDS : 5 * MINUTE_IN_SECONDS);
            update_option(self::STATUS, ['time' => time(), 'version' => $data['version'] ?? ''], false);
        }
        return is_array($data) && Release::verified($data) ? $data : null;
    }

    private static function compatible(array $meta): bool
    {
        return version_compare(PHP_VERSION, $meta['requires_php'], '>=')
            && version_compare(get_bloginfo('version'), $meta['requires'], '>=');
    }

    public static function offer($offer, $plugin, $file)
    {
        if ($file !== Release::FILE) {
            return $offer;
        }
        $meta = self::manifest();
        if (!$meta || !self::compatible($meta) || version_compare($meta['version'], self::version(), '<')) {
            return false;
        }
        return [
            'slug' => 'site-connector', 'version' => $meta['version'],
            'package' => $meta['url'], 'requires' => $meta['requires'],
            'requires_php' => $meta['requires_php'], 'url' => Release::MANIFEST,
        ];
    }

    public static function details($result, $action, $args)
    {
        if ($action !== 'plugin_information' || ($args->slug ?? '') !== 'site-connector') {
            return $result;
        }
        $offer = self::offer(false, [], Release::FILE);
        if (!$offer) {
            return new WP_Error('site_connector_metadata', 'No compatible signed release available.');
        }
        return (object) [
            'name' => 'Site Connector', 'slug' => 'site-connector', 'version' => $offer['version'],
            'requires' => $offer['requires'], 'requires_php' => $offer['requires_php'],
            'sections' => ['description' => 'Local inventory and read-only integrity scanning.'],
            'download_link' => $offer['package'],
        ];
    }

    public static function download($reply, $package, $upgrader, $extra)
    {
        if (($extra['plugin'] ?? '') !== Release::FILE || is_wp_error($reply)) {
            return $reply;
        }
        $meta = self::manifest(true);
        if ($reply !== false || !$meta || $package !== $meta['url'] || !self::compatible($meta)
            || version_compare($meta['version'], self::version(), '<=')) {
            return new WP_Error('site_connector_release', 'Signed update unavailable or version changed. Check again.');
        }
        if ((get_option('site_connector_v2_scan', [])['status'] ?? '') === 'running') {
            return new WP_Error('site_connector_busy', 'Finish the file scan before updating Site Connector.');
        }
        require_once ABSPATH.'wp-admin/includes/file.php';
        $path = wp_tempnam('site-connector.zip');
        if (!$path) {
            return new WP_Error('site_connector_temp', 'Cannot create temporary archive.');
        }
        $response = wp_safe_remote_get($package, [
            'timeout' => 60, 'redirection' => 0, 'stream' => true, 'filename' => $path,
            'limit_response_size' => Release::LIMIT + 1,
        ]);
        clearstatcache(true, $path);
        if (wp_remote_retrieve_response_code($response) !== 200 || !is_file($path)
            || filesize($path) > Release::LIMIT || hash_file('sha256', $path) !== $meta['sha256']) {
            wp_delete_file($path);
            return new WP_Error('site_connector_archive', 'Archive download or SHA-256 verification failed.');
        }
        // Use the same WordPress maintenance lock as local scan steps.
        if (!\WP_Upgrader::create_lock('site_connector_v2_maintenance', 300)) {
            wp_delete_file($path);
            return new WP_Error('site_connector_busy', 'Site Connector is busy.');
        }
        register_shutdown_function([\WP_Upgrader::class, 'release_lock'], 'site_connector_v2_maintenance');
        if ((get_option('site_connector_v2_scan', [])['status'] ?? '') === 'running') {
            wp_delete_file($path);
            return new WP_Error('site_connector_busy', 'File scan in progress.');
        }
        return $path;
    }

    public static function check(): void
    {
        if (!current_user_can('update_plugins') || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            wp_die('Forbidden', '', ['response' => 403]);
        }
        check_admin_referer('site_connector_v2_check');
        self::manifest(true);
        wp_clean_plugins_cache();
        wp_update_plugins();
        wp_safe_redirect(admin_url('tools.php?page=site-connector'), 303);
        exit;
    }

    public static function render(): void
    {
        $status = get_option(self::STATUS, []);
        $mode = in_array(Release::FILE, (array) get_site_option('auto_update_plugins', []), true);
        echo '<h2>'.esc_html__('Site Connector updates', 'site-connector').'</h2>';
        echo '<p>'.esc_html(sprintf('Installed: %s · WordPress auto-update preference: %s', self::version(), $mode ? 'on' : 'off')).'</p>';
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            echo '<p>Signature verification unavailable. Updates are blocked.</p>';
        } elseif (!empty($status['time'])) {
            $message = 'Signed manifest unavailable';
            $meta = get_transient(self::CACHE);
            if (!empty($status['version'])) {
                $message = 'Last verified release: '.$status['version'];
                if (is_array($meta) && Release::verified($meta) && !self::compatible($meta)) {
                    $message .= ' (incompatible)';
                }
            }
            echo '<p>'.esc_html(wp_date('Y-m-d H:i T', $status['time']).' · '.$message).'</p>';
        }
        if (current_user_can('update_plugins')) {
            echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
            wp_nonce_field('site_connector_v2_check');
            echo '<input type="hidden" name="action" value="site_connector_v2_check">';
            submit_button(__('Check for updates', 'site-connector'), 'secondary');
            echo '</form>';
        }
    }
}
