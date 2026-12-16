<?php
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

final class MaintenanceJob
{
    public static function execute(array $plan, callable $operation): string
    {
        $job = $plan['job_id'] ?? null;
        $expires = $plan['expires'] ?? null;
        if (!is_string($job) || !wp_is_uuid($job, 4) || !is_int($expires) || $expires <= time() || $expires > time()+600) {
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
            if ((get_option('site_connector_v2_scan', [])['status'] ?? '') === 'running') {
                return 'busy';
            }
            if (!Connection::stillConnected($plan)) {
                return 'changed';
            }
            $guard = static function ($result) use ($plan) {
                return Connection::stillConnected($plan) ? $result : new \WP_Error('site_connector_changed', 'Connection changed or job expired.');
            };
            add_filter('upgrader_pre_install', $guard, PHP_INT_MAX);
            try {
                return $operation();
            } finally {
                remove_filter('upgrader_pre_install', $guard, PHP_INT_MAX);
            }
        } catch (\Throwable) {
            return 'failed';
        } finally {
            \WP_Upgrader::release_lock($lock);
        }
    }
}
