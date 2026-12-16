<?php
namespace SiteConnector\Agent;

final class InventoryService
{
    public static function collect()
    {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/update.php';

        $plugins = get_site_transient( 'update_plugins' );
        $themes  = get_site_transient( 'update_themes' );
        $core    = get_site_transient( 'update_core' );
        $automatic = (array) get_site_option('auto_update_plugins', []);
        $updates = array();
        foreach ( get_plugins() as $file => $plugin ) {
            $updates[] = array(
                'plugin_file' => $file,
                'slug'      => dirname( $file ) === '.' ? basename( $file, '.php' ) : dirname( $file ),
                'name'      => $plugin['Name'],
                'version'   => $plugin['Version'],
                'active'    => is_plugin_active( $file ),
                'auto_update' => in_array($file, $automatic, true),
                'available' => $plugins->response[ $file ]->new_version ?? null,
            );
        }
        $core_update = null;
        foreach ( $core->updates ?? array() as $offer ) {
            if ( 'upgrade' === $offer->response ) {
                $core_update = $offer->current;
                break;
            }
        }
        $theme = wp_get_theme();
        $now = time();
        return array(
            'source' => 'wordpress_site_transients',
            'collected_at' => $now,
            'cache_status' => array(
                'core' => self::freshness($core, 'updates', $now),
                'plugins' => self::freshness($plugins, 'response', $now),
                'themes' => self::freshness($themes, 'response', $now),
            ),
            'wordpress' => get_bloginfo( 'version' ),
            'database_current' => (int)get_option('db_version') === (int)$GLOBALS['wp_db_version'],
            'stylesheet' => $theme->get_stylesheet(),
            'template' => $theme->get_template(),
            'core_update' => $core_update,
            'php' => PHP_VERSION,
            'plugins' => $updates,
            'themes' => array_values( array_map( static function ( $installed ) use ($themes) {
                return array( 'slug' => $installed->get_stylesheet(), 'name' => $installed->get( 'Name' ), 'version' => $installed->get( 'Version' ),
                    'available' => $themes->response[$installed->get_stylesheet()]['new_version'] ?? null );
            }, wp_get_themes() ) ),
            'active_theme' => array(
                'name' => $theme->get( 'Name' ),
                'version' => $theme->get( 'Version' ),
                'available' => $themes->response[ $theme->get_stylesheet() ]['new_version'] ?? null,
            ),
            'last_checked' => array(
                'core' => $core->last_checked ?? null,
                'plugins' => $plugins->last_checked ?? null,
                'themes' => $themes->last_checked ?? null,
            ),
        );
    }

    private static function freshness($cache, $field, $now)
    {
        if (!isset($cache->last_checked) || !is_numeric($cache->last_checked)
            || $cache->last_checked <= 0 || !is_array($cache->$field ?? null)) {
            return 'unknown';
        }
        $age = $now - (int) $cache->last_checked;
        return $age < 0 || $age > 12 * HOUR_IN_SECONDS ? 'stale' : 'fresh';
    }
}
