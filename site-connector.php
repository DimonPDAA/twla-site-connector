<?php
/**
 * Plugin Name: Site Connector
 * Description: Local inventory and file integrity checks. Signed plugin updates.
 * Version: 0.1.0
 * Requires at least: 6.6
 * Requires PHP: 8.1
 * Update URI: https://updates.plainbase.fyi/site-connector
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: site-connector
 */
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

if (is_multisite()) {
    add_action('admin_notices', static function () {
        echo '<div class="notice notice-warning"><p>';
        esc_html_e('Site Connector does not support Multisite.', 'site-connector');
        echo '</p></div>';
    });
    return;
}

require_once __DIR__.'/src/Release.php';
require_once __DIR__.'/src/SelfUpdater.php';
SelfUpdater::register();

if (is_admin()) {
    require_once __DIR__.'/src/InventoryService.php';
    require_once __DIR__.'/src/IntegrityScanner.php';
    require_once __DIR__.'/src/ToolsPage.php';
    ToolsPage::register();
}
