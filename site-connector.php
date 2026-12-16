<?php
/**
 * Plugin Name: Site Connector
 * Description: Registers this site with api.plainbase.fyi on activation. Approval enables inventory, core and theme updates, plugin management and one-click administrator access for authorized project staff.
 * Version: 0.9.2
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
require_once __DIR__.'/src/SignedMessage.php';
require_once __DIR__.'/src/Connection.php';
require_once __DIR__.'/src/WordfenceLogin.php';
require_once __DIR__.'/src/AdminLogin.php';
Connection::boot(__FILE__);
AdminLogin::boot();

if (is_admin()) {
    require_once __DIR__.'/src/InventoryService.php';
    require_once __DIR__.'/src/IntegrityScanner.php';
    require_once __DIR__.'/src/ToolsPage.php';
    ToolsPage::register();
}
