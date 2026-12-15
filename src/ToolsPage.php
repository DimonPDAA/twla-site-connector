<?php
namespace SiteConnector\Agent;

final class ToolsPage
{
    public static function register()
    {
        add_action('admin_menu', static function () {
            add_management_page('Site Connector', 'Site Connector', 'manage_options', 'site-connector', [self::class, 'render']);
        });
        add_action('admin_post_site_connector_v2_scan', [self::class, 'advance']);
    }

    public static function advance()
    {
        if (!current_user_can('manage_options') || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            wp_die('Forbidden', '', ['response' => 403]);
        }
        check_admin_referer('site_connector_v2_scan');
        $operation = $_POST['operation'] ?? '';
        if (!in_array($operation, ['start', 'step'], true)) {
            wp_die('Invalid operation', '', ['response' => 400]);
        }
        if (!function_exists('token_get_all')) {
            wp_die('PHP tokenizer is required to scan files.', '', ['response' => 503]);
        }
        require_once ABSPATH.'wp-admin/includes/class-wp-upgrader.php';
        $lock = 'site_connector_v2_maintenance';
        if (!\WP_Upgrader::create_lock($lock, 300)) {
            wp_die('Scanner busy', '', ['response' => 409]);
        }
        try {
            $checkpoint = get_option('site_connector_v2_scan', []);
            if (($checkpoint['status'] ?? '') === 'running' && ($checkpoint['remote_expires'] ?? 0) > time()) {
                throw new \RuntimeException('Hub is running this scan.');
            }
            if ($operation === 'start') {
                IntegrityScanner::start();
            } elseif (IntegrityScanner::status()['status'] === 'running') {
                IntegrityScanner::step();
            }
        } catch (\RuntimeException $error) {
            $busy = true;
        } finally {
            \WP_Upgrader::release_lock($lock);
        }
        if (!empty($busy)) {
            wp_die('Scan in progress. Retry later.', '', ['response'=>409]);
        }
        wp_safe_redirect(admin_url('tools.php?page=site-connector'), 303);
        exit;
    }

    public static function render()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Forbidden', '', ['response' => 403]);
        }
        $scan = IntegrityScanner::status();
        $running = $scan['status'] === 'running';
        $inventory = InventoryService::collect();
        ?>
        <div class="wrap">
            <h1>Site Connector</h1>
            <?php Connection::render(); SelfUpdater::render(); ?>
            <h2><?php esc_html_e('File integrity', 'site-connector'); ?></h2>
            <p><?php echo esc_html(sprintf(__('Status: %1$s · Files scanned: %2$d · Skipped: %3$d', 'site-connector'), $scan['status'], $scan['scanned'] ?? 0, $scan['skipped'] ?? 0)); ?></p>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field('site_connector_v2_scan'); ?>
                <input type="hidden" name="action" value="site_connector_v2_scan">
                <input type="hidden" name="operation" value="<?php echo $running ? 'step' : 'start'; ?>">
                <?php submit_button($running ? __('Continue scan', 'site-connector') : __('Start scan', 'site-connector')); ?>
            </form>
            <?php foreach ($scan['errors'] ?? [] as $error) : ?>
                <p><?php echo esc_html($error); ?></p>
            <?php endforeach; ?>
            <?php foreach ($scan['findings'] ?? [] as $item) : ?>
                <p><code><?php echo esc_html($item['path']); ?></code> <?php echo esc_html($item['reason']); ?></p>
            <?php endforeach; ?>
            <h2><?php esc_html_e('Installed plugins', 'site-connector'); ?></h2>
            <p><?php echo esc_html(sprintf(__('Update cache: %s', 'site-connector'), $inventory['cache_status']['plugins'])); ?></p>
            <table class="widefat striped"><thead><tr>
                <th><?php esc_html_e('Plugin', 'site-connector'); ?></th>
                <th><?php esc_html_e('Version', 'site-connector'); ?></th>
                <th><?php esc_html_e('Available version', 'site-connector'); ?></th>
            </tr></thead><tbody>
                <?php foreach ($inventory['plugins'] as $plugin) : ?>
                    <tr><td><?php echo esc_html($plugin['name']); ?></td>
                    <td><?php echo esc_html($plugin['version']); ?></td>
                    <td><?php echo esc_html($plugin['available'] ?? ($inventory['cache_status']['plugins'] === 'fresh' ? '—' : __('Unknown', 'site-connector'))); ?></td></tr>
                <?php endforeach; ?>
            </tbody></table>
        </div>
        <?php
    }
}
