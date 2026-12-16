<?php

namespace SiteConnector\Agent;

final class Connection
{
    private const KEY = 'site_connector_v2_identity';
    private const CRON = 'site_connector_v2_register';
    public const HUB = 'https://api.plainbase.fyi';
    public const PUBLIC_KEY = 'rpDPFI4OROPPNssNNov0UEXXBjfKMml3GVEX6sOlb+0=';
    private const REGISTER = '/agent/v1/registrations';

    private static ?\WeakMap $verified = null;

    public static function boot(string $file): void
    {
        add_action('site_connector_v2_expire_update', static function ($id) {
            if (is_string($id) && wp_is_uuid($id, 4)) {
                delete_option('site_connector_v2_update_'.$id);
            }
        });
        add_action('site_connector_v2_expire_nonce', static function ($nonce) {
            if (is_string($nonce) && preg_match('/^[a-f0-9]{48}$/D', $nonce)) {
                delete_option('site_connector_v2_nonce_'.$nonce);
            }
        });
        register_activation_hook($file, [self::class, 'activate']);
        register_deactivation_hook($file, [self::class, 'disconnect']);
        add_action('init', [self::class, 'init']);
        add_action(self::CRON, [self::class, 'send']);
        add_action('admin_post_site_connector_v2_manage', [self::class, 'manage']);
        add_action('rest_api_init', static function () {
            foreach (['challenge','connection','inventory','login/revoke','jobs/scan','jobs/plugin-update','jobs/plugin-action'] as $op) {
                register_rest_route('site-connector/v2', '/'.$op, [
                    'methods' => 'POST', 'permission_callback' => [self::class,'authenticate'],
                    'callback' => [self::class,'receive'],
                ]);
            }
        });
    }

    private static function urls(): array
    {
        $urls = [];
        foreach (['home','siteurl'] as $key) {
            $url = untrailingslashit((string)get_option($key));
            $parts = wp_parse_url($url);
            if (($parts['scheme'] ?? '') !== 'https' || empty($parts['host'])
                || array_diff(array_keys($parts), ['scheme','host','port','path'])
                || ($parts['port'] ?? 443) !== 443) {
                return [];
            }
            $urls[] = 'https://'.strtolower($parts['host']).($parts['path'] ?? '');
        }
        return $urls;
    }

    public static function activate(): void
    {
        AdminLogin::revokeAll();
        if (!function_exists('sodium_crypto_sign_seed_keypair') || !self::urls()) {
            update_option(self::KEY, ['status' => 'incompatible'], false);
            return;
        }
        $id = [
            'installation_id' => wp_generate_uuid4(), 'urls' => self::urls(),
            'seed' => base64_encode(random_bytes(32)), 'status' => 'unpaired',
        ];
        update_option(self::KEY, $id, false);
        self::schedule(1);
    }

    public static function init(): void
    {
        $id = get_option(self::KEY);
        if (!$id) {
            // First run after updating 0.1.0, which had no activation hook.
            if (add_option(self::KEY, ['status' => 'initializing','at' => time()], '', false)) {
                self::activate();
            }
            return;
        }
        if ($id['status'] === 'initializing' && time() - $id['at'] > 60) {
            self::activate();
        }
        if (!isset($id['urls'])) {
            return;
        }
        if (!self::urls()) {
            AdminLogin::revokeAll();
            update_option(self::KEY, ['status' => 'incompatible'], false);
            return;
        }
        if ($id['urls'] !== self::urls()) {
            wp_clear_scheduled_hook(self::CRON);
            self::activate();
            return;
        }
        if (in_array($id['status'], ['pending','unpaired','connected'], true)) {
            self::schedule($id['status'] === 'connected' ? 3600 : 300);
        }
    }

    private static function schedule(int $delay): void
    {
        if (!wp_next_scheduled(self::CRON)) {
            wp_schedule_single_event(time() + $delay, self::CRON);
        }
    }

    private static function body(array $id): array
    {
        return [
            'installation_id' => $id['installation_id'], 'home_url' => $id['urls'][0],
            'site_url' => $id['urls'][1], 'version' => SelfUpdater::version(),
        ];
    }

    private static function request(array $id, bool $disconnect = false): array
    {
        $msg = SignedMessage::sign(self::REGISTER, self::body($id) + ['action' => $disconnect ? 'disconnect' : 'register'], base64_decode($id['seed']));
        $res = wp_safe_remote_post(self::HUB.self::REGISTER, [
            'headers' => ['Content-Type' => 'application/json','Accept' => 'application/json'],
            'body' => wp_json_encode($msg),'timeout' => 8,'redirection' => 0,'limit_response_size' => 8192,
        ]);
        if (wp_remote_retrieve_response_code($res) !== 200) {
            throw new \RuntimeException('Registration unavailable.');
        }
        $data = SignedMessage::verify(self::REGISTER, (array)json_decode(wp_remote_retrieve_body($res), true), self::PUBLIC_KEY, $msg['nonce']);
        if (($data['installation_id'] ?? null) !== $id['installation_id']) {
            throw new \UnexpectedValueException();
        }
        return $data;
    }

    public static function send(): void
    {
        $id = get_option(self::KEY);
        if (empty($id['seed']) || $id['urls'] !== self::urls()) {
            return;
        }
        try {
            $data = self::request($id);
            if (get_option(self::KEY) !== $id) {
                return;
            }
            self::setState($id, $data);
        } catch (\Throwable $e) {
            if (get_option(self::KEY) === $id) {
                $before = $id;
                $id['error'] = 'Registration failed. Check HTTPS, time and connectivity.';
                self::replace($before, $id);
            }
        }
        $state = get_option(self::KEY);
        if (!empty($state['seed'])) {
            self::schedule($state['status'] === 'connected' ? 3600 : 300);
        }
    }

    // A late poll or callback must never restore keys cleared by a concurrent disconnect.
    private static function replace(array $before, array $next): bool
    {
        global $wpdb;
        $changed = $wpdb->update(
            $wpdb->options,
            ['option_value' => maybe_serialize($next)],
            ['option_name' => self::KEY, 'option_value' => maybe_serialize($before)]
        );
        wp_cache_delete(self::KEY, 'options');
        return $changed === 1 || get_option(self::KEY) === $next;
    }

    private static function setState(array $id, array $data): void
    {
        $before = $id;
        $status = $data['status'] ?? '';
        if (!in_array($status, ['pending','connected','revoked','rejected','expired'], true)) {
            throw new \UnexpectedValueException();
        }
        if (in_array($status, ['revoked','rejected','expired'], true)) {
            if (!self::replace($before, ['status' => $status])) {
                return;
            }
            AdminLogin::revokeAll();
            wp_clear_scheduled_hook(self::CRON);
            return;
        }
        if ($status === 'connected') {
            if (empty($data['environment_id']) || empty($data['site_id'])) {
                throw new \UnexpectedValueException();
            }
            foreach (['environment_id','site_id'] as $k) {
                if (isset($id[$k]) && $id[$k] !== $data[$k]) {
                    throw new \UnexpectedValueException();
                }
                $id[$k] = $data[$k];
            }
        } elseif (isset($id['environment_id'])) {
            return;
        }
        unset($id['error']);
        $id['status'] = $status;
        $id['last'] = time();
        self::replace($before, $id);
    }

    public static function disconnect(): void
    {
        $id = get_option(self::KEY);
        update_option(self::KEY, ['status' => 'disconnected'], false);
        AdminLogin::revokeAll();
        wp_clear_scheduled_hook(self::CRON);
        if (!empty($id['seed']) && $id['urls'] === self::urls()) {
            try {
                self::request($id, true);
            } catch (\Throwable $e) { /* Local revocation takes priority. */
            }
        }
    }

    public static function stillConnected(array $plan): bool
    {
        return self::connectedTo($plan) && time() < $plan['expires'];
    }

    public static function connectedTo(array $target): bool
    {
        // A remote call may outlive the binding cached at the start of this request.
        wp_cache_delete(self::KEY, 'options');
        $id = get_option(self::KEY);
        if (($id['status'] ?? null) !== 'connected' || ($id['urls'] ?? null) !== self::urls()) {
            return false;
        }
        foreach (['installation_id', 'site_id', 'environment_id'] as $key) {
            if (empty($target[$key]) || $target[$key] !== ($id[$key] ?? null)) {
                return false;
            }
        }
        return (!isset($target['urls']) || $target['urls'] === $id['urls'])
            && (!isset($target['seed']) || $target['seed'] === ($id['seed'] ?? null));
    }

    public static function authenticate($request)
    {
        $id = get_option(self::KEY);
        try {
            $upload = $request->get_route() === '/site-connector/v2/jobs/plugin-action' && $request->get_header('x-site-connector-message') !== null;
            $message = $upload ? base64_decode($request->get_header('x-site-connector-message'), true) : $request->get_body();
            if (!$message || strlen($message) > 8192 || ($upload && strlen($request->get_body()) > 9*1024*1024)
                || empty($id['seed']) || $id['urls'] !== self::urls()) {
                throw new \UnexpectedValueException();
            }
            $msg = json_decode($message, true, 8, JSON_THROW_ON_ERROR);
            $data = SignedMessage::verify($request->get_route(), $msg, self::PUBLIC_KEY);
            foreach (['installation_id','home_url','site_url'] as $field) {
                if (($data[$field] ?? null) !== self::body($id)[$field]) {
                    throw new \UnexpectedValueException();
                }
            }
            $key = 'site_connector_v2_nonce_'.$msg['nonce'];
            if (!add_option($key, 'used', '', false)) {
                throw new \UnexpectedValueException();
            }
            wp_schedule_single_event(time() + 660, 'site_connector_v2_expire_nonce', [$msg['nonce']]);
            self::$verified ??= new \WeakMap();
            self::$verified[$request] = [$id,$msg['nonce'],$data];
            return true;
        } catch (\Throwable $e) {
            return new \WP_Error('site_connector_denied', 'Invalid or expired request.', ['status' => 403]);
        }
    }

    public static function receive($request)
    {
        if (!isset(self::$verified[$request])) {
            return new \WP_Error('site_connector_denied', 'Unauthorized.', ['status' => 403]);
        }
        [$id,$nonce,$data] = self::$verified[$request];
        unset(self::$verified[$request]);
        $route = $request->get_route();
        $result = ['installation_id' => $id['installation_id']];
        if ($id !== get_option(self::KEY)) {
            return new \WP_Error('site_connector_changed', 'State changed.', ['status' => 409]);
        }
        if ($route === '/site-connector/v2/challenge') {
            if ($id['status'] !== 'pending') {
                return new \WP_Error('site_connector_pending', 'Expected pending request.', ['status' => 409]);
            }
            $result['challenge'] = $data['challenge'];
        } elseif ($route === '/site-connector/v2/connection') {
            self::setState($id, $data);
            $result['status'] = $data['status'];
        } else {
            if ($id['status'] !== 'connected' || $id['environment_id'] !== $data['environment_id'] || $id['site_id'] !== $data['site_id']) {
                return new \WP_Error('site_connector_unpaired', 'Not connected.', ['status' => 403]);
            }
            if ($route === '/site-connector/v2/jobs/plugin-action') {
                require_once __DIR__.'/PluginAction.php';
                $result['job_id'] = $data['job_id'] ?? null;
                $result['outcome'] = PluginAction::run($data, $request->get_body());
            } elseif ($route === '/site-connector/v2/jobs/plugin-update') {
                require_once __DIR__.'/PluginUpdate.php';
                $result['job_id'] = $data['job_id'] ?? null;
                $result['outcome'] = PluginUpdate::run($data);
            } elseif ($route === '/site-connector/v2/jobs/scan') {
                require_once __DIR__.'/IntegrityScanner.php';
                $scan = IntegrityScanner::remote($data);
                if (is_wp_error($scan)) {
                    return $scan;
                }
                $result['scan'] = $scan;
            } elseif ($route === '/site-connector/v2/login/revoke') {
                if (!is_string($data['reference'] ?? null) || !AdminLogin::revoke($data['reference'])) {
                    return new \WP_Error('site_connector_revoke', 'Unable to confirm revocation.', ['status' => 409]);
                }
                $result['reference'] = $data['reference'];
            } else {
                require_once __DIR__.'/InventoryService.php';
                $result['inventory'] = InventoryService::collect();
            }
            $result['environment_id'] = $id['environment_id'];
        }
        $response = rest_ensure_response(SignedMessage::sign($route, $result, base64_decode($id['seed']), $nonce));
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }

    public static function manage(): void
    {
        if (!current_user_can('manage_options') || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            wp_die('Forbidden', '', ['response' => 403]);
        }
        check_admin_referer('site_connector_v2_manage');
        if (($_POST['operation'] ?? '') === 'disconnect') {
            self::disconnect();
        } elseif (($_POST['operation'] ?? '') === 'retry') {
            if (empty(get_option(self::KEY)['seed'])) {
                self::activate();
            }
            self::send();
        }
        wp_safe_redirect(admin_url('tools.php?page=site-connector'), 303);
        exit;
    }

    public static function render(): void
    {
        $id = get_option(self::KEY, []);
        echo '<h2>Connection</h2><p>'.esc_html(self::HUB.' · '.($id['status'] ?? 'unpaired')).'</p>';
        echo '<p>Registration sends this installation ID, public key, site addresses and plugin version. Approval allows environment editors to install, activate, deactivate, delete inactive plugins and run plugin, theme and WordPress core updates without checking backups, shares inventory and allows authorized project staff to open WP Admin.</p>';
        if (!empty($id['last'])) {
            echo '<p>Last contact: '.esc_html(wp_date('Y-m-d H:i T', $id['last'])).'</p>';
        }
        if (!empty($id['error'])) {
            echo '<p>'.esc_html($id['error']).'</p>';
        }
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
        wp_nonce_field('site_connector_v2_manage');
        echo '<input type="hidden" name="action" value="site_connector_v2_manage">';
        echo '<button class="button" name="operation" value="retry">'.(empty($id['seed']) ? 'Connect' : 'Retry connection').'</button>';
        if (!empty($id['seed'])) {
            echo ' <button class="button" name="operation" value="disconnect">Disconnect</button>';
        }
        if (($id['status'] ?? '') === 'connected') {
            echo '<h3>One-click WP Admin</h3>';
            echo '<p>All staff with access to this project and environment can sign in as a WordPress administrator for up to one hour. Priority is developer, Welcome, then the oldest administrator by ID. Disconnecting ends these sessions.</p>';
            if (!AdminLogin::compatible()) {
                echo '<p>Compatibility with the current login protections is unconfirmed. Standard WordPress sign-in will be used.</p>';
            }
        }
        echo '</form>';
    }
}
