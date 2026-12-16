<?php
namespace SiteConnector\Agent;

final class AdminLogin
{
    private const PREFIX = 'site_connector_login_session_';
    private const ROUTE = '/agent/v1/login/exchange';
    private const CALLBACK = 'https://wpsupport.plainbase.fyi/hub/wp-login/confirm';

    public static function boot(): void
    {
        if (isset($_GET['site_connector_login'])) {
            if (!defined('DONOTCACHEPAGE')) {
                define('DONOTCACHEPAGE', true);
            }
            add_action('wp_loaded', [self::class, 'browser'], PHP_INT_MAX);
        }
        add_action('site_connector_login_expire', [self::class, 'revoke']);
    }

    private static function hex($value): bool
    {
        return is_string($value) && preg_match('/^[a-f0-9]{64}$/D', $value);
    }

    public static function connected(array $id): bool
    {
        return ($id['status'] ?? null) === 'connected'
            && !empty($id['urls']) && !empty($id['seed'])
            && Connection::connectedTo($id);
    }

    public static function revokeAll(): void
    {
        global $wpdb;
        $keys = $wpdb->get_col($wpdb->prepare("SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like(self::PREFIX).'%'));
        foreach ($keys as $key) {
            self::revoke(substr($key, strlen(self::PREFIX)));
        }
    }

    public static function compatible(): bool
    {
        // Only the tested core login stack. Unknown enforcement must run through wp-login.php.
        if (!is_ssl() || is_multisite() || !function_exists('sodium_crypto_secretbox')
            || array_diff(get_option('active_plugins', []), ['site-connector/site-connector.php','hello.php','akismet/akismet.php'])
            || glob(WPMU_PLUGIN_DIR.'/*.php') || get_stylesheet() !== get_template()
            || !in_array(get_template(), ['twentytwentyfour','twentytwentyfive'], true)) {
            return false;
        }
        $hooks = [
            'authenticate' => ['wp_authenticate_username_password','wp_authenticate_email_password','wp_authenticate_application_password','wp_authenticate_spam_check'],
            'determine_current_user' => ['wp_validate_auth_cookie','wp_validate_logged_in_cookie','wp_validate_application_password'],
            'login_init' => ['send_frame_options_header','wp_admin_headers'],
            'wp_authenticate_user' => [], 'wp_login' => [], 'wp_login_errors' => [],
            'session_token_manager' => [], 'send_auth_cookies' => [], 'wp_authenticate' => [],
        ];
        foreach ($hooks as $tag => $allowed) {
            foreach (($GLOBALS['wp_filter'][$tag]->callbacks ?? []) as $group) {
                foreach ($group as $callback) {
                    if (!in_array($callback['function'], $allowed, true)) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    public static function administrator(): ?\WP_User
    {
        $first = $welcome = null;
        foreach (get_users(['role'=>'administrator','orderby'=>'ID','order'=>'ASC']) as $user) {
            if ((int)$user->user_status !== 0 || !user_can($user,'manage_options') || !user_can($user,'read')) {
                continue;
            }
            if (strcasecmp($user->user_login, 'developer') === 0) {
                return $user;
            }
            if (strcasecmp($user->user_login, 'Welcome') === 0) {
                $welcome = $user;
            }
            $first ??= $user;
        }
        return $welcome ?? $first;
    }

    private static function exchange(array $id, string $attempt, string $state, string $action, int $wpUser = 0): array
    {
        $target = [
            'installation_id'=>$id['installation_id'], 'home_url'=>$id['urls'][0], 'site_url'=>$id['urls'][1],
            'environment_id'=>$id['environment_id'], 'site_id'=>$id['site_id'], 'status'=>'connected',
        ];
        $request = SignedMessage::sign(self::ROUTE, $target + [
            'attempt'=>$attempt, 'state'=>$state, 'action'=>$action, 'wp_user'=>$wpUser,
        ], base64_decode($id['seed']));
        $r = wp_safe_remote_post(Connection::HUB.self::ROUTE, [
            'timeout'=>6, 'redirection'=>0, 'limit_response_size'=>8192,
            'headers'=>['Content-Type'=>'application/json', 'Accept'=>'application/json'],
            'body'=>wp_json_encode($request),
        ]);
        if (wp_remote_retrieve_response_code($r) !== 200) {
            throw new \RuntimeException();
        }
        $reply = SignedMessage::verify(self::ROUTE, json_decode(wp_remote_retrieve_body($r), true, 8, JSON_THROW_ON_ERROR), Connection::PUBLIC_KEY, $request['nonce']);
        foreach ($target + ['action'=>$action,'reference'=>hash('sha256',$attempt)] as $key => $value) {
            if (($reply[$key] ?? null) !== $value) {
                throw new \RuntimeException();
            }
        }
        if (empty($reply['actor']) || !is_int($reply['expires'] ?? null) || $reply['expires'] <= time() || $reply['expires'] > time()+60) {
            throw new \RuntimeException();
        }
        return $reply;
    }

    private static function key(): string
    {
        return hash_hmac('sha256','site-connector-session',wp_salt('secure_auth'),true);
    }

    public static function revoke(string $ref): bool
    {
        if (!self::hex($ref)) {
            return false;
        }
        $option = self::PREFIX.$ref;
        $box = get_option($option);
        if (!$box) {
            return true;
        }
        if (!is_string($box) || !function_exists('sodium_crypto_secretbox_open')) {
            return false;
        }
        $raw = base64_decode($box, true);
        if (!$raw || strlen($raw) < 40) {
            return false;
        }
        $decoded = sodium_crypto_secretbox_open(substr($raw,24),substr($raw,0,24),self::key());
        if (!$decoded) {
            return false;
        }
        [$uid,$token] = json_decode($decoded,true);
        $manager = \WP_Session_Tokens::get_instance($uid);
        $manager->destroy($token);
        if ($manager->verify($token)) {
            return false;
        }
        self::forget($ref);
        return true;
    }

    private static function forget(string $ref): void
    {
        delete_option(self::PREFIX.$ref);
        wp_clear_scheduled_hook('site_connector_login_expire', [$ref]);
    }

    private static function setCookie(int $userId, string $token): void
    {
        $limit = static fn () => 3600;
        add_filter('auth_cookie_expiration', $limit, PHP_INT_MAX);
        try {
            wp_set_auth_cookie($userId, false, true, $token);
        } finally {
            remove_filter('auth_cookie_expiration', $limit, PHP_INT_MAX);
        }
    }

    public static function state(string $attempt, string $secret): string
    {
        return hash_hmac('sha256',$attempt.'.'.$secret,wp_salt('auth'));
    }

    public static function finish(array $id, string $attempt, string $state, string $secret): bool
    {
        if (!self::connected($id) || !self::hex($attempt) || !self::hex($secret) || !self::hex($state)
            || !hash_equals(self::state($attempt,$secret),$state)) {
            return false;
        }
        if (!self::compatible() || !($user = self::administrator()) || is_user_logged_in()) {
            self::exchange($id,$attempt,$state,'denied');
            return false;
        }
        $reply = self::exchange($id,$attempt,$state,'exchange');
        if (!self::connected($id)) {
            return false;
        }
        $ref = $reply['reference'];
        $manager = \WP_Session_Tokens::get_instance($user->ID);
        $registered = false;
        $token = $manager->create(time()+3600);
        try {
            $iv = random_bytes(24);
            $box = base64_encode($iv.sodium_crypto_secretbox(wp_json_encode([$user->ID,$token]),$iv,self::key()));
            if (!add_option(self::PREFIX.$ref,$box,'',false)) {
                throw new \RuntimeException();
            }
            $registered = true;
            wp_schedule_single_event(time()+3601,'site_connector_login_expire',[$ref]);
            $ack = self::exchange($id,$attempt,$state,'issued',$user->ID);
            if ($reply['actor'] !== $ack['actor'] || !self::connected($id) || !$manager->verify($token)) {
                throw new \RuntimeException();
            }
            self::setCookie($user->ID, $token);
            wp_set_current_user($user->ID);
            do_action('wp_login',$user->user_login,$user);
            return true;
        } catch (\Throwable $e) {
            $manager->destroy($token);
            if ($registered && !$manager->verify($token)) {
                self::forget($ref);
            }
            if (get_current_user_id() === $user->ID) {
                wp_set_current_user(0);
            }
            throw $e;
        }
    }

    private static function relay(): never
    {
        $nonce = bin2hex(random_bytes(20));
        header("Content-Security-Policy: default-src 'none'; script-src 'nonce-{$nonce}'; frame-ancestors 'none'; base-uri 'none'");
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><title>Opening WordPress</title><form method="post"><input type="hidden" name="attempt"><input type="hidden" name="state"></form>';
        echo '<p>Opening WordPress…</p><noscript>Enable JavaScript and try again.</noscript>';
        echo '<script nonce="'.$nonce.'">';
        echo <<<'JS'
const parts = /^#([a-f0-9]{64})(?:\.([a-f0-9]{64}))?$/.exec(location.hash);
history.replaceState(null, '', location.pathname + location.search);
if (parts) {
    const form = document.forms[0];
    form.elements.attempt.value = parts[1];
    form.elements.state.value = parts[2] || '';
    form.submit();
} else {
    document.querySelector('p').textContent = 'Start again from your dashboard.';
}
JS;
        echo '</script>';
        exit;
    }

    public static function browser(): never
    {
        nocache_headers();
        header('Cache-Control: private, no-store, max-age=0');
        header('Referrer-Policy: no-referrer');
        $step = $_GET['site_connector_login'] ?? '';
        $id = get_option('site_connector_v2_identity',[]);
        $attempt = $_POST['attempt'] ?? '';
        if (is_ssl() && self::connected($id) && in_array($step,['start','finish'],true)) {
            if ($_SERVER['REQUEST_METHOD'] === 'GET') {
                self::relay();
            }
            if ($_SERVER['REQUEST_METHOD'] === 'POST' && self::hex($attempt)
                && (isset($_SERVER['HTTP_SEC_FETCH_SITE'])
                    ? $_SERVER['HTTP_SEC_FETCH_SITE'] === 'same-origin'
                    : ($_SERVER['HTTP_ORIGIN'] ?? '') === 'https://'.wp_parse_url($id['urls'][0],PHP_URL_HOST))) {
                $name = '__Host-sc-login';
                $cookie = ['secure'=>true,'httponly'=>true,'samesite'=>'Lax','path'=>'/'];
                if ($step === 'start') {
                    $secret = bin2hex(random_bytes(32));
                    setcookie($name,$secret,['expires'=>time()+60]+$cookie);
                    header('Location: '.self::CALLBACK.'#'.$attempt.'.'.self::state($attempt,$secret),true,303);
                    exit;
                }
                $secret = $_COOKIE[$name] ?? '';
                setcookie($name,'',['expires'=>1]+$cookie);
                try {
                    if (self::finish($id,$attempt,$_POST['state'] ?? '',$secret)) {
                        wp_safe_redirect(admin_url(),303);
                        exit;
                    }
                } catch (\Throwable $e) {
                    // Never leak signed requests, state or cookies in exceptions.
                }
            }
        }
        if (is_user_logged_in()) {
            if (self::connected($id) && get_current_user_id() === self::administrator()?->ID) {
                wp_safe_redirect(admin_url().'#dashboard',303);
                exit;
            }
            wp_die('You are already signed in to WordPress. Open the dashboard in your current account or sign out first.', '', ['response'=>409,'link_url'=>admin_url(),'link_text'=>'Dashboard']);
        }
        wp_safe_redirect(wp_login_url(admin_url()).'#login',303);
        exit;
    }
}
