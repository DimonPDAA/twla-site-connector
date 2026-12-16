<?php
use SiteConnector\Agent\AdminLogin;
use SiteConnector\Agent\SignedMessage;
use WordfenceLS\Controller_Settings;

if (PHP_SAPI !== 'cli' || getenv('DISPOSABLE_WORDPRESS_TEST') !== 'yes' || !is_file('/tmp/sc-disposable-hub')) exit(1);
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('DISABLE_WP_CRON', true);
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'example.com';
$_SERVER['REQUEST_URI'] = '/?site_connector_login=finish';
$_SERVER['REMOTE_ADDR'] = '192.0.2.5';
$_SERVER['REQUEST_METHOD'] = 'POST';
require '/var/www/html/wp-load.php';
$check = static function ($ok, $message) {
    if (!$ok) throw new RuntimeException($message);
};
$seed = file_get_contents('/tmp/sc-disposable-hub');
$id = get_option('site_connector_v2_identity');
$check(defined('WORDFENCE_VERSION') && AdminLogin::connected($id), 'Fixture configuration');
$check(AdminLogin::compatible(), 'Wordfence handlers');
$user = AdminLogin::administrator();
$public = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair(base64_decode($id['seed']))));
add_filter('pre_http_request', static function ($pre, $args, $url) use ($public, $seed) {
    $route = '/agent/v1/login/exchange';
    if ($url !== 'https://api.plainbase.fyi'.$route) return $pre;
    $msg = json_decode($args['body'], true);
    $body = SignedMessage::verify($route, $msg, $public);
    $reply = $body + ['actor'=>19, 'reference'=>hash('sha256', $body['attempt']), 'expires'=>time()+55];
    $response = SignedMessage::sign($route, $reply, $seed, $msg['nonce']);
    return ['response'=>['code'=>200],'headers'=>[],'cookies'=>[],'body'=>json_encode($response)];
}, 10, 3);
$attempt = bin2hex(random_bytes(32));
$secret = bin2hex(random_bytes(32));
if (($argv[1] ?? '') === '--required') {
    $check(Controller_Settings::shared()->get_required_2fa_role_activation_time('administrator') !== false, '2FA policy loaded');
    $check(!AdminLogin::finish($id, $attempt, AdminLogin::state($attempt, $secret), $secret), 'Required factor needs ordinary login');
    $check(!is_user_logged_in() && !get_option('site_connector_login_session_'.hash('sha256', $attempt)), 'No session issued');
    echo "Wordfence required factor fallback passed\n";
    exit;
}
$before = wfCredentialsController::cachedCredentialStatus($user);
$check(AdminLogin::finish($id, $attempt, AdminLogin::state($attempt, $secret), $secret), 'Signed delegated login');
$check(get_current_user_id() === $user->ID, 'Correct administrator');
$check($before === wfCredentialsController::cachedCredentialStatus($user), 'Password cache unchanged');
$check(AdminLogin::revoke(hash('sha256', $attempt)), 'Session revoked');
wp_set_current_user(0);
$check(remove_filter('wp_authenticate_user', 'wordfence::authUserAction', 1), 'Locate Wordfence user check');
$check(!AdminLogin::compatible(), 'Missing Wordfence callback');
add_filter('wp_authenticate_user', 'wordfence::authUserAction', 1, 2);
$check(AdminLogin::compatible(), 'Restored Wordfence callback');
add_filter('authenticate', '__return_false');
$check(!AdminLogin::compatible(), 'Unexpected authentication handler');
Controller_Settings::shared()->set(Controller_Settings::OPTION_PREFIX_REQUIRED_2FA_ROLE.'.administrator', time()-86400, true);
echo "Wordfence ".WORDFENCE_VERSION." delegated login and revocation passed\n";
