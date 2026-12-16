<?php
use SiteConnector\Agent\AdminLogin;
use SiteConnector\Agent\SignedMessage;

if (PHP_SAPI !== 'cli' || getenv('DISPOSABLE_WORDPRESS_TEST') !== 'yes') exit(1);
$id = $identity();
$assert(AdminLogin::connected($id),'Active immediately after approval');
$assert(!AdminLogin::connected(['status'=>'pending'] + $id),'Pending denied');
$assert(!AdminLogin::connected(['environment_id'=>wp_generate_uuid4()] + $id),'Wrong environment denied');
ob_start();
\SiteConnector\Agent\Connection::render();
$ui = ob_get_clean();
$assert(!str_contains($ui,'enable_login') && !str_contains($ui,'disable_login'),'No local toggle');
$assert(AdminLogin::compatible(),'Core WordPress auth stack');
$extraPlugin = static fn ($plugins) => array_merge($plugins, ['migration/migration.php']);
$customTheme = static fn () => 'agency-child';
add_filter('option_active_plugins', $extraPlugin);
add_filter('stylesheet', $customTheme);
try {
    $assert(AdminLogin::compatible(), 'Unrelated plugin and child theme allowed');
    add_filter('wp_authenticate_user', '__return_false');
    try {
        $assert(!AdminLogin::compatible(), 'Authentication requirements still apply');
    } finally {
        remove_filter('wp_authenticate_user', '__return_false');
    }
} finally {
    remove_filter('stylesheet', $customTheme);
    remove_filter('option_active_plugins', $extraPlugin);
}
$assert(AdminLogin::administrator()->ID === $admin['user_id'],'Oldest administrator');
$welcome = wp_insert_user(['user_login'=>'Welcome','user_pass'=>wp_generate_password(),'role'=>'administrator']);
$dev = wp_insert_user(['user_login'=>'developer','user_pass'=>wp_generate_password(),'role'=>'subscriber']);
$assert(AdminLogin::administrator()->ID === $welcome,'Only eligible administrators');
(new WP_User($dev))->set_role('administrator');
$assert(AdminLogin::administrator()->ID === $dev,'Developer priority');
wp_set_current_user(0);
$attempt = bin2hex(random_bytes(32));
$secret = bin2hex(random_bytes(32));
$state = AdminLogin::state($attempt,$secret);
$assert(!AdminLogin::finish($id,$attempt,$state,bin2hex(random_bytes(32))),'Wrong browser');
$seen = [];
add_filter('pre_http_request',static function($pre,$args,$url) use ($hubSeed,$base,$pair,$public,&$seen) {
    $route = '/agent/v1/login/exchange';
    if ($url !== 'https://api.plainbase.fyi'.$route) return $pre;
    $m = json_decode($args['body'],true);
    $body = SignedMessage::verify($route,$m,$public);
    $ref=hash('sha256',$body['attempt']);
    if (isset($seen[$ref][$body['action']])) return new WP_Error('used');
    $seen[$ref][$body['action']]=true;
    $response = SignedMessage::sign($route,$base+$pair+['action'=>$body['action'],'reference'=>$ref,'actor'=>19,'status'=>'connected','expires'=>time()+55],$hubSeed,$m['nonce']);
    return ['response'=>['code'=>200,'message'=>'OK'],'headers'=>[],'cookies'=>[],'body'=>json_encode($response)];
},10,3);
$manager=WP_Session_Tokens::get_instance($dev);
$ordinary=$manager->create(time()+86400);
add_action('set_auth_cookie',static function($cookie,$expire,$expiration,$uid,$scheme,$token)use(&$issued){$issued=$token;},10,6);
$assert(!AdminLogin::connected(['seed'=>base64_encode(random_bytes(32))] + $id),'Changed key denied');
$interrupted = bin2hex(random_bytes(32));
$disconnect = static function ($response, $args, $url) use ($id) {
    if ($url === 'https://api.plainbase.fyi/agent/v1/login/exchange') {
        update_option('site_connector_v2_identity', ['status'=>'revoked'], false);
        // Simulate a separate request still holding the old identity in its cache.
        wp_cache_set('site_connector_v2_identity', $id, 'options');
    }
    return $response;
};
add_filter('pre_http_request', $disconnect, 20, 3);
try {
    $assert(!AdminLogin::finish($id, $interrupted, AdminLogin::state($interrupted, $secret), $secret), 'Revoked during exchange');
    $assert(!isset($seen[hash('sha256', $interrupted)]['issued']), 'No issuance after disconnect');
} finally {
    remove_filter('pre_http_request', $disconnect, 20);
    wp_cache_delete('site_connector_v2_identity', 'options');
    update_option('site_connector_v2_identity', $id, false);
}

$failed = bin2hex(random_bytes(32));
$failedRef = hash('sha256', $failed);
$failCookie = static function () { throw new RuntimeException('Cookie failure'); };
$previousFilter = has_filter('auth_cookie_expiration');
add_action('set_auth_cookie', $failCookie, 20);
try {
    AdminLogin::finish($id, $failed, AdminLogin::state($failed, $secret), $secret);
    $assert(false, 'Cookie failure ignored');
} catch (RuntimeException $e) {
    if ($e->getMessage() !== 'Cookie failure') throw $e;
} finally {
    remove_action('set_auth_cookie', $failCookie, 20);
}
$assert(!$manager->verify($issued) && $manager->verify($ordinary), 'Only failed session removed');
$assert(!get_option('site_connector_login_session_'.$failedRef), 'No failed session record');
$assert(!wp_next_scheduled('site_connector_login_expire', [$failedRef]), 'No failed session event');
$assert(has_filter('auth_cookie_expiration') === $previousFilter && !is_user_logged_in(), 'Login state restored');

$assert(AdminLogin::finish($id,$attempt,$state,$secret) && get_current_user_id()===$dev,'Hub session issued');
$assert($manager->verify($issued) && $manager->get($issued)['expiration'] <= time()+3600,'One hour cap');
wp_set_current_user(0);
try {
    AdminLogin::finish($id,$attempt,$state,$secret);
    $assert(false,'Replay accepted');
} catch (RuntimeException $e) {
    if ($e->getMessage() !== '') throw $e;
}
$ref=hash('sha256',$attempt);
$assert($call('login/revoke',$pair+['reference'=>$ref],200)['reference']===$ref,'Signed revoke');
$assert(!$manager->verify($issued) && $manager->verify($ordinary),'Ordinary session preserved');
add_filter('authenticate','__return_false');
$assert(!AdminLogin::compatible(),'Unknown login filter');
remove_filter('authenticate','__return_false');
$attempt = bin2hex(random_bytes(32));
$assert(AdminLogin::finish($id,$attempt,AdminLogin::state($attempt,$secret),$secret),'Second login');
$call('connection', $pair + ['status' => 'revoked'], 200);
$assert(!AdminLogin::connected($id),'Old identity denied after revocation');
$assert(!$manager->verify($issued) && $manager->verify($ordinary),'Disconnect revokes only Hub sessions');
wp_set_current_user($admin['user_id']);
echo "One-click login scenarios passed\n";
