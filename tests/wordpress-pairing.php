<?php

use SiteConnector\Agent\Connection;
use SiteConnector\Agent\SignedMessage;

if (PHP_SAPI !== 'cli' || getenv('DISPOSABLE_WORDPRESS_TEST') !== 'yes') {
    exit(1);
}
$assert = static function ($ok, $label) {
    if (!$ok) {
        throw new RuntimeException($label);
    }
};
$identity = static fn () => get_option('site_connector_v2_identity');
$assert($identity()['status'] === 'unpaired' && wp_next_scheduled('site_connector_v2_register'), 'First activation');
$register = '/agent/v1/registrations';
add_filter('pre_http_request', static function ($pre, $args, $url) use ($register, $hubSeed, $assert) {
    if ($url !== 'https://api.plainbase.fyi'.$register) {
        return $pre;
    }
    $m = json_decode($args['body'], true);
    $body = SignedMessage::verify($register, $m, $m['public']);
    $assert(!isset($body['seed']) && !isset($body['inventory']) && count($body) === 5, 'Minimal registration');
    $response = SignedMessage::sign($register, ['installation_id' => $body['installation_id'],'status' => $body['action'] === 'disconnect' ? 'revoked' : 'pending'], $hubSeed, $m['nonce']);
    return ['response' => ['code' => 200,'message' => 'OK'],'headers' => [],'cookies' => [],'body' => json_encode($response)];
}, 10, 3);
Connection::send();
$id = $identity();
$assert($id['status'] === 'pending', 'Pending');
$base = ['installation_id' => $id['installation_id'],'home_url' => $id['urls'][0],'site_url' => $id['urls'][1]];
$public = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair(base64_decode($id['seed']))));
$call = static function ($op, $extra, $expected, $message = null) use ($hubSeed, $assert, $base, $public) {
    $route = '/site-connector/v2/'.$op;
    $message ??= SignedMessage::sign($route, $extra + $base, $hubSeed);
    $r = new WP_REST_Request('POST', $route);
    $r->set_header('Content-Type', 'application/json');
    $r->set_body(json_encode($message));
    $res = rest_do_request($r);
    $assert($res->get_status() === $expected, $op.' expected '.$expected.' received '.$res->get_status());
    if ($expected === 200) {
        return SignedMessage::verify($route, $res->get_data(), $public, $message['nonce']);
    }
};
$pair = ['environment_id' => wp_generate_uuid4(),'site_id' => wp_generate_uuid4()];
$call('inventory', $pair, 403);
$challenge = SignedMessage::sign('/site-connector/v2/challenge', $base + ['challenge' => 'proof'], $hubSeed);
$assert($call('challenge', [], 200, $challenge)['challenge'] === 'proof', 'Proof');
$call('challenge', [], 403, $challenge);
$call('challenge', ['home_url' => 'https://other.example.com'], 403);
$call('connection', $pair + ['status' => 'connected'], 200);
$assert($identity()['status'] === 'connected', 'Connection');
$call('inventory', ['environment_id' => wp_generate_uuid4()] + $pair, 403);
$assert(isset($call('inventory', $pair, 200)['inventory']['plugins']), 'Inventory');
require __DIR__.'/wordpress-plugin-action.php';
require __DIR__.'/wordpress-plugin-update.php';
require __DIR__.'/wordpress-components.php';
$job = $pair + ['job_id'=>wp_generate_uuid4(),'step'=>0,'expires'=>time()+3600];
$start = $call('jobs/scan', $job, 200)['scan'];
$assert($start['id'] === $job['job_id'], 'Remote start');
$first = $call('jobs/scan', ['step'=>1]+$job, 200)['scan'];
$assert($first === $call('jobs/scan', ['step'=>1]+$job, 200)['scan'], 'Remote retry preserves checkpoint');
$call('jobs/scan', ['step'=>4]+$job,409);
require __DIR__.'/wordpress-login.php';
$call('inventory', $pair, 403);
Connection::activate();
$before = $identity();
update_option('home', 'https://example.com/sub');
Connection::init();
$assert($before['installation_id'] !== $identity()['installation_id'], 'New identity for changed URL');
Connection::disconnect();
Connection::init();
$assert($identity()['status'] === 'disconnected' && !isset($identity()['seed']),'Local disconnect');
echo "Connection scenarios passed\n";
