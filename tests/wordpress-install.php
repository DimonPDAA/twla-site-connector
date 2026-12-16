<?php
if (PHP_SAPI !== 'cli' || getenv('DISPOSABLE_WORDPRESS_TEST') !== 'yes') exit(1);
if (file_exists('/var/www/html/wp-content/plugins/site-connector/site-connector.php')) exit(1);
define('WP_ADMIN',true);
define('WP_INSTALLING',true);
define('WP_HTTP_BLOCK_EXTERNAL',true);
define('DISABLE_WP_CRON',true);
define('FS_METHOD','direct');
$_SERVER['HTTPS']='on';
$_SERVER['HTTP_HOST']='example.com';
$_SERVER['REQUEST_URI']='/wp-admin/';
require '/var/www/html/wp-load.php';
require_once ABSPATH.'wp-admin/includes/upgrade.php';
require_once ABSPATH.'wp-admin/includes/file.php';
require_once ABSPATH.'wp-admin/includes/plugin.php';
add_filter('pre_wp_mail','__return_true');
if (is_blog_installed()) throw new RuntimeException('Requires an empty test database.');
$admin=wp_install('Preview','tester','admin@example.com',false,'',wp_generate_password(32));
wp_set_current_user($admin['user_id']);
wp_installing(false);
WP_Filesystem();
$releaseDir = $argv[1] ?? throw new RuntimeException('Missing signed release directory');
$r=unzip_file($releaseDir.'/site-connector.zip',WP_PLUGIN_DIR);
if($r!==true) throw new Exception($r->get_error_message());
$file='site-connector/site-connector.php';
$testWordfence=($argv[2]??'')==='--wordfence';
$testPairing=$testWordfence || ($argv[2]??'')==='--pairing';
if ($testPairing) {
    // Only the unpacked disposable copy trusts the temporary fixture key.
    $hubSeed=random_bytes(32);
    $public=base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($hubSeed)));
    $connection=WP_PLUGIN_DIR.'/site-connector/src/Connection.php';
    file_put_contents($connection,preg_replace("/const PUBLIC_KEY = '[^']+';/","const PUBLIC_KEY = '".$public."';",file_get_contents($connection)));
}
wp_clean_plugins_cache();
$r=activate_plugin($file);
if(is_wp_error($r))throw new Exception($r->get_error_message());
if(!is_plugin_active($file))throw new Exception('Inactive');
$inventory=SiteConnector\Agent\InventoryService::collect();
if(!in_array($file,array_column($inventory['plugins'],'plugin_file'),true))throw new Exception('Missing plugin');
ob_start();
SiteConnector\Agent\ToolsPage::render();
$html=ob_get_clean();
if(!str_contains($html,'Start scan'))throw new Exception('Tools page failed');
echo "WordPress ".get_bloginfo('version')." PHP ".PHP_VERSION." ZIP activation and Tools page passed\n";
$s=SiteConnector\Agent\IntegrityScanner::start();
for($i=0;$i<250 && $s['status']==='running';$i++)$s=SiteConnector\Agent\IntegrityScanner::step();
echo json_encode(array_intersect_key($s,array_flip(['status','scanned','skipped','errors'])))."\n";
if ($s['status']!=='completed')throw new Exception('Scan incomplete');
define('SITE_CONNECTOR_DISPOSABLE_TEST',true);

if ($testWordfence) {
    $version = $argv[3] ?? '9.2.1';
    if (!preg_match('/^\d+\.\d+\.\d+$/D', $version)) throw new RuntimeException('Invalid fixture version');
    $result = unzip_file('/preview/dist/wordfence.'.$version.'.zip', WP_PLUGIN_DIR);
    if ($result !== true) throw new RuntimeException('Missing Wordfence fixture');
    wp_clean_plugins_cache();
    if (is_wp_error(activate_plugin('wordfence/wordfence.php'))) throw new RuntimeException('Wordfence activation');
    $identity = get_option('site_connector_v2_identity');
    $identity['environment_id'] = wp_generate_uuid4();
    $identity['site_id'] = wp_generate_uuid4();
    $identity['status'] = 'connected';
    update_option('site_connector_v2_identity', $identity, false);
    file_put_contents('/tmp/sc-disposable-hub', $hubSeed);
    exit;
}
require __DIR__.($testPairing?'/wordpress-pairing.php':'/wordpress-update.php');
