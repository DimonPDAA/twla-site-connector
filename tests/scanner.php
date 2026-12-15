<?php
if (PHP_SAPI !== 'cli') exit;
define('ABSPATH', sys_get_temp_dir().'/site-scan-'.bin2hex(random_bytes(4)).'/');
mkdir(ABSPATH); mkdir(ABSPATH.'wp-content');mkdir(ABSPATH.'wp-content/uploads');
$GLOBALS['opts'] = ['site_connector_scan' => ['status'=>'running', 'id'=>'legacy']];
register_shutdown_function(static function () {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(ABSPATH, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($files as $file) {
        if ($file->isLink() || !$file->isDir()) unlink($file->getPathname());
        else rmdir($file->getPathname());
    }
    rmdir(ABSPATH);
    if (isset($GLOBALS['outside'])) unlink($GLOBALS['outside']);
});
function get_option($k,$d=false) {return $GLOBALS['opts'][$k]??$d;}
function update_option($k,$v,...$args) {$GLOBALS['opts'][$k]=$v;}
function add_option($k,$v,...$args) {if(isset($GLOBALS['opts'][$k]))return false;$GLOBALS['opts'][$k]=$v;return true;}
function delete_option($k) {unset($GLOBALS['opts'][$k]);}
function get_core_checksums(...$args) {if(array_key_exists('checksums_override',$GLOBALS))return $GLOBALS['checksums_override'];return ['index.php'=>md5('original'), 'large.js'=>md5(str_repeat('x',2097153)), 'missing.php'=>md5('missing')];}
function get_locale() {return 'en_US';}
function get_bloginfo($key) {return '7.1';}
function get_plugins() {return ['sample/sample.php'=>['Name'=>'Sample','Version'=>'1.0']];}
function get_transient($key) {return false;}
function set_transient(...$args) {}
function wp_remote_get(...$args) {return ['response'=>['code'=>200],'body'=>json_encode(['plugin'=>'sample','version'=>'1.0','files'=>['sample.php'=>['md5'=>[md5('original plugin'),md5('alternate original')]],'clean.php'=>['md5'=>[md5('other original'),md5('clean plugin')]]]])];}
function is_wp_error($value) {return false;}
function wp_remote_retrieve_response_code($r) {return $r['response']['code'];}
function wp_remote_retrieve_body($r) {return $r['body'];}
function wp_generate_uuid4() {return 'test-id';}
use SiteConnector\Agent\IntegrityScanner;
require __DIR__.'/../src/IntegrityScanner.php';
function check($ok,$label) {if(!$ok)throw new RuntimeException($label);}
file_put_contents(ABSPATH.'index.php','modified');
file_put_contents(ABSPATH.'large.js',str_repeat('x',2097153));
// Exercise the size limit even when Windows cannot create symlinks.
file_put_contents(ABSPATH.'wp-content/unknown.js',str_repeat('x',2097153));
file_put_contents(ABSPATH.'wp-content/uploads/test.php', '<?php /* inert */');
file_put_contents(ABSPATH.'wp-content/custom.php', '<?php /* eval(base64_decode("test")); */');
file_put_contents(ABSPATH.'wp-content/combination.php', '<?php eval(base64_decode("dGVzdA=="));');
$outside=tempnam(sys_get_temp_dir(),'outside');file_put_contents($outside,'secret');$linked=@symlink($outside,ABSPATH.'wp-content/leak.php');
if (!$linked) echo "Symlink test skipped\n";
mkdir(ABSPATH.'wp-content/plugins',0775,true);mkdir(ABSPATH.'wp-content/plugins/sample');file_put_contents(ABSPATH.'wp-content/plugins/sample/sample.php','modified plugin');file_put_contents(ABSPATH.'wp-content/plugins/sample/clean.php','clean plugin');
IntegrityScanner::start();
$start=IntegrityScanner::start();check($start['id']==='test-id','running scan is idempotent');
for($i=0;$i<100;$i++){ $s=IntegrityScanner::step();if($s['status']!=='running')break; }
check($s['status']==='completed','bounded scan completes');
$found=array_column($s['findings'],'reason','path');
check(!isset($found['large.js']),'large official files are verified using streaming checksums');
check($s['integrity']['core']['checked']===2,'both core files checked');
check($s['integrity']['core']['matched']===1,'large original core file matches');
check($s['integrity']['core']['modified']===1,'modified core counter');
check($s['integrity']['core']['missing']===1,'missing core counter');
check($s['integrity']['plugins'][0]['matched']===1 && $s['integrity']['plugins'][0]['modified']===1,'plugin integrity tracked separately');
check(isset($found['missing.php']),'missing core file detected');
check(!isset($found['wp-content/plugins/sample/clean.php']),'any official checksum variant is accepted');
check(($found['wp-content/plugins/sample/sample.php']??'')==='Plugin checksum mismatch','plugin checksum mismatch detected');
check(isset($found['index.php']) && $found['index.php']==='Core checksum mismatch','modified core detected');
check(isset($found['wp-content/uploads/test.php']),'PHP in uploads detected');
check(!isset($found['wp-content/custom.php']),'comment does not trigger execution rule');
check(isset($found['wp-content/combination.php']),'suspicious chain detected without execution');
check(!isset($found['wp-content/leak.php']),'symlink not scanned');
check(file_get_contents($outside)==='secret','outside content intact');
check($s['skipped']>0,'skipped coverage counted');
check(!str_contains(json_encode($s),'dGVzdA'),'source content not returned');

file_put_contents(ABSPATH.'index.php','original');
file_put_contents(ABSPATH.'missing.php','missing');
file_put_contents(ABSPATH.'wp-content/plugins/sample/sample.php','original plugin');
unlink(ABSPATH.'wp-content/uploads/test.php');
unlink(ABSPATH.'wp-content/combination.php');
if ($linked) unlink(ABSPATH.'wp-content/leak.php');
IntegrityScanner::start();
for($i=0;$i<100;$i++){$s=IntegrityScanner::step();if($s['status']!=='running')break;}
check($s['integrity']['core']['matched']===3,'clean core fully matches including large files');
check($s['integrity']['plugins'][0]['matched']===2,'clean plugin fully matches');
check(count($s['findings'])===0,'clean scan has no findings');
$GLOBALS['checksums_override']=false;
mkdir(ABSPATH.'wp-admin');
file_put_contents(ABSPATH.'wp-admin/extra.php','<?php /* harmless */');
IntegrityScanner::start();
for($i=0;$i<100;$i++){$s=IntegrityScanner::step();if($s['status']!=='running')break;}
check(!$s['integrity']['core']['reference'],'missing core reference remains unverified');
check(!in_array('Unexpected PHP file in core directory',array_column($s['findings'],'reason'),true),'missing core reference does not misclassify core files');
echo "Scanner regression checks passed\n";
$before=$GLOBALS['opts'];
check(IntegrityScanner::status()['status']==='completed' && $before===$GLOBALS['opts'], 'read-only status');
check($before['site_connector_scan']['id']==='legacy', 'separate state');
