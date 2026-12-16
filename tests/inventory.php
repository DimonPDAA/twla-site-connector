<?php
if (PHP_SAPI !== 'cli') exit;
use SiteConnector\Agent\InventoryService;
require __DIR__.'/scanner.php';
require __DIR__.'/../src/InventoryService.php';
define('HOUR_IN_SECONDS', 3600);
mkdir(ABSPATH.'wp-admin/includes');
touch(ABSPATH.'wp-admin/includes/plugin.php');
touch(ABSPATH.'wp-admin/includes/update.php');
function get_site_option($key, $default) { return $GLOBALS['options'][$key] ?? $default; }
function is_plugin_active($file) { return true; }
function get_site_transient($key) { return $GLOBALS['cache'][$key] ?? false; }
$wp_db_version = 5;
function wp_get_theme() {
    return new class {
        public function get_template() { return 'parent'; }
        public function get_stylesheet() { return 'test'; }
        public function get($field) { return $field; }
    };
}
function wp_get_themes() { return [wp_get_theme()]; }
$empty = InventoryService::collect();
check($empty['cache_status']['plugins']==='unknown', 'missing updates cache');
$file = 'sample/sample.php';
$cache['update_plugins'] = (object)['last_checked'=>time(), 'response'=>[]];
$cache['update_core'] = (object)['last_checked'=>time()-86400, 'updates'=>[]];
$cache['update_themes'] = (object)['last_checked'=>time()];
$data = InventoryService::collect();
check($data['cache_status']===['core'=>'stale','plugins'=>'fresh','themes'=>'unknown'], 'cache age and shape');
check($data['plugins'][0]['plugin_file']===$file && $data['plugins'][0]['available']===null, 'no offer');
$cache['update_plugins']->response[$file] = (object)['new_version'=>'2.0','package'=>'private'];
check($data['plugins'][0]['auto_update'] === false, 'auto update defaults off');
$options['auto_update_plugins'] = [$file];
$updated = InventoryService::collect();
check($updated['plugins'][0]['auto_update'] === true, 'auto update preference included');
check($updated['plugins'][0]['available']==='2.0' && !str_contains(json_encode($updated),'private'), 'offer excludes source URL');
echo "Inventory checks passed\n";
