<?php
// CLI only, on an isolated, disposable WordPress site with the release installed.
use SiteConnector\Agent\Release;
use SiteConnector\Agent\SelfUpdater;
if (PHP_SAPI !== 'cli' || !defined('SITE_CONNECTOR_DISPOSABLE_TEST') || !SITE_CONNECTOR_DISPOSABLE_TEST) exit;
require_once ABSPATH.'wp-admin/includes/class-wp-upgrader.php';
require_once ABSPATH.'wp-admin/includes/update.php';
$dir = $releaseDir;
$meta = json_decode(file_get_contents($dir.'/latest.json'), true, 8, JSON_THROW_ON_ERROR);
$zip = $dir.'/site-connector.zip';
$check = static function ($ok, $label) {
    if (!$ok) throw new RuntimeException($label);
};
$file = Release::FILE;
$target = WP_PLUGIN_DIR.'/'.$file;
$version = SelfUpdater::version();
$check($version === $meta['version'] && Release::verified($meta), 'Installed release');
$mode = 'ok';
add_filter('pre_http_request', static function ($pre, $args, $url) use (&$mode, $meta, $zip, $check) {
    $reply = ['response'=>['code'=>200,'message'=>'OK'], 'headers'=>[], 'cookies'=>[], 'body'=>''];
    if (str_contains($url, 'api.wordpress.org/plugins/update-check/')) {
        $reply['body'] = json_encode(['plugins'=>[], 'no_update'=>[], 'translations'=>[]]);
        return $reply;
    }
    if (!in_array($url,[Release::MANIFEST,$meta['url']],true)) return new WP_Error('offline');
    $check($args['redirection'] === 0, 'No redirects');
    if ($url === Release::MANIFEST) {
        if ($mode === 'signature') $meta['signature'] = base64_encode(str_repeat('X',64));
        if ($mode === 'redirect') $reply['response']['code'] = 302;
        $reply['body'] = json_encode($meta);
    } else {
        file_put_contents($args['filename'], $mode === 'corrupt' ? 'wrong' : file_get_contents($zip));
    }
    return $reply;
}, 10, 3);
$extra = ['plugin'=>$file,'type'=>'plugin','action'=>'update'];
$download = static fn($url) => apply_filters('upgrader_pre_download', false, $url, null, $extra);
$check(is_wp_error($download($meta['url'])), 'Reinstall rejected');
$check(apply_filters('upgrader_pre_download',false,$meta['url'],null,['plugin'=>'other/plugin.php']) === false, 'Foreign updates unaffected');
$before = file_get_contents($target);
$set = static function ($v) use ($before,$target,$version) {
    file_put_contents($target,str_replace('Version: '.$version,'Version: '.$v,$before));
    wp_clean_plugins_cache();
};
$set('99.0.0');
$check(is_wp_error($download($meta['url'])), 'Downgrade rejected');
$set('0.0.9');
foreach (['signature','redirect','corrupt'] as $mode) {
    $check(is_wp_error($download($meta['url'])), 'Blocked '.$mode);
}
$mode = 'ok';
$check(is_wp_error($download('https://example.com/other.zip')), 'Unexpected URL');
$check(WP_Upgrader::create_lock('site_connector_v2_maintenance',300), 'Acquire scan lock');
$check(is_wp_error($download($meta['url'])), 'Busy scan rejected');
WP_Upgrader::release_lock('site_connector_v2_maintenance');
wp_update_plugins();
$offer = get_site_transient('update_plugins')->response[$file] ?? null;
$check($offer && $offer->new_version === $version, 'Update via WordPress hooks');
$check(!in_array($file,(array)get_site_option('auto_update_plugins',[]),true), 'No forced opt-in');
// Background upgrades run in cron. Interactive upgrades rely on browser reactivation.
add_filter('wp_doing_cron', '__return_true');
$auto = new WP_Automatic_Updater();
$check(!$auto->should_update('plugin', $offer, WP_PLUGIN_DIR), 'Opt-out respected');
update_site_option('auto_update_plugins', [$file]);
$check($auto->should_update('plugin', $offer, WP_PLUGIN_DIR), 'Opt-in recognised');
$skin = new Automatic_Upgrader_Skin();
$upgrader = new Plugin_Upgrader($skin);
$r = $upgrader->upgrade($file);
if (is_wp_error($r)) throw new RuntimeException($r->get_error_message());
$check((bool)$r, 'Installer result');
$check(file_get_contents($target)===$before, 'Updated file bytes');
$check(is_plugin_active($file), 'Activation preserved');
echo "WordPress updater passed 0.0.9 header fixture -> $version, denial cases and plugin isolation\n";
