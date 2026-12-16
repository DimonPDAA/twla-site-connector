<?php
use SiteConnector\Agent\SignedMessage;

(function () use ($call,$assert,$hubSeed,$public,$pair,$base) {
    $originalUser = get_current_user_id();
    wp_set_current_user(0);
    $route = '/site-connector/v2/jobs/plugin-action';
    $file = 'sample-addon/sample.php';
    $make = static function ($name) use ($file) {
        $path = wp_tempnam('fixture.zip');
        $zip = new ZipArchive();
        $zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $zip->addFromString($file, "<?php\n/* Plugin Name: Test addon\nVersion: 1.0\n*/\n");
        if ($name) $zip->addFromString($name,'bad');
        $zip->close();
        $bytes = file_get_contents($path);
        unlink($path);
        return $bytes;
    };
    $upload = static function ($plan,$bytes) use ($base,$route,$pair,$hubSeed,$public,$assert) {
        $msg = SignedMessage::sign($route,$plan+$base+$pair,$hubSeed);
        $r = new WP_REST_Request('POST',$route);
        $r->set_header('Content-Type','application/zip');
        $r->set_header('X-Site-Connector-Message',base64_encode(json_encode($msg)));
        $r->set_body($bytes);
        $response = rest_do_request($r);
        $assert($response->get_status() === 200, 'ZIP signature');
        return SignedMessage::verify($route,$response->get_data(),$public,$msg['nonce'])['outcome'];
    };
    $plan = ['plugin_file'=>$file,'version'=>'1.0','slug'=>'sample-addon','expires'=>time()+300];
    $action = static fn($op,$extra=[])=>$call('jobs/plugin-action',['action'=>$op,'job_id'=>wp_generate_uuid4()]+$extra+$plan+$pair,200)['outcome'];
    $bytes = $make(null);
    $job = ['action'=>'upload','sha256'=>hash('sha256',$bytes),'job_id'=>wp_generate_uuid4()]+$plan;
    $assert($upload(['job_id'=>wp_generate_uuid4()]+$job,$bytes.'x')==='invalid','ZIP hash');
    $bad = $make('sample-addon/../other.php');
    $assert($upload(['job_id'=>wp_generate_uuid4(),'sha256'=>hash('sha256',$bad)]+$job,$bad)==='blocked','Unsafe ZIP');
    $result = $upload($job,$bytes);
    $assert($result==='applied' && !is_plugin_active($file),'ZIP install '.$result);
    $assert($upload($job,$bytes)==='duplicate','Replay');
    $assert($upload(['job_id'=>wp_generate_uuid4()]+$job,$bytes)==='changed','No overwrite');
    $assert($action('activate',['version'=>'0.9'])==='changed','Stale');
    $assert($action('activate')==='applied' && is_plugin_active($file),'Activate');
    $assert($action('delete')==='changed','Refuse active deletion');
    $assert($action('deactivate',['plugin_file'=>'site-connector/site-connector.php','version'=>'0.9.0'])==='changed','Self protection');
    $r = $action('deactivate');
    $assert($r==='applied' && !is_plugin_active($file),'Deactivate '.$r);
    $r = $action('delete');
    $assert($r==='applied' && !file_exists(WP_PLUGIN_DIR.'/'.$file),'Delete '.$r);
    $api = static fn($pre,$op)=>$op==='plugin_information' ? (object)['slug'=>'sample-addon','version'=>'1.0','download_link'=>'https://downloads.wordpress.org/plugin/sample-addon.1.0.zip'] : $pre;
    $http = static function ($pre,$args,$url) use ($bytes) {
        if ($url!=='https://downloads.wordpress.org/plugin/sample-addon.1.0.zip') return $pre;
        file_put_contents($args['filename'],$bytes);
        return ['response'=>['code'=>200],'headers'=>[],'body'=>''];
    };
    add_filter('plugins_api',$api,10,2);
    add_filter('pre_http_request',$http,PHP_INT_MAX,3);
    $r = $action('install');
    $assert($r==='applied','Directory install '.$r);
    $assert($action('delete')==='applied','Cleanup');
    remove_filter('plugins_api',$api);
    remove_filter('pre_http_request',$http,PHP_INT_MAX);
    wp_set_current_user($originalUser);
    echo "Signed private ZIP, directory install and plugin lifecycle passed\n";
})();
