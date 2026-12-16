<?php
(function () use ($assert, $call, $pair) {
    $file = 'sc-example/sc-example.php';
    $dir = WP_PLUGIN_DIR.'/sc-example';
    mkdir($dir);
    $source = "<?php\n/* Plugin Name: Example\nVersion: ";
    $url = 'https://downloads.wordpress.org/plugin/sc-example.2.zip';
    $api = static function ($pre, $args, $endpoint) use ($file, $url) {
        if (!str_contains($endpoint, '/plugins/update-check/')) {
            return $pre;
        }
        $offer = ['plugin'=>$file,'slug'=>'sc-example','new_version'=>'2.0','package'=>$url];
        return ['response'=>['code'=>200],'body'=>json_encode(['plugins'=>[$file=>$offer],'no_update'=>[],'translations'=>[]])];
    };
    $downloads = 0;
    $zip = static function ($pre, $package) use ($source, $file, $url, &$downloads) {
        if ($package !== $url) {
            return $pre;
        }
        ++$downloads;
        $path = wp_tempnam('example.zip');
        $archive = new ZipArchive();
        $archive->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        $archive->addFromString($file, $source."2.0\n*/");
        $archive->close();
        return $path;
    };
    add_filter('pre_http_request', $api, PHP_INT_MAX, 3);
    add_filter('upgrader_pre_download', $zip, 10, 2);
    $send = static fn ($job) => $call('jobs/plugin-update', $job + $pair, 200)['outcome'];
    $protected = ['job_id'=>wp_generate_uuid4(),'plugin_file'=>'site-connector/other.php','from'=>'1','to'=>'2','active'=>false,'expires'=>time()+300];
    $assert($send($protected) === 'invalid', 'Connector directory protected');
    foreach ([false,true] as $active) {
        file_put_contents(WP_PLUGIN_DIR.'/'.$file, $source."1.0\n*/");
        wp_clean_plugins_cache();
        if ($active) {
            $assert(!is_wp_error(activate_plugin($file)), 'Activation');
        }
        $plan = ['plugin_file'=>$file,'from'=>'1.0','to'=>'2.0','active'=>$active,'expires'=>time()+300];
        $assert($send(['job_id'=>wp_generate_uuid4(),'to'=>'3.0']+$plan) === 'changed', 'Stale offer');
        $assert($send(['job_id'=>wp_generate_uuid4(),'active'=>!$active]+$plan) === 'changed', 'Activation changed');
        $assert($send(['job_id'=>wp_generate_uuid4(),'expires'=>time()-1]+$plan) === 'invalid', 'Expired step');
        if (!$active) {
            $identity = get_option('site_connector_v2_identity');
            $disconnect = static function ($pre, $args, $url) {
                if (str_contains($url, '/plugins/update-check/')) {
                    update_option('site_connector_v2_identity', ['status'=>'disconnected'], false);
                }
                return $pre;
            };
            add_filter('pre_http_request', $disconnect, 1, 3);
            $outcome = $send(['job_id'=>wp_generate_uuid4()]+$plan);
            remove_filter('pre_http_request', $disconnect, 1);
            update_option('site_connector_v2_identity', $identity, false);
            $assert($outcome==='changed' && $downloads===0, 'Disconnect during offer refresh stops update');
        }
        $job = ['job_id'=>wp_generate_uuid4()]+$plan;
        $result = $send($job);
        $assert($result === 'updated', 'Upgrade result '.$result);
        $assert($send($job) === 'duplicate', 'Repeated job');
        $assert(is_plugin_active($file) === $active, 'Unexpected activation change');
        $plugins = $call('inventory', $pair, 200)['inventory']['plugins'];
        $assert(array_column($plugins,'version','plugin_file')[$file] === '2.0', 'Inventory');
    }
    $assert($downloads === 2, 'Unexpected download');
    deactivate_plugins($file);
    unlink(WP_PLUGIN_DIR.'/'.$file);
    rmdir($dir);
    remove_filter('pre_http_request', $api, PHP_INT_MAX);
    remove_filter('upgrader_pre_download', $zip);
    wp_clean_plugins_cache();
    echo "Active and inactive plugin upgrades verified\n";
})();
