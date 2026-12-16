<?php
// Only included from the disposable, offline pairing fixture.
(function () use ($call, $assert, $pair) {
    $original = get_current_user_id();
    wp_set_current_user(0);
    $slug = 'sc-test-theme';
    $dir = get_theme_root().'/'.$slug;
    mkdir($dir);
    $style = "/*\nTheme Name: Example\nVersion: ";
    file_put_contents($dir.'/style.css', $style."1.0\n*/");
    file_put_contents($dir.'/index.php', '<?php');
    wp_clean_themes_cache();
    $before = get_stylesheet();
    $themeUrl = 'https://downloads.wordpress.org/theme/sc-test-theme.2.0.zip';
    $coreUrl = 'https://downloads.wordpress.org/release/wordpress-9.9.1.zip';
    $http = static function ($pre,$args,$url) use ($slug,$themeUrl,$coreUrl) {
        if (str_contains($url,'/themes/update-check/')) {
            $data = ['themes'=>[$slug=>['theme'=>$slug,'new_version'=>'2.0','package'=>$themeUrl,'url'=>'https://example.com/']],'no_update'=>[],'translations'=>[]];
        } elseif (str_contains($url,'/core/version-check/')) {
            $data = ['offers'=>[['response'=>'upgrade','current'=>'9.9.1','version'=>'9.9.1','locale'=>'en_US','download'=>$coreUrl,
                'packages'=>['full'=>$coreUrl,'no_content'=>$coreUrl,'new_bundled'=>false,'partial'=>false,'rollback'=>false],
                'php_version'=>'7.4','mysql_version'=>'5.5','new_bundled'=>'6.0','partial_version'=>'']],'translations'=>[]];
        } else {
            return $pre;
        }
        return ['response'=>['code'=>200],'headers'=>[],'body'=>json_encode($data)];
    };
    $downloads = 0;
    $download = static function ($pre,$url) use ($themeUrl,$coreUrl,$style,$slug,&$downloads) {
        if (!in_array($url,[$themeUrl,$coreUrl],true)) return $pre;
        $downloads++;
        $path = wp_tempnam('component.zip');
        $zip = new ZipArchive();
        $zip->open($path,ZipArchive::CREATE | ZipArchive::OVERWRITE);
        if ($url === $themeUrl) {
            $zip->addFromString($slug.'/style.css',$style."2.0\n*/");
            $zip->addFromString($slug.'/index.php','<?php');
        } else {
            // Repackage the container's own core. Only the version label changes.
            foreach (['wp-admin','wp-includes'] as $tree) {
                $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(ABSPATH.$tree, FilesystemIterator::SKIP_DOTS));
                foreach ($files as $file) {
                    $rel = substr($file->getPathname(),strlen(ABSPATH));
                    if ($rel==='wp-includes/version.php') {
                        $zip->addFromString('wordpress/'.$rel,str_replace("'".get_bloginfo('version')."'","'9.9.1'",file_get_contents($file->getPathname())));
                    } else {
                        $zip->addFile($file->getPathname(),'wordpress/'.$rel);
                    }
                }
            }
            $zip->addFile(ABSPATH.'readme.html','wordpress/readme.html');
            foreach (glob(ABSPATH.'*.php') as $file) {
                if (basename($file)!=='wp-config.php') $zip->addFile($file,'wordpress/'.basename($file));
            }
        }
        $zip->close();
        return $path;
    };
    add_filter('pre_http_request',$http,PHP_INT_MAX,3);
    add_filter('upgrader_pre_download',$download,10,2);
    $send = static fn($plan)=>$call('jobs/plugin-action',$plan+$pair+['expires'=>time()+300,'job_id'=>wp_generate_uuid4()],200)['outcome'];
    $theme = ['action'=>'theme-update','slug'=>$slug,'stylesheet'=>$before,'template'=>get_template(),'version'=>'1.0','to'=>'2.0'];
    $assert($send(['to'=>'3.0']+$theme)==='changed','Changed theme offer');
    $assert($send(['stylesheet'=>'changed']+$theme)==='changed','Changed active theme');
    $result = $send($theme);
    $assert($result==='applied' && wp_get_theme($slug)->get('Version')==='2.0' && get_stylesheet()===$before,'Theme result '.$result);
    $core = ['action'=>'core-update','version'=>get_bloginfo('version'),'to'=>'9.9.1'];
    $assert($send(['to'=>'9.9.2']+$core)==='changed','Changed core offer');
    $assert($downloads===1,'Unexpected package');
    $result = $send($core);
    $assert($result==='applied' && $downloads===2,'Core result '.$result.' downloads '.$downloads);
    remove_filter('upgrader_pre_download',$download);
    remove_filter('pre_http_request',$http,PHP_INT_MAX);
    wp_set_current_user($original);
    echo "Offline theme and core upgrades passed\n";
})();
