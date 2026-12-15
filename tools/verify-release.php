<?php
use SiteConnector\Agent\Release;
if (PHP_SAPI !== 'cli') exit;
require __DIR__.'/../src/Release.php';
$dir = $argv[1] ?? throw new RuntimeException('Supply a release directory.');
$m = json_decode(file_get_contents($dir.'/latest.json'), true, 8, JSON_THROW_ON_ERROR);
$path = $dir.'/site-connector.zip';
if (!Release::verified($m) || hash_file('sha256', $path) !== $m['sha256']) throw new RuntimeException('Invalid release.');
$config = json_decode(file_get_contents(__DIR__.'/../release.json'), true, 16, JSON_THROW_ON_ERROR);
$zip = new ZipArchive();
if ($zip->open($path, ZipArchive::CHECKCONS) !== true || $zip->numFiles !== count($config['files'])) {
    throw new RuntimeException('Unexpected files.');
}
foreach ($config['files'] as $f) {
    $data = $zip->getFromName('site-connector/'.$f);
    if ($data !== str_replace("\r\n", "\n", file_get_contents(__DIR__.'/../'.$f))) throw new RuntimeException('Source mismatch: '.$f);
}
foreach (['version','url','requires','requires_php','sha256','signature','slug'] as $key) {
    $bad = $m;
    $bad[$key][0] = $bad[$key][0] === 'a' ? 'b' : 'a';
    if (Release::verified($bad)) throw new RuntimeException('Tampered field accepted: '.$key);
}
echo 'Verified signature, hash, contents and tamper checks for '.$m['version']."\n";
