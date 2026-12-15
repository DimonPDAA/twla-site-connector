<?php
use SiteConnector\Agent\Release;
if (PHP_SAPI !== 'cli') exit;
$root = dirname(__DIR__);
require $root.'/src/Release.php';
$config = json_decode(file_get_contents($root.'/release.json'), true, 16, JSON_THROW_ON_ERROR);
$source = file_get_contents($root.'/site-connector.php');
$header = static function ($key) use ($source) {
    if (!preg_match('/^\s*\* '.preg_quote($key, '/').':\s*(\S+)\s*$/m', $source, $m)) {
        throw new RuntimeException('Missing header '.$key);
    }
    return $m[1];
};
$version = $header('Version');
$preview = ($argv[1] ?? '') === '--preview';
if ($argc !== 2 || (!$preview && $argv[1] !== 'v'.$version) || $header('Update URI') !== Release::BASE
    || $config['slug'].'/'.$config['main_file'] !== Release::FILE || !in_array($config['main_file'], $config['files'], true)
    || !preg_match('/^\d+\.\d+\.\d+$/D', $version)) {
    throw new RuntimeException('Check tag vX.Y.Z, slug, main file and Update URI.');
}
$dir = $root.'/dist/'.($preview ? 'preview' : $version);
if (!$preview && is_dir($dir)) throw new RuntimeException('Version directory exists. Never overwrite a release.');
if (!is_dir($dir) && !mkdir($dir, 0755, true)) throw new RuntimeException('Cannot create output directory.');
$path = $dir.'/site-connector.zip';
$zip = new ZipArchive();
if ($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) throw new RuntimeException('ZIP open failed.');
foreach ($config['files'] as $file) {
    $full = $root.'/'.$file;
    if (!preg_match('~^(?:site-connector\.php|src/[A-Za-z]+\.php|LICENSE|README\.md|NOTICE)$~D', $file)
        || is_link($full) || !is_file($full) || realpath($full) !== str_replace('/', DIRECTORY_SEPARATOR, $full)) {
        throw new RuntimeException('Invalid release file: '.$file);
    }
    $data = str_replace("\r\n", "\n", file_get_contents($full));
    if (!$zip->addFromString('site-connector/'.$file, $data)) throw new RuntimeException($file);
    $zip->setMtimeName('site-connector/'.$file, 946684800);
}
if (!$zip->close() || filesize($path) > Release::LIMIT) throw new RuntimeException('Invalid ZIP.');
$meta = [
    'slug' => $config['slug'], 'version' => $version,
    'url' => Release::BASE.'/'.$version.'/site-connector.zip',
    'requires' => $header('Requires at least'), 'requires_php' => $header('Requires PHP'),
    'sha256' => hash_file('sha256', $path),
];
if ($preview) {
    echo "Unsigned preview: $path\n";
    exit;
}
$seed = base64_decode(trim(stream_get_contents(STDIN)), true);
if (!is_string($seed) || strlen($seed) !== 32) throw new RuntimeException('Expected signing seed on stdin.');
$key = sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed));
sodium_memzero($seed);
$meta['signature'] = base64_encode(sodium_crypto_sign_detached(Release::payload($meta), $key));
sodium_memzero($key);
if (!Release::verified($meta)) throw new RuntimeException('Signature does not match the embedded public key.');
if (!file_put_contents($dir.'/latest.json', json_encode($meta, JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT|JSON_THROW_ON_ERROR)."\n")) {
    throw new RuntimeException('Manifest write failed.');
}
echo "Signed $version ".$meta['sha256']."\n";
