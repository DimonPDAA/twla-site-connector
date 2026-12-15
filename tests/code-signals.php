<?php
if (PHP_SAPI !== 'cli') exit;
// Reuse the real scanner fixture and its integrity regressions.
require __DIR__.'/scanner.php';

$fixtures = [
    'wp-content/evaluate.php' => ["<?php\n// harmless heading\neval(\$payload);", 'php.eval', 3, 'medium'],
    'wp-content/encoded.php' => ["<?php\n\neval(base64_decode('aW5lcnQ='));", 'php.encoded_execution', 3, 'high'],
    'wp-content/request.php' => ["<?php\nsystem(\$_POST['command']);", 'php.request_execution', 2, 'high'],
    'wp-content/include.php' => ["<?php\nrequire(\$_GET['path']);", 'php.request_include', 2, 'high'],
    'wp-content/callable.php' => ["<?php\n\$fn = \$_POST['handler'];\n\$fn('inert');", 'php.request_callable', 2, 'medium'],
    'wp-content/inline.php' => ["<h1>Heading</h1>\n<script>eval(atob('aW5lcnQ='));</script>\n<?php /* harmless */", 'js.encoded_execution', 2, 'high'],
    'wp-content/inline.html' => ["<h1>Heading</h1>\n<script>document.write(atob('aW5lcnQ='));</script>", 'js.encoded_document_write', 2, 'medium'],
    'wp-content/hidden.php' => ["<?php /* harmless */ ?>\n<iframe src=\"https://unknown.example/\" style=\"display:none\"></iframe>", 'html.hidden_iframe', 2, 'medium'],
    'wp-content/uploads/photo.jpg' => ["GIF89a\n<?php echo 'inert';", 'file.disguised_php', 2, 'high'],
    'wp-content/uploads/icon.php.ico' => ["<?php /* inert */", 'file.disguised_php', 1, 'high'],
    'wp-content/payload.txt' => ["<?php\necho 'inert';", 'file.disguised_php', 1, 'medium'],
    'wp-content/late-frame.html' => ["<iframe src=\"https://video.example/\"></iframe>\n<iframe src=\"https://unknown.example/\" width=\"0\"></iframe>", 'html.hidden_iframe', 2, 'medium'],
    'wp-content/standalone.js' => ["// harmless\nFunction(String.fromCharCode(65));", 'js.encoded_execution', 2, 'high'],
    'wp-content/long.js' => ['const data = "'.str_repeat('x', 524288)."\";\neval(atob('aW5lcnQ='));", 'js.encoded_execution', 2, 'high'],
];
$negative = [
    'wp-content/ordinary.php' => '<?php $decoded = base64_decode($value); /* eval($value); */ $example = \'eval(base64_decode("example"));\';',
    'wp-content/ordinary.html' => '<!-- <script>eval(atob("example"));</script> --><script src="https://cdn.example/app.js"></script><iframe src="https://video.example/embed"></iframe>',
    'wp-content/ordinary.js' => '// eval(atob("example"));'."\n".'const example = \'eval(atob("example"));\';',
    'wp-content/example.txt' => 'Documentation example: <?php eval(base64_decode($example)); ?>',
    'wp-content/image.svg' => '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>',
    'wp-content/quote.php' => '<?php echo "eval(\$_GET[command]);";',
    'wp-content/method.php' => '<?php $object->eval($value); $object->exec($_GET["example"]);',
    'wp-content/regex.js' => 'const example = /eval(atob/;',
    'wp-content/incomplete-regex.js' => "const incomplete = /[eval(atob('example'));",
];
foreach ($fixtures as $path => $fixture) { file_put_contents(ABSPATH.$path, $fixture[0]); }
foreach ($negative as $path => $body) { file_put_contents(ABSPATH.$path, $body); }
mkdir(ABSPATH.'wp-content/plugins/site-connector');
copy(__DIR__.'/../src/IntegrityScanner.php', ABSPATH.'wp-content/plugins/site-connector/site-connector.php');
file_put_contents(ABSPATH.'wp-content/over-budget.php', str_repeat(' ', 2097153).'<?php eval($x);');
\SiteConnector\Agent\IntegrityScanner::start();
for ($i=0; $i<100; $i++) { $report = \SiteConnector\Agent\IntegrityScanner::step(); if ($report['status'] !== 'running') break; }
check($report['status'] === 'completed', 'code signal scan completes within existing bounds');
foreach ($fixtures as $path => $fixture) {
    $matches = array_values(array_filter($report['findings'], static function ($finding) use ($path, $fixture) {
        return $finding['path'] === $path && ($finding['rule'] ?? '') === $fixture[1];
    }));
    check(count($matches) === 1, $fixture[1].' detected exactly once at '.$path);
    check($matches[0]['line'] === $fixture[2], $fixture[1].' accurate source line');
    check($matches[0]['confidence'] === $fixture[3], $fixture[1].' evidence confidence');
    check($matches[0]['category'] === 'suspicious_code', 'code finding category');
}
foreach (array_keys($negative) as $path) {
    check(!array_filter($report['findings'], static function ($finding) use ($path) { return $finding['path'] === $path; }), 'no false alarm for '.$path);
}
check(!array_filter($report['findings'], static function ($finding) { return $finding['path'] === 'wp-content/over-budget.php'; }), 'content inspection remains bounded');
check(!array_filter($report['findings'], static function ($finding) { return $finding['path'] === 'wp-content/plugins/site-connector/site-connector.php'; }), 'scanner does not flag its own rule definitions');
check(!str_contains(json_encode($report), 'aW5lcnQ=') && !str_contains(json_encode($report), 'unknown.example'), 'no code or target contents in response');
check(file_get_contents(ABSPATH.'wp-content/uploads/photo.jpg') === $fixtures['wp-content/uploads/photo.jpg'][0], 'scanner does not mutate files');
echo "Code signal regression checks passed\n";
