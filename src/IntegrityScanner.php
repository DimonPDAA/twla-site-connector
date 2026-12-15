<?php
namespace SiteConnector\Agent;

use DirectoryIterator;
use Exception;

final class IntegrityScanner
{
    public static function status()
    {
        return self::summary(get_option('site_connector_v2_scan', ['status' => 'idle']));
    }

    public static function start($job = null, $expires = null)
    {
        $existing = get_option('site_connector_v2_scan', []);
        if (($existing['status'] ?? '') === 'running') {
            return self::summary($existing);
        }
        if (!function_exists('get_core_checksums')) {
            require_once ABSPATH.'wp-admin/includes/update.php';
        }
        if (!function_exists('get_plugins')) {
            require_once ABSPATH.'wp-admin/includes/plugin.php';
        }
        $plugins = get_plugins();
        $checksums = get_core_checksums(get_bloginfo('version'), get_locale());
        $state = [
            'id' => $job ?? wp_generate_uuid4(), 'remote_expires' => $expires, 'status' => 'running', 'started' => time(),
            'finished' => null, 'scanned' => 0, 'skipped' => 0, 'findings' => [],
            'truncated' => false, 'errors' => [], 'plugins_verified' => 0, 'plugins_pending' => $plugins, 'plugins_total' => count($plugins), 'batches_processed' => 0, 'stack' => [['', 0]],
            'expected' => is_array($checksums) ? array_filter($checksums, static function ($path) { return strpos($path, 'wp-content/') !== 0; }, ARRAY_FILTER_USE_KEY) : [], 'seen' => [],
        ];
        $state['owners'] = array_fill_keys(array_keys($state['expected']), 'core');
        $state['integrity'] = [
            'core' => self::component('WordPress', 'wordpress', get_bloginfo('version')),
            'plugins' => [],
        ];
        $state['integrity']['core']['reference'] = !empty($state['expected']);
        $state['integrity']['core']['expected'] = count($state['expected']);
        foreach ($plugins as $file => $plugin) {
            $slug = dirname($file) === '.' ? basename($file, '.php') : dirname($file);
            $state['integrity']['plugins'][$file] = self::component($plugin['Name'] ?? $file, $slug, $plugin['Version'] ?? '');
        }
        if (!$checksums) {
            $state['errors'][] = 'Official core checksums unavailable';
        }
        update_option('site_connector_v2_scan', $state, false);
        return self::summary($state);
    }

    public static function remote(array $data)
    {
        $job = $data['job_id'] ?? '';
        $step = $data['step'] ?? null;
        $expires = $data['expires'] ?? null;
        if (!is_string($job) || !wp_is_uuid($job, 4) || !is_int($step) || $step < 0 || !is_int($expires)
            || $expires <= time() || $expires > time()+86460 || !function_exists('token_get_all')) {
            return new \WP_Error('invalid_scan', 'Invalid or expired scan request.', ['status'=>422]);
        }
        require_once ABSPATH.'wp-admin/includes/class-wp-upgrader.php';
        $lock = 'site_connector_v2_maintenance';
        if (!\WP_Upgrader::create_lock($lock, 300)) {
            return new \WP_Error('scan_busy', 'Scanner busy.', ['status'=>409]);
        }
        try {
            $s = get_option('site_connector_v2_scan', []);
            if (($s['id'] ?? '') !== $job) {
                if ($step !== 0 || (($s['status'] ?? '') === 'running' && ($s['remote_expires'] ?? PHP_INT_MAX) > time())) {
                    return new \WP_Error('scan_conflict', 'Another scan owns the checkpoint.', ['status'=>409]);
                }
                if (($s['status'] ?? '') === 'running') {
                    $s['status'] = 'expired';
                    update_option('site_connector_v2_scan', $s, false);
                }
                return self::start($job, $expires);
            }
            if ($s['remote_expires'] !== $expires || $step > $s['batches_processed']+1) {
                return new \WP_Error('scan_conflict', 'Unexpected scan step.', ['status'=>409]);
            }
            return $step > $s['batches_processed'] && $s['status'] === 'running' ? self::step() : self::summary($s);
        } finally {
            \WP_Upgrader::release_lock($lock);
        }
    }

    private static function finding(&$state, $path, $reason, $details = [])
    {
        if (count($state['findings']) >= 100) {
            $state['truncated'] = true;
            return;
        }
        $state['findings'][] = ['path' => $path, 'reason' => $reason] + $details;
    }

    private static function component($name, $slug, $version)
    {
        return ['name' => $name, 'slug' => $slug, 'version' => $version, 'reference' => false,
            'expected' => 0, 'checked' => 0, 'matched' => 0, 'modified' => 0, 'missing' => 0, 'unexpected' => 0];
    }

    private static function increment(&$state, $path, $counter)
    {
        if (!isset($state['integrity'])) {
            return;
        }
        $owner = $state['owners'][$path] ?? null;
        if ($owner === 'core') {
            $state['integrity']['core'][$counter]++;
        } elseif ($owner !== null && isset($state['integrity']['plugins'][$owner])) {
            $state['integrity']['plugins'][$owner][$counter]++;
        }
    }

    private static function isMissing($path)
    {
        $full = realpath(ABSPATH);
        foreach (explode('/', $path) as $part) {
            $full .= '/'.$part;
            if (is_link($full)) {
                return false;
            }
            if (!file_exists($full)) {
                return true;
            }
            if (is_dir($full) && !is_readable($full)) {
                return false;
            }
        }
        return false;
    }

    private static function inspect(&$state, $path, $full)
    {
        if (isset($state['expected'][$path])) {
            $state['seen'][$path] = true;
        }
        $size = filesize($full);
        if ($size === false || !is_readable($full)) {
            $state['skipped']++;
            return;
        }
        $verified = false;
        if (isset($state['expected'][$path]) && $size <= 20971520) {
            $actual = md5_file($full);
            if ($actual !== false) {
                $verified = true;
                self::increment($state, $path, 'checked');
                if (in_array($actual, (array) $state['expected'][$path], true)) {
                    self::increment($state, $path, 'matched');
                } else {
                    self::increment($state, $path, 'modified');
                    self::finding($state, $path, strpos($path, 'wp-content/plugins/') === 0 ? 'Plugin checksum mismatch' : 'Core checksum mismatch');
                }
            }
        }
        if ($size > 2097152) {
            if ($verified) {
                $state['scanned']++;
            } else {
                $state['skipped']++;
            }
            return;
        }
        $state['scanned']++;
        $php = preg_match('/\.(?:php\d*|phtml|inc|phar)$/i', $path);
        if ($path === 'wp-config.php') {
            return;
        }
        if ($php && strpos($path, 'wp-content/uploads/') === 0) {
            self::finding($state, $path, 'Executable PHP file in uploads');
        }
        if ($php && preg_match('~^wp-(admin|includes)/~', $path) && !isset($state['expected'][$path]) && $state['expected'] && !in_array('Official core checksums unavailable', $state['errors'], true)) {
            self::finding($state, $path, 'Unexpected PHP file in core directory');
            if (isset($state['integrity'])) {
                $state['integrity']['core']['unexpected']++;
            }
        }
        // Unreadable files count as skipped. Keep absolute paths out of the response.
        $bytes = @file_get_contents($full);
        if ($bytes === false) {
            $state['skipped']++;
            return;
        }
        self::inspectCode($state, $path, $bytes, (bool) $php);
    }

    private static function mask($text)
    {
        // Preserve byte offsets and line endings without keeping executable-looking examples.
        return preg_replace('/[^\r\n]/', ' ', $text);
    }

    private static function signal(&$state, $path, $bytes, $offset, $rule, $reason, $confidence)
    {
        foreach ($state['findings'] as $existing) {
            if ($existing['path'] === $path && ($existing['rule'] ?? null) === $rule) {
                return;
            }
        }
        self::finding($state, $path, $reason, [
            'rule' => $rule, 'category' => 'suspicious_code', 'confidence' => $confidence,
            'line' => substr_count(substr($bytes, 0, $offset), "\n") + 1,
        ]);
    }

    private static function inspectCode(&$state, $path, $bytes, $php)
    {
        $hasPhp = preg_match('/<\?(?:php\b|=)/i', $bytes);
        $code = '';
        $html = '';
        $quote = false;
        $openOffset = null;
        $offset = 0;
        if ($hasPhp) {
            foreach (token_get_all($bytes) as $token) {
                $text = is_array($token) ? $token[1] : $token;
                $id = is_array($token) ? $token[0] : null;
                if ($id === T_OPEN_TAG || $id === T_OPEN_TAG_WITH_ECHO) {
                    $openOffset = $openOffset === null ? $offset : $openOffset;
                }
                if (!is_array($token) && ($token === '"' || $token === '`')) {
                    $quote = !$quote;
                    $code .= self::mask($text);
                } else {
                    $code .= $quote || in_array($id, [T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE, T_START_HEREDOC, T_END_HEREDOC], true)
                        ? self::mask($text) : $text;
                }
                $html .= $id === T_INLINE_HTML ? $text : self::mask($text);
                $offset += strlen($text);
            }
            $uploads = strpos($path, 'wp-content/uploads/') === 0;
            $double = preg_match('/\.(?:php\d*|phtml|phar)\./i', $path);
            $plausiblePhp = $openOffset !== null && ($uploads || $double || trim(substr($bytes, 0, $openOffset)) === '');
            if (!$php && $openOffset !== null) {
                // Documentation examples embedded in text are not executable PHP files.
                if ($plausiblePhp) {
                    self::signal($state, $path, $bytes, $openOffset, 'file.disguised_php', 'PHP code in a non-PHP file', $uploads || $double ? 'high' : 'medium');
                }
            }
            $rules = [
                'php.encoded_execution' => ['/\b(?:eval|assert)\s*\(\s*\\\\?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i', 'Encoded data passed to code execution', 'high'],
                'php.request_execution' => ['/\b(?:eval|assert|system|exec|shell_exec|passthru)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b/i', 'Request input passed directly to code execution', 'high'],
                'php.request_include' => ['/\b(?:include|include_once|require|require_once)\s*(?:\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b/i', 'Request input used as an include path', 'high'],
                'php.request_callable' => ['/(\$[a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\];]{0,256}\]\s*;\s*\1\s*\(/', 'Callable taken from request input', 'medium'],
                'php.eval' => ['/\beval\s*\(/i', 'Dynamic code evaluation requires review', 'medium'],
            ];
            foreach ($rules as $rule => $definition) {
                // Method names such as $parser->eval() are not the PHP eval construct.
                $pattern = str_replace('/\\b', '/(?<![\\w>:$])\\b', $definition[0]);
                if (($php || $plausiblePhp) && preg_match($pattern, $code, $match, PREG_OFFSET_CAPTURE)) {
                    self::signal($state, $path, $bytes, $match[0][1], $rule, $definition[1], $definition[2]);
                }
            }
        } else {
            $html = $bytes;
        }
        if (preg_match('/\.(?:js|mjs|cjs)$/i', $path) && !$hasPhp) {
            self::inspectJavaScript($state, $path, $bytes, $bytes, 0);
            return;
        }
        if (!$php && !preg_match('/\.(?:html?|svg)$/i', $path)) {
            return;
        }
        $html = preg_replace_callback('/<!--[\s\S]*?-->/', static function ($match) { return self::mask($match[0]); }, $html);
        if (preg_match_all('~<script\b[^>]*>([\s\S]*?)</script\s*>~i', $html, $scripts, PREG_OFFSET_CAPTURE)) {
            foreach ($scripts[1] as $script) {
                self::inspectJavaScript($state, $path, $bytes, $script[0], $script[1]);
            }
        }
        if (preg_match_all('~<iframe\b[^>]*\bsrc\s*=[^>]*>~i', $html, $frames, PREG_OFFSET_CAPTURE)) {
            foreach ($frames[0] as $frame) {
                if (preg_match('~\b(?:display\s*:\s*none|visibility\s*:\s*hidden)|\b(?:width|height)\s*=\s*["\x27]?0(?:["\x27\s>])~i', $frame[0])) {
                    self::signal($state, $path, $bytes, $frame[1], 'html.hidden_iframe', 'Hidden iframe with a source requires review', 'medium');
                    break;
                }
            }
        }
    }

    private static function inspectJavaScript(&$state, $path, $bytes, $script, $baseOffset)
    {
        // Mask comments and strings; never evaluate or decode JavaScript payloads.
        $code = self::maskJavaScript($script);
        $rules = [
            'js.encoded_execution' => ['/\b(?:eval|Function)\s*\(\s*(?:atob|String\s*\.\s*fromCharCode)\s*\(/', 'Encoded JavaScript passed to code execution', 'high'],
            'js.encoded_document_write' => ['/\bdocument\s*\.\s*write(?:ln)?\s*\(\s*atob\s*\(/', 'Decoded content written into the page', 'medium'],
        ];
        foreach ($rules as $rule => $definition) {
            if (preg_match($definition[0], $code, $match, PREG_OFFSET_CAPTURE)) {
                self::signal($state, $path, $bytes, $baseOffset + $match[0][1], $rule, $definition[1], $definition[2]);
            }
        }
    }

    private static function maskJavaScript($script)
    {
        // Linear bounded lexer avoids PCRE backtracking limits on minified/large strings.
        $length = strlen($script);
        $last = 0;
        $previous = '';
        $code = '';
        for ($i = 0; $i < $length;) {
            $char = $script[$i];
            $next = $i + 1 < $length ? $script[$i + 1] : '';
            $end = null;
            $comment = false;
            if ($char === '/' && $next === '/') {
                $newline = strpos($script, "\n", $i + 2);
                $end = $newline === false ? $length : $newline;
                $comment = true;
            } elseif ($char === '/' && $next === '*') {
                $close = strpos($script, '*/', $i + 2);
                $end = $close === false ? $length : $close + 2;
                $comment = true;
            } elseif ($char === '"' || $char === "'" || $char === '`') {
                $end = $i + 1;
                while ($end < $length) {
                    if ($script[$end] === '\\') {
                        $end += 2;
                    } elseif ($script[$end++] === $char) {
                        break;
                    }
                }
                $end = min($end, $length);
            } elseif ($char === '/' && ($previous === '' || strpos('=(:,!&|?{;[', $previous) !== false)) {
                $cursor = $i + 1;
                $brackets = false;
                while ($cursor < $length && $script[$cursor] !== "\n" && $script[$cursor] !== "\r") {
                    if ($script[$cursor] === '\\') {
                        $cursor += 2;
                        continue;
                    }
                    if ($script[$cursor] === '[') { $brackets = true; }
                    if ($script[$cursor] === ']') { $brackets = false; }
                    if ($script[$cursor] === '/' && !$brackets) {
                        $end = $cursor + 1;
                        while ($end < $length && ctype_alpha($script[$end])) { $end++; }
                        break;
                    }
                    $cursor++;
                }
                // An unterminated regex consumes its line; do not rescan its suffix
                // as code or repeatedly traverse it for every slash in malformed input.
                if ($end === null) { $end = min($cursor, $length); }
            }
            if ($end !== null) {
                $code .= substr($script, $last, $i - $last).self::mask(substr($script, $i, $end - $i));
                $last = $end;
                $i = $end;
                if (!$comment) { $previous = $char; }
            } else {
                if (!ctype_space($char)) { $previous = $char; }
                $i++;
            }
        }
        return $code.substr($script, $last);
    }

    public static function step()
    {
        $s = get_option('site_connector_v2_scan', []);
        if (($s['status'] ?? '') !== 'running') {
            return self::summary($s);
        }
        $s['batches_processed'] = ($s['batches_processed'] ?? 0) + 1;
        if (!empty($s['plugins_pending'])) {
            $file = array_key_first($s['plugins_pending']);
            $plugin = $s['plugins_pending'][$file];
            unset($s['plugins_pending'][$file]);
            self::pluginChecksums($s, $file, $plugin);
            update_option('site_connector_v2_scan', $s, false);
            return self::summary($s);
        }
        $root = realpath(ABSPATH);
        if ($root === false) {
            $s['errors'][] = 'WordPress directory unavailable';
            $s['status'] = 'failed';
            update_option('site_connector_v2_scan', $s, false);
            return self::summary($s);
        }
        $deadline = microtime(true) + 2;
        $processed = 0;
        while ($s['stack'] && $processed < 100 && microtime(true) < $deadline) {
            $last = count($s['stack']) - 1;
            [$relative, $offset] = $s['stack'][$last];
            $directory = $root.($relative === '' ? '' : DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR, $relative));
            if (is_link($directory) || realpath($directory) !== $directory || !is_readable($directory)) {
                $s['skipped']++;
                array_pop($s['stack']);
                continue;
            }
            try {
                $iterator = new DirectoryIterator($directory);
                $iterator->seek($offset);
            } catch (Exception $e) {
                $s['skipped']++;
                array_pop($s['stack']);
                continue;
            }
            $descend = false;
            while ($iterator->valid() && $processed < 100 && microtime(true) < $deadline) {
                $s['stack'][$last][1]++;
                $processed++;
                $name = $iterator->getFilename();
                if ($iterator->isDot()) {
                    $iterator->next();
                    continue;
                }
                $path = $relative === '' ? $name : $relative.'/'.$name;
                $full = $root.DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR, $path);
                if ($iterator->isLink() || realpath($full) !== $full) {
                    $s['skipped']++;
                } elseif ($iterator->isDir()) {
                    if (count($s['stack']) >= 100) {
                        $s['skipped']++;
                    } else {
                        $s['stack'][] = [$path, 0];
                        $descend = true;
                        break;
                    }
                } elseif ($iterator->isFile()) {
                    self::inspect($s, $path, $full);
                } else {
                    $s['skipped']++;
                }
                $iterator->next();
            }
            if (!$descend && !$iterator->valid()) {
                array_pop($s['stack']);
            }
            if ($s['scanned'] >= 20000 || time() - $s['started'] > 86400) {
                $s['errors'][] = 'Scan budget reached';
                $s['stack'] = [];
            }
        }
        if (!$s['stack']) {
            $s['status'] = 'completed';
            $s['finished'] = time();
            if (!in_array('Scan budget reached', $s['errors'], true)) {
                foreach ($s['expected'] as $path => $hash) {
                    if (!isset($s['seen'][$path]) && self::isMissing($path)) {
                        self::increment($s, $path, 'missing');
                        self::finding($s, $path, strpos($path, 'wp-content/plugins/') === 0 ? 'Plugin file missing or inaccessible' : 'Core file missing or inaccessible');
                    }
                }
            }
            unset($s['expected'], $s['seen'], $s['stack'], $s['owners']);
        }
        update_option('site_connector_v2_scan', $s, false);
        return self::summary($s);
    }

    private static function pluginChecksums(&$state, $file, $plugin)
    {
        $slug = dirname($file);
        $version = $plugin['Version'] ?? '';
        if (!preg_match('/^[a-z0-9-]+$/D', $slug) || !$version || !empty($plugin['UpdateURI']) && strpos($plugin['UpdateURI'], 'https://wordpress.org/') !== 0) {
            $state['errors'][] = 'No supported official plugin reference: '.$file;
            return;
        }
        $key = 'site_connector_v2_reference_'.md5($slug.':'.$version);
        $reference = get_transient($key);
        if (!$reference) {
            $response = wp_remote_get('https://downloads.wordpress.org/plugin-checksums/'.rawurlencode($slug).'/'.rawurlencode($version).'.json', ['timeout' => 5, 'redirection' => 0, 'limit_response_size' => 1048576]);
            $reference = !is_wp_error($response) && wp_remote_retrieve_response_code($response) === 200 ? json_decode(wp_remote_retrieve_body($response), true) : null;
            if ($reference) {
                set_transient($key, $reference, 86400);
            }
        }
        if (!is_array($reference) || ($reference['plugin'] ?? '') !== $slug || ($reference['version'] ?? '') !== $version || empty($reference['files'])) {
            $state['errors'][] = 'Official plugin checksums unavailable: '.$file;
            return;
        }
        $entries = [];
        foreach ($reference['files'] as $path => $hash) {
            $hashes = is_array($hash) ? ($hash['md5'] ?? null) : null;
            $hashes = is_string($hashes) ? [$hashes] : $hashes;
            $valid = is_array($hashes) && count($hashes) > 0;
            foreach ((array) $hashes as $candidate) {
                if (!is_string($candidate) || !preg_match('/^[a-f0-9]{32}$/D', $candidate)) {
                    $valid = false;
                    break;
                }
            }
            if (!is_string($path) || preg_match('~(?:^/|(^|/)\.\.(/|$)|\\\\)~', $path) || !$valid) {
                $state['errors'][] = 'Invalid plugin checksum reference: '.$file;
                return;
            }
            $entries['wp-content/plugins/'.$slug.'/'.$path] = array_values($hashes);
        }
        if (count($state['expected']) + count($entries) > 20000) {
            $state['errors'][] = 'Plugin reference budget reached';
            return;
        }
        if (array_intersect_key($state['expected'], $entries)) {
            $state['errors'][] = 'Shared plugin package reference cannot be assigned: '.$file;
            return;
        }
        if (isset($state['integrity']['plugins'][$file])) {
            $state['integrity']['plugins'][$file]['reference'] = true;
            $state['integrity']['plugins'][$file]['expected'] = count($entries);
            $state['owners'] += array_fill_keys(array_keys($entries), $file);
        }
        $state['expected'] += $entries;
        $state['plugins_verified']++;
    }

    public static function summary($state)
    {
        $summary = array_intersect_key($state, array_flip(['id', 'status', 'started', 'finished', 'scanned', 'skipped', 'findings', 'truncated', 'errors', 'plugins_verified', 'plugins_total', 'batches_processed']));
        $summary['phase'] = ($state['status'] ?? '') === 'completed' ? 'completed' : (!empty($state['plugins_pending']) ? 'plugin_references' : 'file_inspection');
        $summary['plugins_remaining'] = count($state['plugins_pending'] ?? []);
        $summary['directories_pending'] = count($state['stack'] ?? []);

        if (isset($state['integrity'])) {
            $summary['integrity'] = $state['integrity'];
            $summary['integrity']['plugins'] = array_values($summary['integrity']['plugins']);
        }

        return $summary;
    }
}
