<?php
namespace SiteConnector\Agent;

final class Release
{
    public const BASE = 'https://updates.plainbase.fyi/site-connector';
    public const MANIFEST = self::BASE.'/latest.json';
    public const PUBLIC_KEY = 'EBMaPr7ofArW0aQYFRvP+0gsj9RJBR1RmtEV81X0bU4=';
    public const FILE = 'site-connector/site-connector.php';
    public const LIMIT = 8388608;

    // Fixed order, string values only. Reject unrecognised fields.
    public static function payload(array $meta): string
    {
        $fields = ['slug', 'version', 'url', 'requires', 'requires_php', 'sha256'];
        $ordered = [];
        foreach ($fields as $key) {
            if (!is_string($meta[$key] ?? null)) {
                return '';
            }
            $ordered[$key] = $meta[$key];
        }
        if (array_diff(array_keys($meta), [...$fields, 'signature'])
            || $meta['slug'] !== 'site-connector'
            || !preg_match('/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/D', $meta['version'])
            || $meta['url'] !== self::BASE.'/'.$meta['version'].'/site-connector.zip'
            || !preg_match('/^[a-f0-9]{64}$/D', $meta['sha256'])) {
            return '';
        }
        foreach (['requires', 'requires_php'] as $field) {
            if (!preg_match('/^\d+\.\d+(?:\.\d+)?$/D', $meta[$field])) {
                return '';
            }
        }
        return json_encode($ordered, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    public static function verified(array $meta): bool
    {
        $data = self::payload($meta);
        $sig = is_string($meta['signature'] ?? null) ? base64_decode($meta['signature'], true) : false;
        return $data !== '' && is_string($sig) && strlen($sig) === 64
            && function_exists('sodium_crypto_sign_verify_detached')
            && sodium_crypto_sign_verify_detached($sig, $data, base64_decode(self::PUBLIC_KEY, true));
    }
}
