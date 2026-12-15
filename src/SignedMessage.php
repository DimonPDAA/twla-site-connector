<?php

namespace SiteConnector\Agent;

// The signature covers the encoded payload verbatim, with distinct request/response contexts.
final class SignedMessage
{
    public static function sign(string $route, array $body, string $seed, string $reply = ''): array
    {
        $key = sodium_crypto_sign_seed_keypair($seed);
        $payload = base64_encode(json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $nonce = bin2hex(random_bytes(24));
        $time = time();
        $public = base64_encode(sodium_crypto_sign_publickey($key));
        $signature = base64_encode(sodium_crypto_sign_detached(
            self::bytes($route, $time, $nonce, $reply, $public, $payload),
            sodium_crypto_sign_secretkey($key)
        ));

        return compact('time', 'nonce', 'reply', 'public', 'payload', 'signature');
    }

    public static function verify(string $route, array $message, string $public, string $reply = ''): array
    {
        $time = $message['time'] ?? null;
        $nonce = $message['nonce'] ?? null;
        $payload = $message['payload'] ?? null;
        $signature = $message['signature'] ?? null;
        $key = base64_decode($public, true);
        if (count($message) !== 6 || !is_int($time) || abs(time() - $time) > 300
            || !is_string($nonce) || !preg_match('/^[a-f0-9]{48}$/D', $nonce)
            || ($message['reply'] ?? null) !== $reply || ($message['public'] ?? null) !== $public
            || !is_string($payload) || !is_string($signature) || !$key || strlen($key) !== 32
            || base64_encode($key) !== $public || !($sig = base64_decode($signature, true)) || strlen($sig) !== 64
            || !sodium_crypto_sign_verify_detached($sig, self::bytes($route, $time, $nonce, $reply, $public, $payload), $key)) {
            throw new \UnexpectedValueException('Invalid signature or expired message.');
        }
        $data = json_decode((string)base64_decode($payload, true), true, 32);
        if (!is_array($data)) {
            throw new \UnexpectedValueException('Invalid payload.');
        }

        return $data;
    }

    private static function bytes(string $route, int $time, string $nonce, string $reply, string $public, string $payload): string
    {
        return implode("\n", ['site-connector-v2','POST',$route,(string)$time,$nonce,$reply,$public,$payload]);
    }
}
