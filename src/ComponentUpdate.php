<?php
namespace SiteConnector\Agent;

defined('ABSPATH') || exit;

final class ComponentUpdate
{
    public static function apply(array $plan): string
    {
        $target = $plan['to'] ?? null;
        $core = $plan['action'] === 'core-update';
        if (!is_string($target) || !version_compare($target, $plan['version'], '>')) {
            return 'invalid';
        }
        $path = $core ? ABSPATH : get_theme_root();
        if (!wp_is_file_mod_allowed($core ? 'core' : 'theme')
            || get_filesystem_method([], $path) !== 'direct' || !WP_Filesystem()) {
            return 'blocked';
        }
        return $core ? self::core($plan) : self::theme($plan);
    }

    private static function core(array $plan): string
    {
        if (get_bloginfo('version') !== $plan['version'] || !preg_match('/^\d+\.\d+(?:\.\d+)?$/D', $plan['to'])) {
            return 'changed';
        }
        delete_site_transient('update_core');
        wp_version_check([], true);
        foreach (get_site_transient('update_core')->updates ?? [] as $offer) {
            if (($offer->response ?? null) !== 'upgrade' || ($offer->current ?? null) !== $plan['to']) {
                continue;
            }
            if (empty($offer->packages->full) || !is_php_version_compatible($offer->php_version ?? '')
                || (!empty($offer->mysql_version) && version_compare($GLOBALS['wpdb']->db_version(), $offer->mysql_version, '<'))) {
                return 'blocked';
            }
            foreach ($offer->packages as $url) {
                if ($url && !preg_match('~^https://(?:downloads\.)?wordpress\.org/~D', $url)) {
                    return 'blocked';
                }
            }
            if (!Connection::stillConnected($plan) || self::diskVersion() !== $plan['version']) {
                return 'changed';
            }
            $result = (new \Core_Upgrader(new \Automatic_Upgrader_Skin()))->upgrade($offer);
            return $result === $plan['to'] && self::diskVersion() === $plan['to'] ? 'applied' : 'failed';
        }
        return 'changed';
    }

    private static function diskVersion(): string
    {
        require ABSPATH.WPINC.'/version.php';
        return $wp_version;
    }

    private static function theme(array $plan): string
    {
        $slug = $plan['slug'] ?? null;
        if (!is_string($slug) || !preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/D', $slug)) {
            return 'invalid';
        }
        wp_clean_themes_cache();
        if (!self::sameTheme($slug, $plan, $plan['version'])) {
            return 'changed';
        }
        wp_update_themes();
        $offer = get_site_transient('update_themes')->response[$slug] ?? null;
        if (($offer['new_version'] ?? null) !== $plan['to'] || ($offer['theme'] ?? $slug) !== $slug) {
            return 'changed';
        }
        if (!str_starts_with($offer['package'] ?? '', 'https://')
            || !is_php_version_compatible($offer['requires_php'] ?? '') || !is_wp_version_compatible($offer['requires'] ?? '')) {
            return 'blocked';
        }
        wp_clean_themes_cache(false);
        if (!Connection::stillConnected($plan) || !self::sameTheme($slug, $plan, $plan['version'])) {
            return 'changed';
        }
        $pin = static function ($updates) use ($slug, $offer) {
            if (is_object($updates)) {
                $updates->response[$slug] = $offer;
            }
            return $updates;
        };
        add_filter('site_transient_update_themes', $pin, PHP_INT_MAX);
        try {
            $ok = (new \Theme_Upgrader(new \Automatic_Upgrader_Skin()))->upgrade($slug);
        } finally {
            remove_filter('site_transient_update_themes', $pin, PHP_INT_MAX);
            wp_clean_themes_cache();
        }
        wp_update_themes();
        return $ok === true && self::sameTheme($slug, $plan, $plan['to']) ? 'applied' : 'failed';
    }

    private static function sameTheme(string $slug, array $plan, string $version): bool
    {
        $theme = wp_get_theme($slug);
        $root = realpath(get_theme_root());
        return $root && $theme->exists() && $theme->get_stylesheet() === $slug && $theme->get('Version') === $version
            && realpath($theme->get_stylesheet_directory()) === $root.DIRECTORY_SEPARATOR.$slug
            && get_stylesheet() === ($plan['stylesheet'] ?? null) && get_template() === ($plan['template'] ?? null);
    }
}
