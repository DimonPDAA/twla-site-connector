<?php
namespace SiteConnector\Agent;

use WordfenceLS\Controller_CAPTCHA;
use WordfenceLS\Controller_Permissions;
use WordfenceLS\Controller_Settings;
use WordfenceLS\Controller_Users;
use WordfenceLS\Controller_WordfenceLS;

defined('ABSPATH') || exit;

final class WordfenceLogin
{
    // Only the reviewed plugin version and its registered callbacks are supported.
    private const HOOKS = [
        'authenticate' => [
            'wfAuthenticationLog::beginAuthentication' => 1,
            Controller_WordfenceLS::class.'::_authenticate' => 25,
            'wordfence::authenticateFilter' => 99,
            'wfAuthenticationLog::finishAuthentication' => PHP_INT_MAX,
        ],
        'determine_current_user' => ['wfLog::_userIDDetermined' => 99],
        'login_init' => ['wordfence::loginInitAction' => 10],
        'wp_authenticate_user' => ['wordfence::authUserAction' => 1],
        'wp_authenticate' => ['wordfence::authAction' => 1],
        'wp_login' => ['wordfence::loginAction' => 10, Controller_WordfenceLS::class.'::_record_login' => 999],
        'wp_login_errors' => [Controller_WordfenceLS::class.'::_wp_login_errors' => 25],
    ];

    public static function compatible(array $core): bool
    {
        $expected = [];
        if (defined('WORDFENCE_VERSION')) {
            if (WORDFENCE_VERSION !== '9.2.1') {
                return false;
            }
            $expected = self::HOOKS;
        }
        foreach ($core as $tag => $allowed) {
            foreach (($GLOBALS['wp_filter'][$tag]->callbacks ?? []) as $priority => $group) {
                foreach ($group as $callback) {
                    $fn = $callback['function'];
                    if (in_array($fn, $allowed, true)) {
                        continue;
                    }
                    if ($tag === 'wp_login' && $priority === 1 && $fn instanceof \Closure && $expected) {
                        $observer = new \ReflectionFunction($fn);
                        if ($observer->getClosureScopeClass()?->name === 'wfAuditLogObserversPreview'
                            && $observer->getFileName() === WP_PLUGIN_DIR.'/wordfence/lib/audit-log/wfAuditLogObserversPreview.php'
                            && $observer->getStartLine() === 24) {
                            continue;
                        }
                    }
                    if (is_array($fn) && is_object($fn[0])) {
                        $fn = get_class($fn[0]).'::'.$fn[1];
                    }
                    if (!is_string($fn) || ($expected[$tag][$fn] ?? null) !== $priority) {
                        return false;
                    }
                    unset($expected[$tag][$fn]);
                }
            }
        }
        return !array_filter($expected);
    }

    public static function allows(\WP_User $user): bool
    {
        if (!defined('WORDFENCE_VERSION')) {
            return true;
        }
        try {
            // Also respect configured role policies during enrollment grace periods.
            $settings = Controller_Settings::shared();
            foreach (Controller_Permissions::shared()->get_all_roles($user) as $role) {
                if ($settings->get_required_2fa_role_activation_time($role) !== false
                    || $settings->get_required_passkey_role_activation_time($role) !== false) {
                    return false;
                }
            }
            $users = Controller_Users::shared();
            if ($users->has_2fa_active($user) || $users->has_passkey_active($user)
                || $users->requires_additional_auth($user, $grace) || $grace
                || Controller_CAPTCHA::shared()->enabled()
                || \wfConfig::get_ser('twoFactorUsers', [])
                || \wfCredentialsController::cachedCredentialStatus($user) === \wfCredentialsController::LEAKED
                || \wfBlock::lockoutForIP(\wfUtils::getIP()) !== false) {
                return false;
            }

            // The signed exchange is the primary credential. Never cache a password
            // breach verdict for an empty password in the password-login filter.
            \wordfence::loginInitAction();
            if (apply_filters('wp_authenticate_user', $user, '') !== $user) {
                return false;
            }
            return Controller_WordfenceLS::shared()->_authenticate($user, $user->user_login, '') === $user;
        } catch (\Throwable) {
            return false;
        }
    }
}
