<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;
use WP_Error;
use WP_User;

class ApplicationPasswords implements Module
{
    /**
     * The capability an account must hold to keep application passwords.
     */
    public const REQUIRED_CAPABILITY = 'manage_options';

    public function register(): void
    {
        add_action('load-authorize-application.php', [$this, 'refuseAuthorizationScreen']);
        add_filter('wp_is_application_passwords_available_for_user', [$this, 'availableForUser'], 10, 2);
        // Priority 95: after core's rest_application_password_check_errors (90),
        // so disabling application passwords for non-admins does not become an
        // existence + role oracle on REST Basic Auth responses.
        add_filter('rest_authentication_errors', [$this, 'genericRestAuthenticationError'], 95);
    }

    /**
     * Close the remote application authorization flow.
     *
     * wp-admin/authorize-application.php lets a third party link in with a
     * `success_url`, have the logged-in user press Approve, and receive a freshly
     * minted Application Password on the redirect — which core sends with
     * wp_redirect() rather than wp_safe_redirect(), deliberately, so the password
     * can be handed to an arbitrary domain.
     *
     * The Approve button is a same-origin DOM node in an authenticated session,
     * so it is pressable without ever reading the page. Passwords created by hand
     * under Users > Profile are a separate screen and keep working.
     */
    public function refuseAuthorizationScreen(): void
    {
        wp_die(
            __('Remote application authorization is disabled on this site. Create an application password from your profile instead.', 'gds-security-hardening'),
            __('Authorization disabled', 'gds-security-hardening'),
            ['response' => 403, 'back_link' => true],
        );
    }

    /**
     * Keep Application Passwords to accounts holding self::REQUIRED_CAPABILITY.
     *
     * Core applies no role check at all — wp_is_application_passwords_supported()
     * is `is_ssl() || 'local' === wp_get_environment_type()` — so any account that
     * can reach the admin can otherwise mint a credential that survives a password
     * reset and bypasses two-factor.
     *
     * Deliberately not user_can(). This filter runs inside
     * wp_validate_application_password(), hooked on determine_current_user, so the
     * current user is still being resolved. A capability check re-enters that
     * resolution through any user_has_cap or map_meta_cap callback that consults
     * the current user — two-factor and role-editing plugins routinely hook both —
     * and wp_get_current_user() has no reentrancy guard, so it recurses until PHP
     * runs out of memory.
     *
     * allcaps avoids the pipeline while keeping capability semantics: it is built
     * by WP_User::get_role_caps(), which applies no filters. user_has_cap is
     * applied in has_cap(), which is the part that must not be reached.
     *
     * A site with an integration user below this bar widens it from its own
     * mu-plugins at a later priority rather than forking this package.
     *
     * Core normalises $user to a WP_User and bails on a missing one before this
     * filter runs, so the hook itself always hands over an object. The
     * normalisation below is for direct apply_filters() callers — the test suite
     * is one, and site-local widenings are another.
     */
    public function availableForUser(bool $available, WP_User|int|null $user): bool
    {
        if (! $available) {
            return false;
        }

        $user = $user instanceof WP_User ? $user : get_userdata($user);

        if (! $user || ! $user->exists()) {
            return false;
        }

        if (! empty($user->allcaps[self::REQUIRED_CAPABILITY])) {
            return true;
        }

        // is_super_admin() is only safe behind is_multisite(): on single site it
        // falls through to $user->has_cap('delete_users') — the pipeline again.
        return is_multisite() && is_super_admin($user->ID);
    }

    /**
     * Collapse revealing REST Basic Auth errors into one uniform 401.
     *
     * wp_authenticate_application_password() bypasses the `authenticate` filter
     * and surfaces distinct error codes via `rest_authentication_errors`:
     * `invalid_username`/`invalid_email` (unknown account),
     * `application_passwords_disabled_for_user` (existing non-admin account),
     * and `incorrect_password` (existing account holding manage_options).
     */
    public function genericRestAuthenticationError(mixed $result): mixed
    {
        if (! $result instanceof WP_Error) {
            return $result;
        }

        if (array_intersect(UserEnumeration::REVEALING_REST_CODES, $result->get_error_codes()) === []) {
            return $result;
        }

        return new WP_Error(
            'invalid_credentials',
            __('Invalid username, email address or password.', 'gds-security-hardening'),
            ['status' => 401],
        );
    }
}
