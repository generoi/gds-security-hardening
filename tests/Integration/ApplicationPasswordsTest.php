<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use WP_Error;
use WP_UnitTestCase;

class ApplicationPasswordsTest extends WP_UnitTestCase
{
    protected function available(int $userId): bool
    {
        // Assert on the filter rather than on
        // wp_is_application_passwords_available_for_user(): core's own
        // is_ssl() precondition short-circuits under CLI and returns false
        // regardless of any filter, which will mislead you.
        return (bool) apply_filters(
            'wp_is_application_passwords_available_for_user',
            true,
            get_userdata($userId),
        );
    }

    public function test_an_administrator_is_allowed(): void
    {
        $this->assertTrue($this->available(self::factory()->user->create(['role' => 'administrator'])));
    }

    public function test_an_editor_is_refused(): void
    {
        $this->assertFalse($this->available(self::factory()->user->create(['role' => 'editor'])));
    }

    public function test_a_subscriber_is_refused(): void
    {
        $this->assertFalse($this->available(self::factory()->user->create(['role' => 'subscriber'])));
    }

    /**
     * An "owner" role cloned from administrator is a normal pattern, and a bare
     * administrator-role check would wrongly refuse it. The gate is on the
     * capability.
     */
    public function test_a_custom_role_with_manage_options_is_allowed(): void
    {
        add_role('owner', 'Owner', get_role('administrator')->capabilities);
        $user = self::factory()->user->create(['role' => 'owner']);

        $allowed = $this->available($user);
        remove_role('owner');

        $this->assertTrue($allowed);
    }

    /**
     * The filter runs inside wp_validate_application_password(), hooked on
     * determine_current_user, so the current user is still being resolved. A
     * capability check re-enters that resolution through any user_has_cap
     * callback that consults the current user — two-factor and role-editing
     * plugins routinely hook exactly this — and wp_get_current_user() has no
     * reentrancy guard, so a capability check here exhausts memory.
     */
    public function test_it_does_not_recurse_when_a_plugin_hooks_user_has_cap(): void
    {
        // Consults the current user, which is the real hazard — two-factor and
        // role-editing plugins do exactly this. Deliberately not
        // current_user_can(): calling that from inside user_has_cap recurses into
        // itself regardless of what this module does, which tests the double
        // rather than the code.
        $callback = function ($allcaps) {
            wp_get_current_user();

            return $allcaps;
        };
        add_filter('user_has_cap', $callback, 0);

        $allowed = $this->available(self::factory()->user->create(['role' => 'administrator']));

        remove_filter('user_has_cap', $callback, 0);

        $this->assertTrue($allowed);
    }

    public function test_rest_authentication_errors_collapses_revealing_codes_into_one_401(): void
    {
        $messages = [];

        foreach ([
            'invalid_username',
            'invalid_email',
            'incorrect_password',
            'application_passwords_disabled_for_user',
        ] as $code) {
            $result = apply_filters(
                'rest_authentication_errors',
                new WP_Error($code, "Revealing message for {$code}", ['status' => 501]),
            );

            $this->assertWPError($result);
            $this->assertSame('invalid_credentials', $result->get_error_code());
            $this->assertSame(401, $result->get_error_data()['status']);
            $messages[] = $result->get_error_message();
        }

        $this->assertCount(1, array_unique($messages));
    }

    public function test_rest_authentication_errors_preserves_other_errors(): void
    {
        $error = new WP_Error('rest_cookie_invalid_nonce', 'Cookie check failed', ['status' => 403]);

        $this->assertSame($error, apply_filters('rest_authentication_errors', $error));
    }
}
