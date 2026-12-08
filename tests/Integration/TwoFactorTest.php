<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use GeneroWP\SecurityHardening\Modules\TwoFactor;
use Two_Factor_Core;
use WP_UnitTestCase;

/**
 * Against the real two-factor plugin, loaded in tests/bootstrap.php.
 */
class TwoFactorTest extends WP_UnitTestCase
{
    protected TwoFactor $module;

    protected int $user;

    public function set_up(): void
    {
        parent::set_up();

        if (! class_exists(Two_Factor_Core::class)) {
            $this->markTestSkipped('The two-factor plugin is not loaded.');
        }

        $this->module = new TwoFactor;
        $this->module->register();

        $this->user = self::factory()->user->create(['role' => 'administrator']);
        wp_set_current_user($this->user);
    }

    public function tear_down(): void
    {
        remove_all_filters(TwoFactor::FILTER_REQUIRED);
        remove_filter('user_has_cap', [$this->module, 'stripCapabilities'], PHP_INT_MAX);
        remove_filter('map_meta_cap', [$this->module, 'stripMetaCapabilities'], PHP_INT_MAX);
        remove_filter('woocommerce_prevent_admin_access', [$this->module, 'letEnrolmentPastWooCommerce']);
        remove_action('admin_init', [$this->module, 'redirectToEnrolment']);
        remove_action('admin_page_access_denied', [$this->module, 'redirectToEnrolment']);
        remove_action('admin_notices', [$this->module, 'explainTheRestriction']);
        remove_action('added_user_meta', [$this->module, 'invalidateEnrollmentCacheOnMeta']);
        remove_action('updated_user_meta', [$this->module, 'invalidateEnrollmentCacheOnMeta']);
        remove_action('deleted_user_meta', [$this->module, 'invalidateEnrollmentCacheOnMeta']);
        remove_action('set_user_role', [$this->module, 'invalidateEnrollmentCache']);
        remove_action('add_user_role', [$this->module, 'invalidateEnrollmentCache']);
        remove_action('remove_user_role', [$this->module, 'invalidateEnrollmentCache']);
        remove_action('clean_user_cache', [$this->module, 'invalidateEnrollmentCache']);

        parent::tear_down();
    }

    protected function enrol(int $user): void
    {
        update_user_meta($user, '_two_factor_enabled_providers', ['Two_Factor_Email']);
        update_user_meta($user, '_two_factor_provider', 'Two_Factor_Email');
    }

    public function test_the_plugin_agrees_the_fixture_user_is_not_enrolled(): void
    {
        $this->assertFalse(Two_Factor_Core::is_user_using_two_factor($this->user));
        $this->assertFalse($this->module->isEnrolled());
    }

    /**
     * The whole point, asserted the way WordPress asks the question.
     *
     * This is what an empty map_meta_cap return got wrong: has_cap() ends with
     * `foreach ((array) $caps as $cap)` and returns true on an empty array, so
     * returning [] granted every capability instead of denying it.
     */
    public function test_an_unenrolled_administrator_cannot_do_anything_privileged(): void
    {
        $this->assertFalse(current_user_can('manage_options'));
        $this->assertFalse(current_user_can('edit_users'));
        $this->assertFalse(current_user_can('install_plugins'));
        $this->assertFalse(current_user_can('edit_posts'));
    }

    /**
     * `read` alone does not get you to the profile screen.
     * wp-admin/user-edit.php:194 guards on edit_user, and two-factor's REST
     * enrolment route does the same — so without core's self-edit allowance
     * surviving, an unenrolled user cannot enrol at all.
     */
    public function test_an_unenrolled_user_can_still_reach_their_profile(): void
    {
        $this->assertTrue(current_user_can('read'));
        $this->assertTrue(current_user_can('edit_user', $this->user), 'Cannot reach profile.php to enrol.');
    }

    public function test_an_unenrolled_user_still_cannot_edit_anyone_else(): void
    {
        $other = self::factory()->user->create(['role' => 'editor']);

        $this->assertFalse(current_user_can('edit_user', $other));
    }

    public function test_an_enrolled_administrator_is_unaffected(): void
    {
        $this->enrol($this->user);
        wp_set_current_user($this->user);

        $this->assertTrue(Two_Factor_Core::is_user_using_two_factor($this->user));
        $this->assertTrue(current_user_can('manage_options'));
        $this->assertTrue(current_user_can('edit_users'));
    }

    /**
     * The recursion this module has to survive.
     *
     * Other plugins hook map_meta_cap and check capabilities from inside their
     * callback — WooCommerce's wc_modify_map_meta_cap() calls
     * wc_current_user_has_role(). Without a reentrancy guard, our callback asking
     * whether the user is enrolled re-enters map_meta_cap, which re-enters ours,
     * until PHP runs out of memory. It did: a 1GB limit exhausted after four
     * tests in CI.
     */
    public function test_it_survives_another_plugin_checking_capabilities_from_map_meta_cap(): void
    {
        $reentrant = function (array $caps, string $cap) {
            if ($cap !== 'read') {
                current_user_can('read');
            }

            return $caps;
        };
        add_filter('map_meta_cap', $reentrant, 1, 2);

        $allowed = current_user_can('manage_options');

        remove_filter('map_meta_cap', $reentrant, 1);

        $this->assertFalse($allowed);
    }

    /**
     * isEnrolled() runs from inside user_has_cap and map_meta_cap, and
     * _wp_get_current_user() has no reentrancy guard while $current_user is
     * empty, so it must not ask for the current user in that window.
     */
    public function test_an_unenrolled_user_is_told_why(): void
    {
        ob_start();
        $this->module->explainTheRestriction();
        $notice = ob_get_clean();

        $this->assertStringContainsString('notice-error', $notice);
        $this->assertStringContainsString('Two-factor authentication is required', $notice);
    }

    public function test_an_enrolled_user_gets_no_notice(): void
    {
        $this->enrol($this->user);
        wp_set_current_user($this->user);

        ob_start();
        $this->module->explainTheRestriction();

        $this->assertSame('', ob_get_clean());
    }

    public function test_a_user_the_site_exempts_keeps_their_capabilities(): void
    {
        add_filter(TwoFactor::FILTER_REQUIRED, '__return_false');

        $this->assertTrue($this->module->isEnrolled());
        $this->assertTrue(current_user_can('manage_options'));
        $this->assertTrue(current_user_can('edit_user', self::factory()->user->create()));
    }

    /**
     * The case the filter exists for: a site scoping enforcement by role still
     * enforces it on the roles it keeps.
     */
    public function test_scoping_by_role_exempts_other_roles_only(): void
    {
        add_filter(TwoFactor::FILTER_REQUIRED, fn (bool $required, \WP_User $user) => $required && in_array('administrator', $user->roles, true), 10, 2);

        $this->assertFalse(current_user_can('manage_options'), 'The administrator is still enforced.');

        $customer = self::factory()->user->create(['role' => 'editor']);
        wp_set_current_user($customer);

        $this->assertTrue(current_user_can('edit_posts'), 'Other roles keep their capabilities.');
    }

    /**
     * A callback that does check capabilities must not recurse.
     */
    public function test_a_filter_callback_checking_capabilities_does_not_recurse(): void
    {
        add_filter(TwoFactor::FILTER_REQUIRED, function (bool $required) {
            current_user_can('manage_options');

            return $required;
        });

        $this->assertFalse(current_user_can('manage_options'));
    }

    /**
     * WooCommerce keeps anyone without edit_posts, manage_woocommerce or
     * view_admin_dashboard out of wp-admin, and an unenrolled user has none of
     * them, so without this they could never reach profile.php to enrol. The
     * browser-level version is tests/e2e/two-factor.spec.js.
     */
    public function test_an_unenrolled_user_gets_past_woocommerces_admin_gate(): void
    {
        $this->assertFalse(current_user_can('edit_posts'), 'Fixture: WooCommerce would gate this user.');
        $this->assertFalse(apply_filters('woocommerce_prevent_admin_access', true));
    }

    public function test_an_exempt_user_is_still_kept_out_by_woocommerce(): void
    {
        add_filter(TwoFactor::FILTER_REQUIRED, '__return_false');
        wp_set_current_user(self::factory()->user->create(['role' => 'customer']));

        $this->assertTrue(apply_filters('woocommerce_prevent_admin_access', true));
    }

    public function test_woocommerces_decision_stands_for_an_enrolled_user(): void
    {
        $this->enrol($this->user);
        wp_set_current_user($this->user);

        $this->assertTrue(apply_filters('woocommerce_prevent_admin_access', true));
        $this->assertFalse(apply_filters('woocommerce_prevent_admin_access', false));
    }

    /**
     * Core asks whether a post's author can still read it before it sends them a
     * comment notification (wp_notify_postauthor()), during the commenter's
     * request. For an anonymous commenter nobody is logged in, and stripping
     * there denied every meta capability to every user: authors stopped getting
     * their comment notifications.
     */
    public function test_a_logged_out_request_leaves_other_users_capabilities_alone(): void
    {
        $author = self::factory()->user->create(['role' => 'administrator']);
        $post = self::factory()->post->create(['post_author' => $author, 'post_status' => 'publish']);
        wp_set_current_user(0);

        $this->assertTrue(user_can($author, 'read_post', $post));
        $this->assertTrue(user_can($author, 'edit_post', $post));
        $this->assertTrue(user_can($author, 'manage_options'));
    }

    /**
     * Enrolment is the logged-in user's; it says nothing about the user being
     * checked. An unenrolled administrator's own session is restricted, not
     * every other account's capabilities during their request.
     */
    public function test_an_unenrolled_user_does_not_restrict_other_users(): void
    {
        $other = self::factory()->user->create(['role' => 'administrator']);
        $post = self::factory()->post->create(['post_author' => $other, 'post_status' => 'publish']);

        $this->assertFalse(current_user_can('edit_posts'));
        $this->assertTrue(user_can($other, 'edit_posts'));
        $this->assertTrue(user_can($other, 'read_post', $post));
    }

    public function test_it_does_not_resolve_the_current_user_mid_resolution(): void
    {
        $previous = $GLOBALS['current_user'] ?? null;
        unset($GLOBALS['current_user']);

        $enrolled = $this->module->isEnrolled();

        $GLOBALS['current_user'] = $previous;

        $this->assertTrue($enrolled);
    }

    public function test_priority_10_plugin_callbacks_cannot_regrant_capabilities(): void
    {
        $regrantCap = fn (array $allcaps): array => [...$allcaps, 'manage_options' => true];
        $rewriteMeta = fn (array $caps, string $cap): array => $cap === 'manage_options' ? ['read'] : $caps;

        add_filter('user_has_cap', $regrantCap, 10);
        add_filter('map_meta_cap', $rewriteMeta, 10, 2);

        try {
            $this->assertFalse(current_user_can('manage_options'));
        } finally {
            remove_filter('user_has_cap', $regrantCap, 10);
            remove_filter('map_meta_cap', $rewriteMeta, 10);
        }
    }

    public function test_logged_out_requests_do_not_bypass_woocommerces_admin_gate(): void
    {
        wp_set_current_user(0);

        $this->assertTrue(apply_filters('woocommerce_prevent_admin_access', true));
        $this->assertFalse(apply_filters('woocommerce_prevent_admin_access', false));
    }

    public function test_is_enrolled_is_memoized_and_invalidates_on_meta_and_role_changes(): void
    {
        $this->module->invalidateEnrollmentCache();

        $providerLookups = 0;
        $countLookups = function (mixed $providers) use (&$providerLookups): mixed {
            $providerLookups++;

            return $providers;
        };
        add_filter('two_factor_enabled_providers_for_user', $countLookups);
        add_filter(
            TwoFactor::FILTER_REQUIRED,
            fn (bool $required, \WP_User $user): bool => $required && in_array('administrator', $user->roles, true),
            10,
            2,
        );

        try {
            $this->assertFalse(current_user_can('manage_options'));
            $afterFirst = $providerLookups;
            $this->assertGreaterThan(0, $afterFirst);

            $this->assertFalse(current_user_can('edit_posts'));
            $this->assertFalse(current_user_can('edit_users'));
            $this->assertSame($afterFirst, $providerLookups);

            $this->enrol($this->user);

            $this->assertTrue(current_user_can('manage_options'));
            $afterEnrol = $providerLookups;
            $this->assertGreaterThan($afterFirst, $afterEnrol);

            $this->assertTrue(current_user_can('edit_posts'));
            $this->assertSame($afterEnrol, $providerLookups);

            delete_user_meta($this->user, '_two_factor_enabled_providers');

            $this->assertFalse(current_user_can('manage_options'));
            $afterUnenrol = $providerLookups;
            $this->assertGreaterThan($afterEnrol, $afterUnenrol);

            wp_get_current_user()->set_role('editor');

            $this->assertTrue(current_user_can('edit_posts'));
        } finally {
            remove_filter('two_factor_enabled_providers_for_user', $countLookups);
        }
    }
}
