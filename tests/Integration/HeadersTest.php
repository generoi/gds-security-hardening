<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use GeneroWP\SecurityHardening\Modules\Headers;
use GeneroWP\SecurityHardening\Modules\UserEnumeration;
use WP_Error;
use WP_UnitTestCase;

class HeadersTest extends WP_UnitTestCase
{
    public function test_https_frontend_receives_hsts_without_privileged_frame_restrictions(): void
    {
        $previous = $_SERVER['HTTPS'] ?? null;
        $_SERVER['HTTPS'] = 'on';
        try {
            $headers = apply_filters('wp_headers', ['Content-Type' => 'text/html'], $GLOBALS['wp']);
            $this->assertSame(Headers::STRICT_TRANSPORT_SECURITY, $headers['Strict-Transport-Security']);
            $this->assertSame('text/html', $headers['Content-Type']);
            $this->assertSame('nosniff', $headers['X-Content-Type-Options']);
            $this->assertArrayNotHasKey('X-Frame-Options', $headers);
        } finally {
            if ($previous === null) {
                unset($_SERVER['HTTPS']);
            } else {
                $_SERVER['HTTPS'] = $previous;
            }
        }
    }

    public function test_http_frontend_does_not_receive_hsts(): void
    {
        $previousHttps = $_SERVER['HTTPS'] ?? null;
        $previousPort = $_SERVER['SERVER_PORT'] ?? null;
        $_SERVER['HTTPS'] = 'off';
        $_SERVER['SERVER_PORT'] = '80';
        try {
            $headers = apply_filters('wp_headers', [], $GLOBALS['wp']);
            $this->assertArrayNotHasKey('Strict-Transport-Security', $headers);
            $this->assertSame('nosniff', $headers['X-Content-Type-Options']);
        } finally {
            foreach (['HTTPS' => $previousHttps, 'SERVER_PORT' => $previousPort] as $key => $value) {
                if ($value === null) {
                    unset($_SERVER[$key]);
                } else {
                    $_SERVER[$key] = $value;
                }
            }
        }
    }

    public function test_frontend_uses_the_package_header_customization_filter(): void
    {
        $seen = [];
        $callback = function (array $headers, bool $privileged) use (&$seen): array {
            $seen[] = $privileged;
            $headers['Referrer-Policy'] = 'no-referrer';
            $headers['X-Site-Policy'] = 'custom';

            return $headers;
        };
        add_filter('gds_security_hardening_headers', $callback, 10, 2);
        try {
            $headers = apply_filters('wp_headers', ['X-Existing' => 'preserved'], $GLOBALS['wp']);
            $this->assertSame([false], $seen);
            $this->assertSame('no-referrer', $headers['Referrer-Policy']);
            $this->assertSame('custom', $headers['X-Site-Policy']);
            $this->assertSame('preserved', $headers['X-Existing']);
        } finally {
            remove_filter('gds_security_hardening_headers', $callback);
        }
    }

    /**
     * Core deliberately does not send X-Frame-Options on the frontend: a site may
     * legitimately be embedded elsewhere. Asserting it there breaks those embeds.
     */
    public function test_x_frame_options_is_not_asserted_on_the_frontend(): void
    {
        $this->assertArrayNotHasKey('X-Frame-Options', Headers::HEADERS);
        $this->assertArrayHasKey('X-Frame-Options', Headers::PRIVILEGED_HEADERS);
    }

    public function test_the_always_on_headers_are_safe_everywhere(): void
    {
        $this->assertSame('nosniff', Headers::HEADERS['X-Content-Type-Options']);
        $this->assertSame('strict-origin-when-cross-origin', Headers::HEADERS['Referrer-Policy']);
    }

    /**
     * HSTS is meaningless over plain http and would break a local environment, so
     * it is conditional rather than a constant in the always-on list.
     */
    public function test_hsts_is_not_in_the_unconditional_list(): void
    {
        $this->assertArrayNotHasKey('Strict-Transport-Security', Headers::HEADERS);
        $this->assertStringContainsString('max-age=', Headers::STRICT_TRANSPORT_SECURITY);
    }

    /**
     * Preload-list submission is practically irreversible, and a site's frontend
     * HSTS decides it as much as this one does. The two must not disagree.
     */
    public function test_hsts_does_not_opt_into_preload(): void
    {
        $this->assertStringNotContainsString('preload', Headers::STRICT_TRANSPORT_SECURITY);
    }

    /**
     * The package can't know which hosts a domain has: a subdomain on another
     * server without a certificate must stay reachable.
     */
    public function test_hsts_leaves_subdomains_alone(): void
    {
        $this->assertStringNotContainsStringIgnoringCase('includeSubDomains', Headers::STRICT_TRANSPORT_SECURITY);
    }

    public function test_the_headers_are_filterable(): void
    {
        $callback = fn (array $headers) => [...$headers, 'X-Test' => 'value'];
        add_filter('gds_security_hardening_headers', $callback);

        $filtered = apply_filters('gds_security_hardening_headers', Headers::HEADERS, false);

        remove_filter('gds_security_hardening_headers', $callback);

        $this->assertSame('value', $filtered['X-Test']);
    }

    /**
     * wp-login.php applies lost_password on the plain GET of the form too, and it
     * populates the errors from $_GET['error'] first. Redirecting there sends a
     * user who clicked an expired reset link to checkemail=confirm, where they can
     * never request a new one.
     */
    public function test_an_expired_reset_link_is_not_redirected_away(): void
    {
        $module = new UserEnumeration;
        $errors = new WP_Error('expiredkey', 'Your password reset link has expired.');

        $_POST = [];
        $module->alwaysRedirectLostPassword($errors);

        // Reaching here at all is the assertion: the redirect calls exit.
        $this->assertContains('expiredkey', $errors->get_error_codes());
    }

    public function test_a_plain_get_of_the_form_is_not_redirected_away(): void
    {
        $module = new UserEnumeration;
        $errors = new WP_Error('invalid_email', 'There is no account with that username or email address.');

        $_POST = [];
        $module->alwaysRedirectLostPassword($errors);

        $this->assertTrue($errors->has_errors());
    }

    public function test_rest_headers_hook_runs_before_core_oembed_server(): void
    {
        $callbacks = $GLOBALS['wp_filter']['rest_pre_serve_request']->callbacks[0] ?? [];
        $found = false;

        foreach ($callbacks as $callback) {
            if (is_array($callback['function'])
                && $callback['function'][0] instanceof Headers
                && $callback['function'][1] === 'sendForRest') {
                $found = true;
                break;
            }
        }

        $this->assertTrue($found, 'Headers::sendForRest() must run at priority 0 before _oembed_rest_pre_serve_request (10).');
    }
}
