<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;
use WP_Error;
use WP_REST_Request;
use WP_REST_Server;

class Rest implements Module
{
    public function register(): void
    {
        add_filter('rest_jsonp_enabled', '__return_false');

        // PHP_INT_MAX: rest_pre_dispatch is a filter, and a later callback that
        // ignores the value handed to it silently discards ours. Polylang
        // registers four callbacks on this hook and Gravity Forms one at 99; at
        // the default priority the rejection below was measurably dropped.
        add_filter('rest_pre_dispatch', [$this, 'rejectMethodOverride'], PHP_INT_MAX, 3);

        remove_action('template_redirect', 'rest_output_link_header', 11);
        remove_action('wp_head', 'rest_output_link_wp_head', 10);
        remove_action('xmlrpc_rsd_apis', 'rest_output_rsd');
    }

    /**
     * Refuse any non-POST request overridden into another verb.
     *
     * Core rewrites a REST request's verb from `?_method=` or
     * `X-HTTP-Method-Override` before dispatch, with no validation and no
     * restriction on which transitions are allowed. A GET, HEAD or OPTIONS
     * request therefore dispatches as a write while the edge cache, CDN rules,
     * WAF signatures and the access log all see a non-write method.
     *
     * Only POST is allowed to tunnel an override. @wordpress/api-fetch ships
     * httpV1Middleware in its default middleware chain, rewriting every PATCH,
     * PUT and DELETE into a POST carrying the override header, and core-data
     * saves an existing record with PUT and deletes with DELETE. Refusing
     * overrides outright breaks every save of an existing post, page or
     * template. A POST tunnelling a PUT is also not the bug: the edge already
     * sees a write.
     *
     * Checks the WP_REST_Request's own query params and headers rather than raw
     * $_GET / $_SERVER globals so an internal rest_do_request() during a
     * non-REST GET request carrying ?_method= is not falsely rejected.
     *
     * @param  WP_REST_Request<array<string, mixed>>  $request
     */
    public function rejectMethodOverride(mixed $result, WP_REST_Server $server, WP_REST_Request $request): mixed
    {
        if ($result instanceof WP_Error) {
            return $result;
        }

        $overridden = array_key_exists('_method', $request->get_query_params())
            || $request->get_header('X-HTTP-Method-Override') !== null;

        if (! $overridden) {
            return $result;
        }

        $actual = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? ''));

        if ($actual !== '' && $actual !== 'POST') {
            return new WP_Error(
                'rest_method_override_disabled',
                __('A non-POST request may not be overridden into another method.', 'gds-security-hardening'),
                ['status' => 400],
            );
        }

        return $result;
    }
}
