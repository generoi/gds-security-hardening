<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;

/**
 * Static security headers, everywhere.
 *
 * Themes that send these typically bind to `send_headers`, which covers the
 * frontend and nothing else: wp-admin and wp-login.php run their own request
 * lifecycle, and REST reaches neither because rest_api_loaded() serves and exits
 * from inside `parse_request`, before WP::send_headers() is ever called.
 *
 * nosniff matters most on REST. With JSONP disabled a REST response is
 * application/json, and nosniff is what makes `<script src="/wp-json/...">` fail
 * outright instead of being sniffed into script. The two are only worth much
 * together.
 *
 * A theme sending the same headers is not a conflict: header() replaces rather
 * than appends.
 */
class Headers implements Module
{
    /**
     * Sent everywhere.
     *
     * @var array<string, string>
     */
    public const HEADERS = [
        // Content sniffing is an attack vector.
        'X-Content-Type-Options' => 'nosniff',
        // Limit referrer leakage.
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
    ];

    /**
     * Sent on admin, login and REST only.
     *
     * Core sends X-Frame-Options on admin and login itself, from
     * send_frame_options_header(), and deliberately does not send it on the
     * frontend — a site may legitimately be embedded elsewhere. Repeating it on
     * the privileged surfaces is harmless and covers REST, which core does not;
     * asserting it on the frontend would break those embeds.
     *
     * @var array<string, string>
     */
    public const PRIVILEGED_HEADERS = [
        'X-Frame-Options' => 'SAMEORIGIN',
    ];

    /**
     * Only meaningful over TLS, and a browser ignores it on plain http anyway —
     * but sending it there would also break a local http environment.
     *
     * No `preload`: it is what makes a domain eligible for the browser preload
     * lists, and getting off them again is practically irreversible. That is a
     * decision for whoever owns the domain, not something a package should sign
     * every site up for from wp-admin responses.
     *
     * No `includeSubDomains` either: a package can't know a domain's other
     * hosts, and one on another server without a certificate would be
     * unreachable for two years to anyone who visited the site. A site that
     * knows all its subdomains serve HTTPS adds it through the headers filter.
     */
    public const STRICT_TRANSPORT_SECURITY = 'max-age=63072000';

    public function register(): void
    {
        // The frontend goes through the filter rather than header(): WP builds an
        // array in WP::send_headers() and sends it itself, so joining the array
        // leaves the headers visible and adjustable to anything else filtering
        // them, instead of being set behind their back.
        add_filter('wp_headers', [$this, 'merge']);

        // Priority 11, after core's send_frame_options_header() at 10.
        add_action('admin_init', [$this, 'sendPrivileged'], 11);
        add_action('login_init', [$this, 'sendPrivileged'], 11);

        // Priority 0: before core's _oembed_rest_pre_serve_request() at 10,
        // which outputs XML and returns true before later priorities run.
        add_filter('rest_pre_serve_request', [$this, 'sendForRest'], 0);
    }

    /**
     * @param  array<string, string>  $headers
     * @return array<string, string>
     */
    public function merge(array $headers): array
    {
        return array_merge($headers, $this->headers());
    }

    public function send(bool $privileged = false): void
    {
        if (headers_sent()) {
            return;
        }

        foreach ($this->headers($privileged) as $header => $value) {
            header("{$header}: {$value}");
        }
    }

    /**
     * Use the same policy for WP's frontend header array and direct responses.
     *
     * @return array<string, string>
     */
    protected function headers(bool $privileged = false): array
    {
        $headers = $privileged ? array_merge(self::HEADERS, self::PRIVILEGED_HEADERS) : self::HEADERS;

        if (is_ssl()) {
            $headers['Strict-Transport-Security'] = self::STRICT_TRANSPORT_SECURITY;
        }

        return apply_filters('gds_security_hardening_headers', $headers, $privileged);
    }

    public function sendPrivileged(): void
    {
        $this->send(true);
    }

    public function sendForRest(mixed $served): mixed
    {
        $this->send(true);

        return $served;
    }
}
