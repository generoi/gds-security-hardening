<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;
use WP_Error;
use WP_REST_Response;

class UserEnumeration implements Module
{
    /**
     * Error codes that answer "does this account exist?".
     *
     * @var string[]
     */
    public const REVEALING_CODES = ['invalid_username', 'invalid_email', 'incorrect_password'];

    /**
     * REST Basic Auth error codes that reveal whether an account exists or
     * whether it holds manage_options.
     *
     * @var string[]
     */
    public const REVEALING_REST_CODES = [
        ...self::REVEALING_CODES,
        'application_passwords_disabled_for_user',
    ];

    /**
     * Lost-password error codes that answer "does this account exist?".
     *
     * @var string[]
     */
    public const LOST_PASSWORD_REVEALING_CODES = [
        'invalid_email',
        'invalid_username',
        'invalidcombo',
        'no_password_reset',
    ];

    public function register(): void
    {
        // Priority 20: after AuthorArchives::notFound() at 10, so sites keeping
        // AuthorArchives return 404 while sites that opt out still block
        // ?author=<id> without breaking /author/<nicename>/ archives.
        add_filter('request', [$this, 'dropAuthorQueryVar'], 20);

        // Priority 100: after every core authenticator (20 and 30) and after
        // wp_authenticate_spam_check (99).
        add_filter('authenticate', [$this, 'genericAuthenticationError'], 100, 2);

        // Priority 95: after core's rest_application_password_check_errors (90).
        add_filter('rest_authentication_errors', [$this, 'genericRestAuthenticationError'], 95);

        add_action('lost_password', [$this, 'alwaysRedirectLostPassword']);

        // rest_api_init rather than init: every post type is registered by then,
        // including the ones plugins add on init at a later priority than ours.
        add_action('rest_api_init', [$this, 'dropAuthorLinks']);

        add_filter('rest_endpoints', [$this, 'hideUsersRoutes']);
        add_filter('oembed_response_data', [$this, 'dropOembedAuthor']);

        // PHP_INT_MAX: after every GTM4WP module that adds to the data layer.
        add_filter('gtm4wp_compile_datalayer', [$this, 'dropDataLayerAuthor'], PHP_INT_MAX);

        add_filter('the_author', [$this, 'feedAuthor']);

        add_filter('wpseo_meta_author', '__return_empty_string');
        add_filter('wpseo_enhanced_slack_data', [$this, 'dropSlackAuthor']);
        add_filter('wpseo_schema_article', [$this, 'articleAuthorIsPublisher']);
        add_filter('wpseo_schema_needs_author', '__return_false');
    }

    /**
     * Keep /wp/v2/users* away from anonymous callers.
     *
     * On a stock install the route lists every author of published content with
     * their slug, which is the nicename and usually the login. Anonymous REST
     * consumers have no use for it; the block editor and author selectors read it
     * logged in, and keep it.
     *
     * Hidden rather than refused, so it reads as rest_no_route (404) — the same
     * answer a site that never had the route gives — instead of a 401 that
     * confirms there is something behind it.
     *
     * rest_endpoints is applied when the server matches a request, after
     * rest_authentication_errors has run, so a cookie without a nonce has
     * already been reset to anonymous by the time this reads the current user.
     *
     * @param  array<string, mixed>  $endpoints
     * @return array<string, mixed>
     */
    public function hideUsersRoutes(array $endpoints): array
    {
        if (is_user_logged_in()) {
            return $endpoints;
        }

        foreach (array_keys($endpoints) as $route) {
            if (str_starts_with($route, '/wp/v2/users')) {
                unset($endpoints[$route]);
            }
        }

        return $endpoints;
    }

    /**
     * oEmbed answers anonymously, and core puts the author's display name and
     * archive URL — which carries the nicename — in every response.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    public function dropOembedAuthor(array $data): array
    {
        unset($data['author_name'], $data['author_url']);

        return $data;
    }

    /**
     * GTM4WP prints the author's display name as pagePostAuthor (and, with
     * PublishPress Authors, every name as pagePostAuthors) in the page source.
     * An account that never set a display name shows its login there, on every
     * page it authored.
     *
     * The author ID is left alone: it is not the login, and ?author=<id> is
     * closed above.
     *
     * @param  array<string, mixed>  $dataLayer
     * @return array<string, mixed>
     */
    public function dropDataLayerAuthor(array $dataLayer): array
    {
        unset($dataLayer['pagePostAuthor'], $dataLayer['pagePostAuthors']);

        return $dataLayer;
    }

    /**
     * Core's RSS, RDF and Atom feeds print the_author() as every item's
     * dc:creator or author name, which hands a list of the accounts that
     * publish — and their likely logins — to anyone polling /feed/. The site
     * is the author a feed reader needs.
     *
     * the_author() is the only caller in a feed: comment feeds print the
     * commenter through get_comment_author_rss().
     */
    public function feedAuthor(mixed $name): mixed
    {
        return is_feed() ? get_bloginfo_rss('name') : $name;
    }

    /**
     * Yoast's "Written by" label, shown when a post is shared on Slack and
     * printed as twitter:label1/twitter:data1 on every post. The reading-time
     * label beside it stays.
     *
     * Keyed by the translated label, so this unsets it under the same
     * translation Yoast used to add it.
     *
     * @param  array<string, string>  $data
     * @return array<string, string>
     */
    public function dropSlackAuthor(array $data): array
    {
        unset($data[__('Written by', 'wordpress-seo')]);

        return $data;
    }

    /**
     * Yoast names the author in the Article piece and adds a Person piece for
     * them. Yoast only emits an Article it can give an author, so the author
     * becomes the publisher (the site's Organization, or the Person the site
     * represents), and wpseo_schema_needs_author drops the author's Person.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    public function articleAuthorIsPublisher(array $data): array
    {
        if (isset($data['publisher'])) {
            $data['author'] = $data['publisher'];
        } else {
            unset($data['author']);
        }

        return $data;
    }

    /**
     * Stop `_embed` resolving the author behind a published post.
     *
     * `?author=<id>` is closed above, and hideUsersRoutes() closes the direct
     * read. Neither reaches this on its own: WP_REST_Server::response_to_data()
     * resolves every link marked `embeddable` by calling dispatch() itself, so an
     * embed sub-request never passes through serve_request() and never fires
     * rest_authentication_errors. `/wp/v2/posts?_embed=1` therefore answers with
     * the user record behind each post — display name, nicename and author
     * archive URL, plus whatever fields plugins register on the users
     * controller — whatever a site's REST wall decided about /wp/v2/users.
     *
     * Dropping the link rather than filtering the user payload, because the link
     * is what makes the sub-request happen at all.
     *
     * Authenticated callers keep the link: the block editor resolves post authors
     * through it, and anyone logged in can read the users controller anyway.
     */
    public function dropAuthorLinks(): void
    {
        foreach (get_post_types(['show_in_rest' => true]) as $postType) {
            // Mirrors the condition in WP_REST_Posts_Controller::prepare_links():
            // post and page get the link whether or not they still support
            // authors, so a site that has called
            // remove_post_type_support('page', 'author') would otherwise keep
            // emitting a link nothing here is attached to.
            $emitsAuthorLink = in_array($postType, ['post', 'page'], true)
                || post_type_supports($postType, 'author');

            if (! $emitsAuthorLink) {
                continue;
            }

            add_filter("rest_prepare_{$postType}", [$this, 'removeAuthorLink']);
        }

        add_filter('rest_prepare_comment', [$this, 'removeAuthorLink']);
    }

    /**
     * @param  mixed  $response  A controller may return WP_Error, so this is not
     *                           typed to WP_REST_Response.
     */
    public function removeAuthorLink(mixed $response): mixed
    {
        if ($response instanceof WP_REST_Response && ! is_user_logged_in()) {
            $response->remove_link('author');
        }

        return $response;
    }

    /**
     * Stop ?author=<id> resolving to an author archive.
     *
     * Runs on `request` against WordPress's parsed query vars rather than
     * regexing QUERY_STRING on `init`. That catches percent-encoded keys
     * (`?%61uthor=1`) and POST bodies (`author=1`) alike, avoids false positives
     * on substrings like `?coauthor=jane`, and leaves `/author/<nicename>/`
     * (which only sets `author_name`) working for sites that opt out of
     * AuthorArchives.
     *
     * Admin list tables and real REST requests (`! empty($queryVars['rest_route'])`)
     * keep their author filter.
     *
     * @param  array<string, mixed>  $queryVars
     * @return array<string, mixed>
     */
    public function dropAuthorQueryVar(array $queryVars): array
    {
        if (is_admin() || ! empty($queryVars['rest_route'])) {
            return $queryVars;
        }

        if (isset($queryVars['author'])) {
            unset($queryVars['author'], $queryVars['author_name']);
        }

        return $queryVars;
    }

    /**
     * Do not reveal whether an account exists to anything that calls wp_signon().
     *
     * Normalised at the source rather than at render. The login_errors filter is
     * applied in exactly one place, wp-login.php, so every other login form in
     * WordPress renders core's own message — and core's message names the
     * account:
     * "The username <strong>bob</strong> is not registered on this site"
     * (wp-includes/user.php:185-188).
     *
     * Filtering login_errors as well would be redundant, and harmful: that filter
     * receives the fully-rendered message, so replacing it wholesale discards
     * whatever another plugin put there — limit-login-attempts-reloaded's
     * "N attempts remaining" among them.
     *
     * WooCommerce is the case that matters here. Its my-account form calls
     * wp_signon() and throws $user->get_error_message() verbatim, with no branch
     * on the code (includes/class-wc-form-handler.php:1076-1079), so every
     * WooCommerce login form answers "does this account exist?" for anyone who
     * asks. Gravity Forms' user-registration login and any theme login form do
     * the same.
     *
     * The message is replaced and the code is left alone, deliberately. The code
     * is not rendered anywhere, while plugins do branch on it — a brute-force
     * limiter counting incorrect_password separately from invalid_username is a
     * reasonable thing to do, and rewriting the code would break it silently.
     *
     * A timing oracle survives this: core returns before wp_check_password() when
     * the account does not exist, so an unknown username answers faster. Closing
     * that means burning a hash round on every invalid-username attempt, which is
     * self-inflicted CPU amplification for an attacker to trigger. Not worth it.
     *
     * @param  mixed  $user  WP_User, WP_Error or null
     */
    public function genericAuthenticationError(mixed $user, string $username = ''): mixed
    {
        if (! $user instanceof WP_Error) {
            return $user;
        }

        $revealing = array_intersect(self::REVEALING_CODES, $user->get_error_codes());

        if ($revealing === []) {
            return $user;
        }

        $message = __('<strong>Error:</strong> Invalid username, email address or password.', 'gds-security-hardening');

        foreach ($revealing as $code) {
            $data = $user->get_error_data($code);
            $user->remove($code);
            $user->add($code, $message, $data);
        }

        return $user;
    }

    /**
     * Collapse revealing REST Basic Auth errors into one uniform 401.
     *
     * Unlike wp_signon(), the REST API serialises the WP_Error code directly
     * into the JSON body, so leaving the code intact exposes whether an account
     * exists and whether it is allowed to use application passwords.
     */
    public function genericRestAuthenticationError(mixed $result): mixed
    {
        if (! $result instanceof WP_Error) {
            return $result;
        }

        if (array_intersect(self::REVEALING_REST_CODES, $result->get_error_codes()) === []) {
            return $result;
        }

        return new WP_Error(
            'invalid_credentials',
            __('Invalid username, email address or password.', 'gds-security-hardening'),
            ['status' => 401],
        );
    }

    /**
     * Codes that mean "this link is no longer usable", not "no such account".
     *
     * @var string[]
     */
    public const LINK_ERRORS = ['invalidkey', 'expiredkey'];

    /**
     * Do not reveal whether a username exists through the lost password form.
     *
     * Only on an actual submission, and only when every error is an account-
     * revealing code — empty submissions, expired reset links, CAPTCHA failures
     * and rate-limit errors must still render on the form instead of being
     * swallowed into checkemail=confirm. When a revealing code accompanies a
     * non-revealing one (such as a failed CAPTCHA on an unknown email), strip
     * the revealing code so the rendered error matches an existing account.
     *
     * Matches wp-login.php's own redirect handling by passing the raw string
     * `redirect_to` directly to wp_safe_redirect() (never esc_url_raw()), so
     * edge-case redirect_to values do not create an existence oracle.
     *
     * exit after redirecting, as core does: without it wp-login.php carries on
     * and renders the whole page body underneath the 302.
     */
    public function alwaysRedirectLostPassword(WP_Error $errors): void
    {
        if (empty($_POST) || ! $errors->has_errors()) {
            return;
        }

        $codes = $errors->get_error_codes();
        $nonRevealing = array_diff($codes, self::LOST_PASSWORD_REVEALING_CODES);

        if ($nonRevealing !== []) {
            foreach (array_intersect($codes, self::LOST_PASSWORD_REVEALING_CODES) as $code) {
                $errors->remove($code);
            }

            return;
        }

        wp_safe_redirect($this->lostPasswordRedirectTarget());
        exit;
    }

    public function lostPasswordRedirectTarget(): string
    {
        return ! empty($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to'])
            ? $_REQUEST['redirect_to']
            : 'wp-login.php?checkemail=confirm';
    }
}
