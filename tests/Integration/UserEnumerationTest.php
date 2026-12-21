<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use GeneroWP\SecurityHardening\Modules\UserEnumeration;
use WP_Error;
use WP_REST_Request;
use WP_UnitTestCase;

/**
 * The REST and oEmbed half of UserEnumeration.
 *
 * Driven through rest_get_server()->dispatch() rather than by calling the filter,
 * because dispatch() is exactly the path an embed sub-request takes — the one
 * that skips serve_request() and therefore rest_authentication_errors. A test
 * that called removeAuthorLink() directly would prove nothing about the route
 * this closes.
 *
 * The rest of the module — the author query vars, the authentication message,
 * the lost-password redirect — is covered in HardeningTest.
 */
class UserEnumerationTest extends WP_UnitTestCase
{
    /**
     * Attached by hand, as HardeningTest does for maybeDropAuthorQueryVars().
     *
     * The module attaches these on rest_api_init, which fires once per process
     * when rest_get_server() first builds the server. WP_UnitTestCase backs the
     * hook array up before the first test and restores it after each one, so a
     * filter added during a run is stripped again before the next — by the time
     * a later test dispatches, the registration is gone. Calling the method is
     * what keeps the assertions about the filter rather than about the harness.
     */
    protected function setUp(): void
    {
        parent::setUp();

        (new UserEnumeration)->dropAuthorLinks();
    }

    protected function post(): int
    {
        return self::factory()->post->create([
            'post_status' => 'publish',
            // Core only prints the author link for a post that has an author, so
            // without this the assertions below would hold on their own.
            'post_author' => self::factory()->user->create(['role' => 'editor']),
        ]);
    }

    protected function links(int $post): array
    {
        $request = new WP_REST_Request('GET', "/wp/v2/posts/{$post}");

        return rest_get_server()->dispatch($request)->get_links();
    }

    public function test_an_anonymous_response_carries_no_author_link_to_embed(): void
    {
        wp_set_current_user(0);

        $this->assertArrayNotHasKey('author', $this->links($this->post()));
    }

    /**
     * Over-blocking would be its own bug. Terms and featured media are published
     * content the site serves anyway, and a consumer reading a post list has no
     * other way to resolve them in one request.
     */
    public function test_the_other_embeddable_links_survive(): void
    {
        wp_set_current_user(0);

        $this->assertArrayHasKey('https://api.w.org/term', $this->links($this->post()));
    }

    /**
     * The block editor resolves post authors through this link, and anyone
     * logged in can read the users controller directly regardless.
     */
    public function test_an_authenticated_response_keeps_it(): void
    {
        wp_set_current_user(self::factory()->user->create(['role' => 'administrator']));

        $this->assertArrayHasKey('author', $this->links($this->post()));
    }

    /**
     * The filter is attached per post type at rest_api_init, so a type that
     * supports authors and opts into REST is covered without naming it. Pages are
     * the case core ships; this stands in for the custom types sites add.
     */
    public function test_it_covers_every_post_type_that_supports_authors(): void
    {
        wp_set_current_user(0);

        $this->assertArrayNotHasKey('author', $this->pageLinks());
    }

    /**
     * WP_REST_Posts_Controller::prepare_links() gives post and page the author
     * link on `in_array($post->post_type, ['post', 'page'])` *or* author support,
     * so dropping the support does not drop the link. Attaching only on
     * post_type_supports() — the obvious reading — would leave core still
     * emitting a link with nothing hooked to remove it.
     */
    public function test_a_page_that_no_longer_supports_authors_is_still_covered(): void
    {
        remove_post_type_support('page', 'author');
        (new UserEnumeration)->dropAuthorLinks();
        wp_set_current_user(0);

        try {
            $this->assertArrayNotHasKey('author', $this->pageLinks());
        } finally {
            add_post_type_support('page', 'author');
        }
    }

    /**
     * Hidden, so the anonymous answer is rest_no_route rather than a 401 that
     * confirms there is something behind it.
     */
    public function test_the_users_routes_do_not_exist_for_an_anonymous_caller(): void
    {
        wp_set_current_user(0);

        $response = rest_get_server()->dispatch(new WP_REST_Request('GET', '/wp/v2/users'));

        $this->assertSame(404, $response->get_status());
        $this->assertSame('rest_no_route', $response->get_data()['code']);
    }

    /**
     * The block editor's author panel and user search read it logged in.
     */
    public function test_a_logged_in_editor_keeps_them(): void
    {
        wp_set_current_user(self::factory()->user->create(['role' => 'editor']));

        $response = rest_get_server()->dispatch(new WP_REST_Request('GET', '/wp/v2/users'));

        $this->assertSame(200, $response->get_status());
    }

    public function test_oembed_responses_carry_no_author(): void
    {
        $data = get_oembed_response_data($this->post(), 600);

        $this->assertArrayNotHasKey('author_name', $data);
        $this->assertArrayNotHasKey('author_url', $data);
        $this->assertArrayHasKey('title', $data);
    }

    /**
     * GTM4WP is not installed in the test environment, so this applies its
     * filter with the keys its PageVariables module writes. The module is
     * registered by the plugin bootstrap, so this does fail if the hook is
     * dropped or renamed.
     */
    public function test_the_gtm4wp_data_layer_carries_no_author_name(): void
    {
        $data = apply_filters('gtm4wp_compile_datalayer', [
            'pagePostType' => 'post',
            'pagePostAuthorID' => 1,
            'pagePostAuthor' => 'admin',
            'pagePostAuthors' => ['admin', 'editor'],
        ]);

        $this->assertArrayNotHasKey('pagePostAuthor', $data);
        $this->assertArrayNotHasKey('pagePostAuthors', $data);
        $this->assertSame(['pagePostType' => 'post', 'pagePostAuthorID' => 1], $data);
    }

    public function test_feeds_name_the_site_instead_of_the_author(): void
    {
        update_option('blogname', 'Example Site');
        $post = get_post(self::factory()->post->create([
            'post_author' => self::factory()->user->create(['display_name' => 'Jane Doe']),
        ]));

        $this->go_to(get_feed_link());
        setup_postdata($post);
        $this->assertTrue(is_feed());
        $this->assertSame('Example Site', get_the_author());

        $this->go_to(get_permalink($post));
        setup_postdata($post);
        $this->assertSame('Jane Doe', get_the_author(), 'Pages keep the author');
    }

    /**
     * Yoast SEO is not installed in the test environment either, so these apply
     * its filters with the values its presenters and schema generators build.
     */
    public function test_yoast_prints_no_author_meta_tag(): void
    {
        $this->assertSame('', apply_filters('wpseo_meta_author', 'Jane Doe', null));
    }

    public function test_yoast_slack_data_keeps_the_reading_time_only(): void
    {
        $data = apply_filters('wpseo_enhanced_slack_data', [
            __('Written by', 'wordpress-seo') => 'Jane Doe',
            __('Est. reading time', 'wordpress-seo') => '2 minutes',
        ], null);

        $this->assertSame([__('Est. reading time', 'wordpress-seo') => '2 minutes'], $data);
    }

    public function test_yoast_articles_credit_the_publisher_and_drop_the_author_person(): void
    {
        $organization = ['@id' => 'https://example.org/#organization'];

        $article = apply_filters('wpseo_schema_article', [
            '@type' => 'Article',
            'author' => ['name' => 'Jane Doe', '@id' => 'https://example.org/#/schema/person/abc'],
            'publisher' => $organization,
        ]);

        $this->assertSame($organization, $article['author']);
        $this->assertFalse(apply_filters('wpseo_schema_needs_author', true));

        $withoutPublisher = apply_filters('wpseo_schema_article', [
            '@type' => 'Article',
            'author' => ['name' => 'Jane Doe', '@id' => 'https://example.org/#/schema/person/abc'],
        ]);

        $this->assertArrayNotHasKey('author', $withoutPublisher);
    }

    public function test_an_anonymous_comment_response_carries_no_author_link_to_embed(): void
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $comment = self::factory()->comment->create([
            'comment_post_ID' => $this->post(),
            'user_id' => $editor,
            'comment_approved' => 1,
        ]);

        wp_set_current_user(0);
        $anonymous = rest_get_server()->dispatch(new WP_REST_Request('GET', "/wp/v2/comments/{$comment}"));
        $this->assertArrayNotHasKey('author', $anonymous->get_links());

        wp_set_current_user(self::factory()->user->create(['role' => 'administrator']));
        $authenticated = rest_get_server()->dispatch(new WP_REST_Request('GET', "/wp/v2/comments/{$comment}"));
        $this->assertArrayHasKey('author', $authenticated->get_links());
    }

    public function test_lost_password_preserves_empty_username_and_captcha_errors(): void
    {
        $module = new UserEnumeration;
        $_POST = ['user_login' => ''];

        try {
            $empty = new WP_Error('empty_username', 'Please enter a username or email address.');
            $module->alwaysRedirectLostPassword($empty);
            $this->assertSame(['empty_username'], $empty->get_error_codes());

            $mixed = new WP_Error('invalid_email', 'No account with that email.');
            $mixed->add('captcha_failed', 'Captcha failed.');
            $module->alwaysRedirectLostPassword($mixed);
            $this->assertSame(['captcha_failed'], $mixed->get_error_codes());
        } finally {
            $_POST = [];
        }
    }

    public function test_lost_password_redirect_target_matches_core_without_esc_url_raw(): void
    {
        $module = new UserEnumeration;
        $previous = $_REQUEST['redirect_to'] ?? null;

        try {
            $_REQUEST['redirect_to'] = 'foo';
            $this->assertSame('foo', $module->lostPasswordRedirectTarget());

            $_REQUEST['redirect_to'] = 'javascript:x';
            $this->assertSame('javascript:x', $module->lostPasswordRedirectTarget());

            $_REQUEST['redirect_to'] = ['not-a-string'];
            $this->assertSame('wp-login.php?checkemail=confirm', $module->lostPasswordRedirectTarget());

            unset($_REQUEST['redirect_to']);
            $this->assertSame('wp-login.php?checkemail=confirm', $module->lostPasswordRedirectTarget());
        } finally {
            if ($previous === null) {
                unset($_REQUEST['redirect_to']);
            } else {
                $_REQUEST['redirect_to'] = $previous;
            }
        }
    }

    protected function pageLinks(): array
    {
        $page = self::factory()->post->create([
            'post_type' => 'page',
            'post_status' => 'publish',
            'post_author' => self::factory()->user->create(['role' => 'editor']),
        ]);

        $request = new WP_REST_Request('GET', "/wp/v2/pages/{$page}");

        return rest_get_server()->dispatch($request)->get_links();
    }
}
