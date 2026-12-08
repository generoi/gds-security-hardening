<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use GeneroWP\SecurityHardening\Modules\Passwords;
use GeneroWP\SecurityHardening\Modules\UserEnumeration;
use WP_UnitTestCase;

class HardeningTest extends WP_UnitTestCase
{
    public function test_default_role_is_pinned_whatever_the_database_says(): void
    {
        update_option('default_role', 'administrator');

        $this->assertSame('subscriber', get_option('default_role'));
    }

    public function test_xmlrpc_is_disabled(): void
    {
        $this->assertFalse(apply_filters('xmlrpc_enabled', true));
    }

    /**
     * Old and imported posts keep ping_status=open after the site default is
     * closed, and wp-trackback.php checks nothing else.
     */
    public function test_trackbacks_are_closed_on_a_post_that_says_open(): void
    {
        $postId = self::factory()->post->create(['ping_status' => 'open', 'comment_status' => 'closed']);

        $this->assertFalse(pings_open($postId));
    }

    public function test_the_generator_tag_is_empty(): void
    {
        $this->assertSame('', apply_filters('the_generator', '<meta name="generator" content="WordPress 7.0" />'));
    }

    /**
     * The token has to change with the core version, but must not be the version
     * and must not be computable off-site: a fixed salt would let anyone map the
     * token back to the version it hides.
     */
    public function test_the_asset_version_token_hides_the_version(): void
    {
        global $wp_version;

        $src = apply_filters('style_loader_src', "https://example.test/style.css?ver={$wp_version}", 'handle');

        $this->assertStringNotContainsString($wp_version, $src);
        $this->assertStringContainsString('ver=', $src);
    }

    public function test_script_module_version_token_hides_the_version(): void
    {
        global $wp_version;

        $src = apply_filters('script_module_loader_src', "https://example.test/module.js?ver={$wp_version}", 'handle');

        $this->assertStringNotContainsString($wp_version, $src);
        $this->assertStringContainsString('ver=', $src);
    }

    public function test_assets_without_wp_version_are_left_alone(): void
    {
        $plain = 'https://example.test/style.css';
        $plugin = 'https://example.test/plugin.js?ver=1.2.3';

        $this->assertSame($plain, apply_filters('style_loader_src', $plain, 'handle'));
        $this->assertSame($plugin, apply_filters('script_loader_src', $plugin, 'handle'));
    }

    public function test_acorn_does_not_advertise_its_version(): void
    {
        $this->assertFalse(apply_filters('acorn/powered_by', true));
    }

    public function test_oembed_discovery_is_off(): void
    {
        $this->assertFalse(apply_filters('embed_oembed_discover', true));
    }

    public function test_a_src_less_handle_does_not_fatal(): void
    {
        $this->assertFalse(apply_filters('style_loader_src', false, 'handle'));
    }

    public function test_a_short_password_is_refused_server_side(): void
    {
        $this->assertWPError((new Passwords)->validate('short'));
    }

    public function test_a_long_enough_password_is_accepted(): void
    {
        $this->assertNull((new Passwords)->validate(str_repeat('a', Passwords::MINIMUM_LENGTH)));
    }

    /**
     * Sites that opt out of AuthorArchives still rely on UserEnumeration to
     * block `?author=<id>` (including percent-encoded keys and POST bodies)
     * without breaking `/author/<nicename>/` archives or `?coauthor=`.
     */
    public function test_author_archives_still_work_without_an_author_id_in_the_query(): void
    {
        $vars = (new UserEnumeration)->dropAuthorQueryVar(['author_name' => 'editor', 'coauthor' => 'jane']);

        $this->assertSame(['author_name' => 'editor', 'coauthor' => 'jane'], $vars);
    }

    public function test_an_author_id_in_the_query_drops_both_author_vars(): void
    {
        $module = new UserEnumeration;

        $vars = $module->dropAuthorQueryVar(['author' => '1', 'author_name' => 'editor', 'p' => '42']);

        $this->assertArrayNotHasKey('author', $vars);
        $this->assertArrayNotHasKey('author_name', $vars);
        $this->assertSame('42', $vars['p']);

        $this->assertArrayNotHasKey('author', $module->dropAuthorQueryVar(['rest_route' => '', 'author' => '1']));
        $this->assertArrayNotHasKey('author', $module->dropAuthorQueryVar(['rest_route' => '0', 'author' => '1']));
        $this->assertSame(
            ['rest_route' => '/wp/v2/posts', 'author' => '1'],
            $module->dropAuthorQueryVar(['rest_route' => '/wp/v2/posts', 'author' => '1']),
        );
    }

    public function test_the_static_headers_join_the_frontend_header_array(): void
    {
        $headers = apply_filters('wp_headers', ['Content-Type' => 'text/html'], null);

        $this->assertSame('nosniff', $headers['X-Content-Type-Options']);
        $this->assertSame('text/html', $headers['Content-Type']);
    }
}
