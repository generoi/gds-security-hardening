<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;

/**
 * Refuse trackbacks and pingbacks on every post.
 *
 * Closing comments does not close trackbacks. wp-trackback.php checks only
 * pings_open(), which reads the post's own ping_status, and that column keeps
 * whatever it held when the post was written: imported or years-old content
 * still says `open` long after the site's default went to closed. Spam posted
 * there lands in the comment queue of a post whose comments are closed.
 *
 * XML-RPC pingbacks are already gone with XmlRpc; this covers the trackback
 * endpoint, and the X-Pingback header and trackback RDF that follow pings_open().
 */
class Trackbacks implements Module
{
    public function register(): void
    {
        add_filter('pings_open', '__return_false');
    }
}
