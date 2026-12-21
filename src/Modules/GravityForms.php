<?php

namespace GeneroWP\SecurityHardening\Modules;

use GeneroWP\SecurityHardening\Module;

/**
 * Gravity Forms' buttons without the inline onclick a nonce CSP blocks.
 *
 * Every submit, next, previous and save-and-continue button Gravity Forms
 * prints carries `onclick='gform.submission.handleButtonClick(this);'`. A
 * frontend policy with a nonce (and 'strict-dynamic') refuses inline handlers,
 * so each click logs a CSP violation. The form still submits, through Gravity
 * Forms' own fallback, which logs "Unsupported submission flow" on top.
 *
 * The handler is swapped for a marker, and one listener on the document makes
 * the same call. It is the inline script of Gravity Forms' own frontend
 * script, so it prints only where a form does and carries the site's nonce.
 * Without a policy it behaves as the handler did.
 *
 * A click whose default a site's own handler already prevented is left to that
 * handler, so a site that binds the call itself doesn't submit twice.
 */
class GravityForms implements Module
{
    public const HANDLER = "onclick='gform.submission.handleButtonClick(this);'";

    public const MARKER = 'data-gds-gform-submit';

    public const SCRIPT_HANDLE = 'gform_gravityforms_theme';

    public const BUTTON_FILTERS = [
        'gform_submit_button',
        'gform_next_button',
        'gform_previous_button',
        'gform_savecontinue_link',
    ];

    protected bool $scriptAdded = false;

    public function register(): void
    {
        foreach (self::BUTTON_FILTERS as $filter) {
            add_filter($filter, [$this, 'removeHandler']);
        }

        add_action('gform_enqueue_scripts', [$this, 'addScript']);
    }

    public function removeHandler(mixed $button): mixed
    {
        return is_string($button) ? str_replace(self::HANDLER, self::MARKER, $button) : $button;
    }

    /**
     * Once a request, however many forms the page has.
     */
    public function addScript(): void
    {
        if ($this->scriptAdded) {
            return;
        }

        $this->scriptAdded = wp_add_inline_script(self::SCRIPT_HANDLE, self::script());
    }

    public static function script(): string
    {
        $marker = wp_json_encode('['.self::MARKER.']');

        return <<<JS
            document.addEventListener('click', function (event) {
                var button = event.target instanceof Element ? event.target.closest({$marker}) : null;
                if (!button || event.defaultPrevented || !window.gform || !window.gform.submission) return;
                window.gform.submission.handleButtonClick(button);
            });
            JS;
    }
}
