<?php

namespace GeneroWP\SecurityHardening\Tests\Integration;

use GeneroWP\SecurityHardening\Modules\GravityForms;
use GeneroWP\SecurityHardening\Plugin;
use WP_UnitTestCase;

class GravityFormsTest extends WP_UnitTestCase
{
    /**
     * The markup get_form_button() prints, as of Gravity Forms 3.3.0.
     */
    private const BUTTON = "<button type='submit' id='gform_submit_button_1' class='gform_button button' onclick='gform.submission.handleButtonClick(this);' data-submission-type='submit' >Send</button>";

    public function tear_down(): void
    {
        wp_deregister_script(GravityForms::SCRIPT_HANDLE);

        parent::tear_down();
    }

    public function test_it_is_registered_by_default(): void
    {
        $this->assertContains(GravityForms::class, Plugin::MODULES);
    }

    public function test_every_button_loses_the_inline_handler(): void
    {
        (new GravityForms)->register();

        foreach (GravityForms::BUTTON_FILTERS as $filter) {
            $button = apply_filters($filter, self::BUTTON, []);

            $this->assertStringNotContainsString('onclick', $button, $filter);
            $this->assertStringContainsString(GravityForms::MARKER, $button, $filter);
            $this->assertStringContainsString("data-submission-type='submit'", $button, $filter);
        }
    }

    /**
     * A site's own onclick, or one Gravity Forms adds in a later version, is not
     * the call the listener makes, so it stays where it is.
     */
    public function test_any_other_onclick_is_left_alone(): void
    {
        $button = "<button onclick='doSomethingElse();'>Send</button>";

        $this->assertSame($button, (new GravityForms)->removeHandler($button));
    }

    /**
     * The save-and-continue filter can be handed an empty button.
     */
    public function test_a_non_string_passes_through(): void
    {
        $this->assertNull((new GravityForms)->removeHandler(null));
    }

    public function test_the_listener_rides_on_gravity_forms_script_once(): void
    {
        wp_register_script(GravityForms::SCRIPT_HANDLE, 'https://example.org/scripts-theme.min.js');
        $module = new GravityForms;

        $module->addScript();
        $module->addScript();

        $after = wp_scripts()->get_data(GravityForms::SCRIPT_HANDLE, 'after');

        $this->assertCount(1, $after);
        $this->assertStringContainsString('['.GravityForms::MARKER.']', $after[0]);
        $this->assertStringContainsString('handleButtonClick(button)', $after[0]);
    }
}
