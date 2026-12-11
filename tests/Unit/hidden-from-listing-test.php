<?php
/**
 * ASA012 Hidden_From_Listing rule tests.
 *
 * @package ASA
 */

use ASA\Model\Finding;
use ASA\Rules\Hidden_From_Listing;

/**
 * @covers \ASA\Rules\Hidden_From_Listing
 */
class Hidden_From_Listing_Test extends ASA_TestCase {

	public function test_silent_for_listed_ability() {
		$rule = new Hidden_From_Listing();

		$this->assertSame( [], $rule->evaluate( $this->descriptor(), $this->exposure( [ 'rest' => true ] ) ) );
	}

	public function test_hidden_and_reachable_is_medium_high() {
		$rule = new Hidden_From_Listing();

		$finding = $this->assertSingleFinding(
			'ASA012',
			$rule->evaluate( $this->descriptor( [ 'hidden_from_listing' => true ] ), $this->exposure( [ 'rest' => true ] ) )
		);

		$this->assertSame( Finding::SEVERITY_MEDIUM, $finding->severity );
		$this->assertSame( Finding::CONFIDENCE_HIGH, $finding->confidence );
		$this->assertStringContainsString( 'still agent-reachable', $finding->message );
	}

	public function test_hidden_but_unreachable_is_low() {
		$rule = new Hidden_From_Listing();

		$finding = $this->assertSingleFinding(
			'ASA012',
			$rule->evaluate( $this->descriptor( [ 'hidden_from_listing' => true ] ), $this->exposure() )
		);

		$this->assertSame( Finding::SEVERITY_LOW, $finding->severity );
		$this->assertStringNotContainsString( 'still agent-reachable', $finding->message );
	}
}
