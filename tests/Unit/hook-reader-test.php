<?php
/**
 * Hook_Reader tests: read-only inventory of $wp_filter.
 *
 * @package ASA
 */

use ASA\Registry\Hook_Reader;

require_once dirname( __DIR__ ) . '/fixtures/fixture-callbacks.php';

/**
 * @covers \ASA\Registry\Hook_Reader
 */
class Hook_Reader_Test extends ASA_TestCase {

	/**
	 * The global filter table before the test.
	 *
	 * @var mixed
	 */
	private $saved;

	/**
	 * Save the global filter table.
	 *
	 * @return void
	 */
	protected function set_up() {
		parent::set_up();
		$this->saved = $GLOBALS['wp_filter'] ?? null;
	}

	/**
	 * Restore the global filter table.
	 *
	 * @return void
	 */
	protected function tear_down() {
		if ( $this->saved === null ) {
			unset( $GLOBALS['wp_filter'] );
		} else {
			$GLOBALS['wp_filter'] = $this->saved;
		}
		parent::tear_down();
	}

	public function test_reads_wp_hook_shaped_entries_in_priority_order() {
		$hook            = new stdClass();
		$hook->callbacks = [
			20 => [ 'b' => [ 'function' => 'asa_fixture_capability_gate', 'accepted_args' => 1 ] ],
			5  => [ 'a' => [ 'function' => 'asa_fixture_return_true', 'accepted_args' => 1 ] ],
		];

		$GLOBALS['wp_filter'] = [ 'wp_ability_permission_result' => $hook ];

		$read = ( new Hook_Reader() )->read( [ 'wp_ability_permission_result', 'wp_pre_execute_ability' ] );

		$this->assertCount( 1, $read, 'Hooks without callbacks are omitted.' );
		$this->assertSame( 'wp_ability_permission_result', $read[0]['hook'] );
		$this->assertSame( 5, $read[0]['callbacks'][0]['priority'] );
		$this->assertSame( 'asa_fixture_return_true', $read[0]['callbacks'][0]['callback']['name'] );
		$this->assertTrue( $read[0]['callbacks'][0]['analysis']['returns_only_literal_true'] );
		$this->assertSame( 20, $read[0]['callbacks'][1]['priority'] );
		$this->assertTrue( $read[0]['callbacks'][1]['callback']['source_available'] );
	}

	public function test_missing_filter_table_reads_nothing() {
		unset( $GLOBALS['wp_filter'] );

		$this->assertSame( [], ( new Hook_Reader() )->read( array_keys( Hook_Reader::EXECUTION_HOOKS ) ) );
	}

	public function test_execution_hook_names_match_core() {
		$this->assertSame(
			[
				'wp_pre_execute_ability',
				'wp_ability_permission_result',
				'wp_ability_normalize_input',
				'wp_ability_validate_input',
				'wp_ability_execute_result',
				'wp_ability_validate_output',
			],
			array_keys( Hook_Reader::EXECUTION_HOOKS )
		);
	}
}
