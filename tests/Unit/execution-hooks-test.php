<?php
/**
 * ASA013 Execution_Hooks check tests.
 *
 * @package ASA
 */

use ASA\Model\Finding;
use ASA\Rules\Execution_Hooks;

/**
 * @covers \ASA\Rules\Execution_Hooks
 */
class Execution_Hooks_Test extends ASA_TestCase {

	/**
	 * A hook entry as Hook_Reader::read() returns it.
	 *
	 * @param string  $hook      Hook name.
	 * @param array[] $callbacks [ callback description, analysis ] pairs.
	 * @return array<string, mixed> The entry.
	 */
	private function hook( $hook, array $callbacks ) {
		$entries = [];
		foreach ( $callbacks as $pair ) {
			$entries[] = [
				'priority' => 10,
				'callback' => $pair[0],
				'analysis' => $pair[1],
			];
		}

		return [
			'hook'      => $hook,
			'callbacks' => $entries,
		];
	}

	/**
	 * A named, readable function callback.
	 *
	 * @return array<int, array<string, mixed>> Description + analysis.
	 */
	private function named() {
		return [
			[
				'type'             => 'function',
				'name'             => 'acme_gate',
				'file'             => '/srv/acme.php',
				'line_start'       => 3,
				'source_available' => true,
			],
			[
				'resolved'                  => true,
				'returns_only_literal_true' => false,
			],
		];
	}

	/**
	 * An anonymous closure with readable source.
	 *
	 * @return array<int, array<string, mixed>> Description + analysis.
	 */
	private function closure() {
		return [
			[
				'type'             => 'closure',
				'name'             => null,
				'file'             => '/srv/acme.php',
				'line_start'       => 9,
				'source_available' => true,
			],
			[
				'resolved'                  => true,
				'returns_only_literal_true' => false,
			],
		];
	}

	public function test_no_hooks_no_findings() {
		$this->assertSame( [], ( new Execution_Hooks() )->evaluate( [] ) );
	}

	public function test_named_callback_is_info_with_subject() {
		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_ability_permission_result', [ $this->named() ] ) ] );

		$finding = $this->assertSingleFinding( 'ASA013', $findings );
		$this->assertSame( Finding::SEVERITY_INFO, $finding->severity );
		$this->assertSame( 'wp_ability_permission_result', $finding->subject );
		$this->assertStringContainsString( 'acme_gate', $finding->message );
		$this->assertSame( 'wp_ability_permission_result', $finding->to_array()['subject'] );
	}

	public function test_anonymous_permission_result_callback_is_medium() {
		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_ability_permission_result', [ $this->named(), $this->closure() ] ) ] );

		$finding = $this->assertSingleFinding( 'ASA013', $findings );
		$this->assertSame( Finding::SEVERITY_MEDIUM, $finding->severity );
		$this->assertSame( Finding::CONFIDENCE_HIGH, $finding->confidence );
		$this->assertStringContainsString( 'denial into an allow', $finding->message );
	}

	public function test_unreadable_pre_execute_callback_is_medium_and_worded_accurately() {
		$unreadable = [
			[
				'type'             => 'method',
				'name'             => 'Acme::pre',
				'source_available' => false,
			],
			[ 'resolved' => false ],
		];

		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_pre_execute_ability', [ $unreadable ] ) ] );

		$finding = $this->assertSingleFinding( 'ASA013', $findings );
		$this->assertSame( Finding::SEVERITY_MEDIUM, $finding->severity );
		// It must not claim a REST/MCP permission bypass.
		$this->assertStringContainsString( 'does not bypass the permission gate there', $finding->message );
		$this->assertStringContainsString( 'WP_Ability::execute() directly', $finding->message );
	}

	public function test_anonymous_callback_on_other_hook_stays_info() {
		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_ability_execute_result', [ $this->closure() ] ) ] );

		$this->assertSame( Finding::SEVERITY_INFO, $this->assertSingleFinding( 'ASA013', $findings )->severity );
	}

	public function test_return_true_on_permission_result_by_name_is_critical_high() {
		$allow_all = [
			[
				'type'             => 'function',
				'name'             => '__return_true',
				'source_available' => false,
			],
			[
				'resolved'                  => true,
				'returns_only_literal_true' => true,
			],
		];

		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_ability_permission_result', [ $allow_all ] ) ] );

		$finding = $this->assertSingleFinding( 'ASA013', $findings );
		$this->assertSame( Finding::SEVERITY_CRITICAL, $finding->severity );
		$this->assertSame( Finding::CONFIDENCE_HIGH, $finding->confidence );
	}

	public function test_source_returning_only_true_on_permission_result_is_critical_medium() {
		$closure                                = $this->closure();
		$closure[1]['returns_only_literal_true'] = true;

		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_ability_permission_result', [ $closure ] ) ] );

		$finding = $this->assertSingleFinding( 'ASA013', $findings );
		$this->assertSame( Finding::SEVERITY_CRITICAL, $finding->severity );
		$this->assertSame( Finding::CONFIDENCE_MEDIUM, $finding->confidence );
	}

	public function test_return_true_on_pre_execute_is_not_called_a_permission_grant() {
		$allow_all = [
			[
				'type'             => 'function',
				'name'             => '__return_true',
				'source_available' => false,
			],
			[
				'resolved'                  => true,
				'returns_only_literal_true' => true,
			],
		];

		$findings = ( new Execution_Hooks() )->evaluate( [ $this->hook( 'wp_pre_execute_ability', [ $allow_all ] ) ] );

		$this->assertSame( Finding::SEVERITY_INFO, $this->assertSingleFinding( 'ASA013', $findings )->severity );
	}
}
