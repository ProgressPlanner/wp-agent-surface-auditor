<?php
/**
 * Read-only inventory of callbacks hooked on Abilities API filters.
 *
 * @package ASA
 */

namespace ASA\Registry;

use ASA\Analysis\Callback_Inspector;
use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Lists the callbacks other plugins attached to the Abilities API's
 * execution and listing hooks, by reading the global `$wp_filter` table.
 *
 * Read-only: hooks are inspected, never added, removed, or applied, and no
 * callback is invoked. Each callback is described with Callback_Inspector
 * (name/file/line) and analyzed for the same source signals the permission
 * rules use.
 */
class Hook_Reader {

	/**
	 * WP 7.1+ hooks that can change what an ability execution does or whether
	 * it is allowed (verified in WP_Ability, 7.2). Observation-only actions
	 * (wp_ability_invoked, wp_before/after_execute_ability) are not listed.
	 *
	 * @var array<string, string>
	 */
	const EXECUTION_HOOKS = [
		'wp_pre_execute_ability'       => 'can short-circuit WP_Ability::execute() and return its own result',
		'wp_ability_permission_result' => 'can override the result of every ability permission check, including turning a denial into an allow',
		'wp_ability_normalize_input'   => 'can rewrite ability input (or halt it with a WP_Error) before validation and the permission check',
		'wp_ability_validate_input'    => 'can override input validation results',
		'wp_ability_execute_result'    => 'can replace the result an ability\'s execute callback produced',
		'wp_ability_validate_output'   => 'can override output validation results',
	];

	/**
	 * WP 7.1+ filters that shape wp_get_abilities() listings.
	 *
	 * @var array<string, string>
	 */
	const LISTING_HOOKS = [
		'wp_get_abilities_item_include' => 'can drop individual abilities from wp_get_abilities()',
		'wp_get_abilities_result'       => 'can reshape the full wp_get_abilities() result',
	];

	/**
	 * Read the callbacks attached to the given hooks.
	 *
	 * @param string[] $hooks Hook names.
	 * @return array<int, array<string, mixed>> One entry per hook that has at
	 *         least one callback: hook, callbacks[] (priority, callback
	 *         description, analysis). Hooks without callbacks are omitted.
	 */
	public function read( array $hooks ) {
		$result = [];

		foreach ( $hooks as $hook ) {
			try {
				$callbacks = $this->callbacks_for( $hook );
			} catch ( Throwable $t ) {
				$callbacks = [
					[
						'priority' => null,
						'callback' => Callback_Inspector::describe( false ),
						'analysis' => [ 'resolved' => false ],
						'error'    => 'Could not read this hook: ' . $t->getMessage(),
					],
				];
			}

			if ( $callbacks !== [] ) {
				$result[] = [
					'hook'      => $hook,
					'callbacks' => $callbacks,
				];
			}
		}

		return $result;
	}

	/**
	 * Describe every callback on one hook.
	 *
	 * @param string $hook Hook name.
	 * @return array<int, array<string, mixed>> Described callbacks, in priority order.
	 */
	private function callbacks_for( $hook ) {
		$table = isset( $GLOBALS['wp_filter'] ) && is_array( $GLOBALS['wp_filter'] ) ? $GLOBALS['wp_filter'] : [];
		if ( ! isset( $table[ $hook ] ) ) {
			return [];
		}

		// WP_Hook keeps a public `callbacks` array: priority => [ id => [ 'function' => callable, ... ] ].
		$entry      = $table[ $hook ];
		$priorities = is_object( $entry ) && isset( $entry->callbacks ) ? $entry->callbacks : $entry;
		if ( ! is_array( $priorities ) ) {
			return [];
		}

		ksort( $priorities );

		$described = [];
		foreach ( $priorities as $priority => $callbacks ) {
			if ( ! is_array( $callbacks ) ) {
				continue;
			}

			foreach ( $callbacks as $callback ) {
				$function = is_array( $callback ) && array_key_exists( 'function', $callback ) ? $callback['function'] : null;
				$info     = Callback_Inspector::describe( $function );

				$described[] = [
					'priority' => is_int( $priority ) ? $priority : (int) $priority,
					'callback' => $info,
					'analysis' => Callback_Inspector::analyze( $info ),
				];
			}
		}

		return $described;
	}
}
