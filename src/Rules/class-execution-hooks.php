<?php
/**
 * ASA013: Callbacks on the Abilities API execution hooks.
 *
 * @package ASA
 */

namespace ASA\Rules;

use ASA\Model\Finding;
use ASA\Registry\Hook_Reader;

defined( 'ABSPATH' ) || exit;

/**
 * Site-level check: reports callbacks hooked on the WP 7.1+ filters that can
 * change how every ability executes (see Hook_Reader::EXECUTION_HOOKS).
 *
 * These hooks apply to all abilities at once, so they are not per-ability
 * rules; the findings land in the report's `site_findings`, each carrying the
 * hook name as its subject. Severity:
 *  - info: callbacks present and readable — awareness of code that sits
 *    between agents and every ability.
 *  - medium: a wp_pre_execute_ability or wp_ability_permission_result
 *    callback is a closure or has no readable source — code that can
 *    short-circuit execution or override permission decisions, and cannot be
 *    reviewed by name.
 *  - critical: a wp_ability_permission_result callback returns literal true
 *    on every path (e.g. __return_true) — it allows every permission check,
 *    for every ability and every caller.
 *
 * Accuracy notes on the two sensitive hooks (verified in WP 7.2 core and MCP
 * Adapter 0.5–0.7): the core REST run route checks permissions in its route
 * permission_callback and the adapter checks them before calling execute(),
 * so wp_pre_execute_ability does NOT bypass the permission gate on those
 * paths — it replaces the ability's result. It does skip input preparation
 * and check_permissions() for code that calls WP_Ability::execute()
 * directly. wp_ability_permission_result runs inside check_permissions() on
 * every path and can turn a denial into an allow.
 */
class Execution_Hooks {

	/**
	 * The catalog ID of this check.
	 *
	 * @return string The rule ID.
	 */
	public function id() {
		return 'ASA013';
	}

	/**
	 * Evaluate the hook inventory.
	 *
	 * @param array<int, array<string, mixed>> $hooks Output of Hook_Reader::read().
	 * @return Finding[] One finding per hook with callbacks, subject = hook name.
	 */
	public function evaluate( array $hooks ) {
		$findings = [];

		foreach ( $hooks as $entry ) {
			$hook      = isset( $entry['hook'] ) && is_string( $entry['hook'] ) ? $entry['hook'] : '';
			$callbacks = isset( $entry['callbacks'] ) && is_array( $entry['callbacks'] ) ? $entry['callbacks'] : [];

			if ( $hook === '' || $callbacks === [] ) {
				continue;
			}

			$finding          = $this->evaluate_hook( $hook, $callbacks );
			$finding->subject = $hook;
			$findings[]       = $finding;
		}

		return $findings;
	}

	/**
	 * Build the finding for one hook.
	 *
	 * @param string            $hook      Hook name.
	 * @param array<int, mixed> $callbacks Described callbacks.
	 * @return Finding The finding.
	 */
	private function evaluate_hook( $hook, array $callbacks ) {
		$names         = [];
		$opaque        = [];
		$allows_all    = [];
		$allow_by_name = false;

		foreach ( $callbacks as $callback ) {
			if ( ! is_array( $callback ) ) {
				continue;
			}

			$info     = isset( $callback['callback'] ) && is_array( $callback['callback'] ) ? $callback['callback'] : [];
			$analysis = isset( $callback['analysis'] ) && is_array( $callback['analysis'] ) ? $callback['analysis'] : [];
			$label    = $this->label( $info );
			$names[]  = $label;

			// Opaque = anonymous (no name: closures, unresolvable values), or
			// no readable source for anything but a named function (internal
			// functions such as __return_true are known by name).
			$type     = $info['type'] ?? 'unknown';
			$has_name = isset( $info['name'] ) && is_string( $info['name'] ) && $info['name'] !== '';
			if ( ! $has_name || ( empty( $info['source_available'] ) && $type !== 'function' ) ) {
				$opaque[] = $label;
			}

			if ( ( $analysis['returns_only_literal_true'] ?? null ) === true && empty( $analysis['calls_current_user_can'] ) ) {
				$allows_all[] = $label;
				if ( ( $info['name'] ?? null ) === '__return_true' ) {
					$allow_by_name = true;
				}
			}
		}

		$role    = Hook_Reader::EXECUTION_HOOKS[ $hook ] ?? 'changes ability execution';
		$summary = sprintf( '%d callback(s) on %s (%s): %s.', count( $names ), $hook, $role, implode( ', ', $names ) );

		if ( $hook === 'wp_ability_permission_result' && $allows_all !== [] ) {
			return new Finding(
				$this->id(),
				Finding::SEVERITY_CRITICAL,
				$allow_by_name ? Finding::CONFIDENCE_HIGH : Finding::CONFIDENCE_MEDIUM,
				$summary . ' ' . implode( ', ', $allows_all ) . ' appears to return true on every path, which allows '
					. 'every permission check for every ability and every caller — including the core REST run endpoint '
					. 'and MCP tool calls.',
				'Remove the callback or make it return the incoming result unless a specific, narrower condition holds.'
			);
		}

		if ( $opaque !== [] && in_array( $hook, [ 'wp_pre_execute_ability', 'wp_ability_permission_result' ], true ) ) {
			$why = $hook === 'wp_ability_permission_result'
				? 'It runs inside every ability permission check (REST, MCP and direct PHP calls) and can turn a denial into an allow.'
				: 'It can replace any ability\'s result. On the core REST run route and MCP tool calls the permission check '
					. 'runs before execute(), so it does not bypass the permission gate there; for code that calls '
					. 'WP_Ability::execute() directly it also skips input validation and the permission check.';

			return new Finding(
				$this->id(),
				Finding::SEVERITY_MEDIUM,
				Finding::CONFIDENCE_HIGH,
				$summary . ' ' . implode( ', ', $opaque ) . ' is anonymous or has no readable source, so the auditor '
					. 'cannot say what it does. ' . $why,
				'Identify the plugin that adds the callback and review it; prefer a named function or method so it '
					. 'can be audited.'
			);
		}

		return new Finding(
			$this->id(),
			Finding::SEVERITY_INFO,
			Finding::CONFIDENCE_HIGH,
			$summary . ' This code sits between agents and every ability.',
			'Confirm each callback belongs to a plugin you trust and does what you expect.'
		);
	}

	/**
	 * Printable label for a described callback.
	 *
	 * @param array<string, mixed> $info Callback description.
	 * @return string Label, e.g. a function name or "closure at file:line".
	 */
	private function label( array $info ) {
		if ( isset( $info['name'] ) && is_string( $info['name'] ) && $info['name'] !== '' ) {
			return $info['name'];
		}

		$type = isset( $info['type'] ) && is_string( $info['type'] ) ? $info['type'] : 'unknown';

		if ( isset( $info['file'] ) && is_string( $info['file'] ) ) {
			$line = isset( $info['line_start'] ) && is_int( $info['line_start'] ) ? $info['line_start'] : 0;
			return $type . ' at ' . basename( $info['file'] ) . ':' . $line;
		}

		return $type . ' (no readable source)';
	}
}
