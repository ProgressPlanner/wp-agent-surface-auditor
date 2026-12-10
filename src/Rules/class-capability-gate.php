<?php
/**
 * Shared reasoning about WP 7.2+ required capabilities as a permission gate.
 *
 * @package ASA
 */

namespace ASA\Rules;

use ASA\Model\Ability_Descriptor;

defined( 'ABSPATH' ) || exit;

/**
 * Helper for the permission rules (ASA001/002/003/008).
 *
 * Since WP 7.2 an ability may declare `required_capabilities`. Core's
 * WP_Ability::check_permissions() checks each with current_user_can() BEFORE
 * the permission_callback, and both must pass; with at least one capability
 * declared the permission_callback is optional. So a declared, enforced list
 * is a real capability gate — the same signal a current_user_can() call in the
 * callback source gives the older rules — and the callback can only narrow it.
 *
 * Not a catalog rule: it emits no findings.
 */
class Capability_Gate {

	/**
	 * Capabilities that essentially every registered user holds.
	 *
	 * @var string[]
	 */
	const BROAD_CAPABILITIES = [ 'read', 'exist', 'level_0' ];

	/**
	 * Whether a capability is one every registered user holds.
	 *
	 * @param string $capability Capability name.
	 * @return bool True for read/exist/level_0.
	 */
	public static function is_broad( $capability ) {
		return in_array( strtolower( $capability ), self::BROAD_CAPABILITIES, true );
	}

	/**
	 * Whether the ability's enforced required capabilities include at least
	 * one capability that actually scopes callers (not a broad one).
	 *
	 * @param Ability_Descriptor $descriptor The ability under audit.
	 * @return bool True when core enforces a non-broad capability.
	 */
	public static function has_scoping_capability( Ability_Descriptor $descriptor ) {
		foreach ( $descriptor->enforced_required_capabilities() as $capability ) {
			if ( ! self::is_broad( $capability ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether core enforces any required capability for this ability.
	 *
	 * @param Ability_Descriptor $descriptor The ability under audit.
	 * @return bool True when at least one enforced capability is declared.
	 */
	public static function has_enforced_capabilities( Ability_Descriptor $descriptor ) {
		return $descriptor->enforced_required_capabilities() !== [];
	}
}
