<?php
/**
 * ASA001: Missing permission_callback.
 *
 * @package ASA
 */

namespace ASA\Rules;

use ASA\Model\Ability_Descriptor;
use ASA\Model\Exposure;
use ASA\Model\Finding;

defined( 'ABSPATH' ) || exit;

/**
 * Flags abilities that have no permission gate at all: no permission
 * callback AND no enforced required capabilities.
 *
 * Since WP 7.2 the permission_callback is optional when the ability declares
 * `required_capabilities` — core then checks those capabilities instead, so a
 * missing callback alone is not a missing gate (core's own get-site-info,
 * get-environment-info and settings-get are registered that way). For the
 * stock WP_Ability class core rejects registrations with neither, so this
 * condition can only arise through a custom `ability_class` (whose
 * constructor bypasses that validation) — rare, but the single worst
 * possible state: every caller passes the gate, unless the subclass's own
 * check_permissions() override does something we cannot see.
 *
 * Declared capabilities on a class that overrides check_permissions() are
 * not credited: whether core's capability check still runs is unknown.
 *
 * Fires only on positive knowledge: when the callbacks could not be read at
 * all (`callback_origin: unavailable`), the engine's ASA000 finding covers
 * the uncertainty and this rule stays silent rather than guessing.
 */
class Missing_Permission implements Rule {

	/**
	 * The catalog ID of this rule.
	 *
	 * @return string The rule ID.
	 */
	public function id() {
		return 'ASA001';
	}

	/**
	 * Evaluate one ability.
	 *
	 * @param Ability_Descriptor $descriptor     The ability under audit.
	 * @param Exposure           $exposure       Its resolved exposure.
	 * @param Finding[]          $prior_findings Findings from earlier rules.
	 * @return Finding[] Zero or one finding.
	 */
	public function evaluate( Ability_Descriptor $descriptor, Exposure $exposure, array $prior_findings = [] ) {
		if ( $descriptor->callback_origin === 'unavailable' ) {
			return [];
		}

		$type = $descriptor->permission_callback['type'] ?? 'unknown';

		if ( $type !== 'none' || Capability_Gate::has_enforced_capabilities( $descriptor ) ) {
			return [];
		}

		$message = 'No permission_callback is attached to this ability (registered via custom class '
			. $descriptor->class_name . ') and no required capabilities are enforced. Every caller passes the permission gate.';

		if ( $descriptor->required_capabilities !== [] ) {
			$message = 'No permission_callback is attached to this ability. It declares required capabilities ('
				. implode( ', ', $descriptor->required_capabilities ) . '), but its custom class '
				. $descriptor->class_name . ' overrides check_permissions(), so core\'s capability check may not run — '
				. 'unless that override gates callers, every caller passes.';
		}

		return [
			new Finding(
				$this->id(),
				Finding::SEVERITY_CRITICAL,
				Finding::CONFIDENCE_HIGH,
				$message,
				'Declare required_capabilities (WP 7.2+) or add a permission_callback that checks a specific '
					. 'capability with current_user_can().'
			),
		];
	}
}
