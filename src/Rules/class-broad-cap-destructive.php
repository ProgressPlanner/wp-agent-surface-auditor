<?php
/**
 * ASA008: Broad capability gating a destructive operation.
 *
 * @package ASA
 */

namespace ASA\Rules;

use ASA\Model\Ability_Descriptor;
use ASA\Model\Exposure;
use ASA\Model\Finding;

defined( 'ABSPATH' ) || exit;

/**
 * Flags destructive abilities whose permission gate only checks a
 * capability that effectively every user has.
 *
 * `read` and `exist` are granted to subscribers — a gate like
 * current_user_can( 'read' ) on a destructive ability is authentication-only
 * in practice. Fires only when ALL detected capability checks are broad; one
 * strong capability alongside a broad one is treated as a real gate.
 *
 * The capabilities considered are the literal ones captured from the
 * permission_callback source plus the WP 7.2+ required_capabilities core
 * enforces. When the gate is known entirely from the declared list (no
 * callback, or a callback that adds no capability) the finding is read from a
 * field — confidence high; otherwise it rests on source analysis — medium.
 */
class Broad_Cap_Destructive implements Rule {

	/**
	 * Capabilities that essentially every registered user holds.
	 *
	 * @var string[]
	 */
	const BROAD_CAPABILITIES = Capability_Gate::BROAD_CAPABILITIES;

	/**
	 * The catalog ID of this rule.
	 *
	 * @return string The rule ID.
	 */
	public function id() {
		return 'ASA008';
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
		$destructive = $descriptor->annotations['destructive'] === true
			|| $descriptor->annotations['readonly'] === false;

		if ( ! $destructive ) {
			return [];
		}

		$required = $descriptor->enforced_required_capabilities();
		$analysis = $descriptor->permission_analysis;
		$has_cb   = ( $descriptor->permission_callback['type'] ?? 'unknown' ) !== 'none';

		$literal = [];
		if ( ! empty( $analysis['resolved'] ) && is_array( $analysis['capability_checks'] ?? null ) ) {
			$literal = array_map( 'strval', $analysis['capability_checks'] );

			// A capability check we could not read literally (dynamic
			// argument) might be a strong one — do not guess.
			if ( $literal === [] && ! empty( $analysis['calls_current_user_can'] ) ) {
				return [];
			}
		} elseif ( $has_cb ) {
			// Unreadable callback: it might require a strong capability.
			return [];
		}

		$capabilities = array_values( array_unique( array_merge( $required, $literal ) ) );
		if ( $capabilities === [] ) {
			return [];
		}

		foreach ( $capabilities as $capability ) {
			if ( ! Capability_Gate::is_broad( $capability ) ) {
				return [];
			}
		}

		$confidence = $literal === [] ? Finding::CONFIDENCE_HIGH : Finding::CONFIDENCE_MEDIUM;

		return [
			new Finding(
				$this->id(),
				Finding::SEVERITY_HIGH,
				$confidence,
				'This ability declares write/destructive intent but its permission gate only checks '
					. implode( ', ', $capabilities )
					. ' — a capability effectively every registered user (and thus every authenticated agent) holds.',
				'Gate destructive operations on a capability that actually scopes them, e.g. delete_posts, '
					. 'manage_options, or a purpose-built custom capability.'
			),
		];
	}
}
