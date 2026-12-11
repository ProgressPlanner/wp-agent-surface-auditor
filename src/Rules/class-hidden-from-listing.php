<?php
/**
 * ASA012: Registered ability hidden from wp_get_abilities().
 *
 * @package ASA
 */

namespace ASA\Rules;

use ASA\Model\Ability_Descriptor;
use ASA\Model\Exposure;
use ASA\Model\Finding;

defined( 'ABSPATH' ) || exit;

/**
 * Flags abilities that are registered but filtered out of wp_get_abilities().
 *
 * Since WP 7.1, wp_get_abilities() runs the `wp_get_abilities_item_include`
 * and `wp_get_abilities_result` filters. Anything built on that listing — the
 * core REST list endpoint, the MCP Adapter's discover-abilities tool and its
 * default-server auto-discovery, and any audit that enumerates through it —
 * stops seeing the ability. Execution does not: the core REST run endpoint
 * and the adapter's execute paths fetch abilities by name through
 * wp_get_ability(), which reads the registry unfiltered. A reachable ability
 * that is missing from every listing is exactly what an inventory exists to
 * catch, hence the flag.
 *
 * The auditor reads the unfiltered registry, so the hidden ability is still
 * fully analyzed; this rule only records that it is hidden. Filters can be
 * context-dependent (per user, per request), so the comparison is a fact
 * about the audit's own request context.
 */
class Hidden_From_Listing implements Rule {

	/**
	 * The catalog ID of this rule.
	 *
	 * @return string The rule ID.
	 */
	public function id() {
		return 'ASA012';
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
		if ( ! $descriptor->hidden_from_listing ) {
			return [];
		}

		$reachable = $exposure->is_agent_reachable();

		return [
			new Finding(
				$this->id(),
				$reachable ? Finding::SEVERITY_MEDIUM : Finding::SEVERITY_LOW,
				Finding::CONFIDENCE_HIGH,
				'This ability is registered but a wp_get_abilities_item_include / wp_get_abilities_result filter '
					. 'removes it from wp_get_abilities() in the audit\'s request context, so it is missing from '
					. 'ability listings (core REST list endpoint, MCP discover-abilities).'
					. ( $reachable
						? ' It is still agent-reachable: the REST run endpoint and MCP execute paths look abilities up '
							. 'by name, which the filters do not affect.'
						: '' ),
				'Find the plugin hooking the listing filters (see the report\'s coverage notes) and confirm why it '
					. 'hides this ability. Hiding from a listing does not restrict execution — gate the ability itself.'
			),
		];
	}
}
