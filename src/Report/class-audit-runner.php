<?php
/**
 * Orchestrates one audit run: read → resolve → evaluate → report.
 *
 * @package ASA
 */

namespace ASA\Report;

use ASA\Model\Finding;
use ASA\Registry\Ability_Registry_Reader;
use ASA\Registry\Hook_Reader;
use ASA\Registry\Mcp_Exposure_Resolver;
use ASA\Rules\Execution_Hooks;
use ASA\Rules\Rule_Engine;
use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Computes the audit report from the live registries.
 *
 * Stateless except for one optional convenience: the finished report is
 * cached in a short-lived transient so dashboard reloads are instant. The
 * transient is the only thing this plugin ever writes to keep the audit
 * read-only; a fresh run bypasses and replaces it.
 */
class Audit_Runner {

	/**
	 * Transient name for the cached report.
	 */
	const CACHE_KEY = 'asa_last_report';

	/**
	 * Cache lifetime in seconds.
	 */
	const CACHE_TTL = 5 * MINUTE_IN_SECONDS;

	/**
	 * Produce the full report, from cache when allowed.
	 *
	 * @param bool $fresh Bypass and refresh the cached report.
	 * @return array<string, mixed> The JSON-serializable report.
	 */
	public function run( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = get_transient( self::CACHE_KEY );
			if ( is_array( $cached ) && isset( $cached['generated_at'] ) ) {
				$cached['from_cache'] = true;
				return $cached;
			}
		}

		$report = $this->compute();

		set_transient( self::CACHE_KEY, $report, self::CACHE_TTL );

		return $report;
	}

	/**
	 * Compute the report from the live registries.
	 *
	 * @return array<string, mixed> The JSON-serializable report.
	 */
	private function compute() {
		global $wp_version;

		$reader   = new Ability_Registry_Reader();
		$resolver = new Mcp_Exposure_Resolver();
		$engine   = new Rule_Engine();
		$scorer   = new Risk_Scorer();

		$descriptors   = $reader->read();
		$listing       = $reader->listing();
		$adapter_state = $resolver->adapter_state();
		$servers       = $resolver->servers();

		$adapter_state['inventory_errors'] = $resolver->inventory_errors();

		$hook_reader     = new Hook_Reader();
		$execution_hooks = $hook_reader->read( array_keys( Hook_Reader::EXECUTION_HOOKS ) );
		$listing_hooks   = $hook_reader->read( array_keys( Hook_Reader::LISTING_HOOKS ) );

		try {
			$site_findings = ( new Execution_Hooks() )->evaluate( $execution_hooks );
		} catch ( Throwable $t ) {
			$site_findings = [
				new Finding(
					Rule_Engine::COULD_NOT_ANALYZE,
					Finding::SEVERITY_INFO,
					Finding::CONFIDENCE_HIGH,
					'The execution-hook check (ASA013) failed: ' . $t->getMessage(),
					'Inspect the wp_pre_execute_ability / wp_ability_* filters manually.'
				),
			];
		}

		$abilities = [];
		$summary   = [
			'total_abilities'       => 0,
			'rest_exposed'          => 0,
			'mcp_public'            => 0,
			'mcp_public_inherited'  => 0,
			'capability_gated'      => 0,
			'hidden_from_listing'   => 0,
			'agent_reachable'       => 0,
			'declared_write'        => 0,
			'undeclared_intent'     => 0,
			'agent_reachable_write' => 0,
			'analysis_errors'       => 0,
			'findings_by_severity'  => array_fill_keys( Finding::SEVERITY_ORDER, 0 ),
			'abilities_by_risk'     => array_fill_keys(
				array_merge( Finding::SEVERITY_ORDER, [ Risk_Scorer::RISK_NONE ] ),
				0
			),
		];

		foreach ( $descriptors as $descriptor ) {
			$exposure = $resolver->resolve( $descriptor );
			$findings = $engine->evaluate( $descriptor, $exposure );
			$risk     = $scorer->score( $findings );

			// Annotation-declared write intent: destructive, or explicitly
			// not read-only.
			$declares_write = $descriptor->annotations['destructive'] === true
				|| $descriptor->annotations['readonly'] === false;

			$undeclared = $descriptor->annotations['readonly'] === null
				&& $descriptor->annotations['destructive'] === null;

			++$summary['total_abilities'];
			$summary['rest_exposed']          += $exposure->rest ? 1 : 0;
			$summary['mcp_public']            += $exposure->mcp_public ? 1 : 0;
			$summary['mcp_public_inherited']  += $exposure->mcp_public_source === 'public' ? 1 : 0;
			$summary['capability_gated']      += $descriptor->enforced_required_capabilities() !== [] ? 1 : 0;
			$summary['hidden_from_listing']   += $descriptor->hidden_from_listing ? 1 : 0;
			$summary['agent_reachable']       += $exposure->is_agent_reachable() ? 1 : 0;
			$summary['declared_write']        += $declares_write ? 1 : 0;
			$summary['undeclared_intent']     += $undeclared ? 1 : 0;
			$summary['agent_reachable_write'] += ( $declares_write && $exposure->is_agent_reachable() ) ? 1 : 0;
			$summary['analysis_errors']       += $descriptor->analysis_errors === [] ? 0 : 1;

			foreach ( $findings as $finding ) {
				if ( isset( $summary['findings_by_severity'][ $finding->severity ] ) ) {
					++$summary['findings_by_severity'][ $finding->severity ];
				}
			}
			++$summary['abilities_by_risk'][ $risk ];

			$finding_arrays = [];
			foreach ( $findings as $finding ) {
				$finding_arrays[] = $finding->to_array();
			}

			$abilities[] = [
				'descriptor' => $descriptor->to_array(),
				'exposure'   => $exposure->to_array(),
				'findings'   => $finding_arrays,
				'risk'       => $risk,
			];
		}

		$site_finding_arrays = [];
		foreach ( $site_findings as $finding ) {
			if ( isset( $summary['findings_by_severity'][ $finding->severity ] ) ) {
				++$summary['findings_by_severity'][ $finding->severity ];
			}
			$site_finding_arrays[] = $finding->to_array();
		}

		// Strip the internal ability_names index from the public server view.
		$public_servers = [];
		foreach ( $servers as $server ) {
			unset( $server['ability_names'] );
			$public_servers[] = $server;
		}

		return [
			'generated_at'  => gmdate( 'c' ),
			'from_cache'    => false,
			'environment'   => [
				'plugin_version' => ASA_VERSION,
				'wp_version'     => is_string( $wp_version ) ? $wp_version : '',
				'php_version'    => PHP_VERSION,
				'mcp_adapter'    => $adapter_state,
			],
			'summary'       => $summary,
			'fleet_summary' => $this->fleet_summary( $summary ),
			'coverage'      => $this->coverage_notes( $listing, $listing_hooks, $adapter_state['inventory_errors'] ),
			'site_findings' => $site_finding_arrays,
			'hooks'         => [
				'execution' => $execution_hooks,
				'listing'   => $listing_hooks,
			],
			'servers'       => $public_servers,
			'abilities'     => $abilities,
		];
	}

	/**
	 * A compact, transport-agnostic digest of this site's agent-surface posture.
	 *
	 * This is the stable contract that fleet consumers read — a MainWP child
	 * reporter, a CI gate, or anything that needs "how bad is this one site?"
	 * without the full per-ability report. It is a pure projection of the
	 * already-computed $summary: no new analysis, no I/O, no state. Keeping it
	 * small is deliberate — a fleet payload should carry counts and a grade, not
	 * ability descriptors (which would enlarge what leaves the site and duplicate
	 * the full report).
	 *
	 * `sev` speaks the Fleet Health Monitor vocabulary (`ok|warn|crit`) so an
	 * `fhm_extra_signals` consumer can hand it straight to the grade. Note this
	 * grade reflects the *highest finding severity present*, which is a smell
	 * signal, not a safety proof — consistent with §5 (a green tile is "no issues
	 * detected", never "safe").
	 *
	 * @param array<string, mixed> $summary The computed report summary.
	 * @return array<string, mixed> The fleet digest.
	 */
	private function fleet_summary( array $summary ) {
		$by_severity = isset( $summary['findings_by_severity'] ) && is_array( $summary['findings_by_severity'] )
			? $summary['findings_by_severity']
			: [];

		// Highest severity that actually has ≥1 finding (most severe first).
		$highest = null;
		foreach ( Finding::SEVERITY_ORDER as $severity ) {
			if ( ! empty( $by_severity[ $severity ] ) ) {
				$highest = $severity;
				break;
			}
		}

		$by_severity_ints = [];
		foreach ( $by_severity as $severity => $count ) {
			$by_severity_ints[ (string) $severity ] = $this->int_of( $count );
		}

		return [
			'sev'                   => $this->derive_sev( $highest ),
			'highest_severity'      => $highest, // null when no findings at all.
			'agent_reachable'       => $this->int_of( isset( $summary['agent_reachable'] ) ? $summary['agent_reachable'] : 0 ),
			'agent_reachable_write' => $this->int_of( isset( $summary['agent_reachable_write'] ) ? $summary['agent_reachable_write'] : 0 ),
			'findings_by_severity'  => $by_severity_ints,
			'analysis_errors'       => $this->int_of( isset( $summary['analysis_errors'] ) ? $summary['analysis_errors'] : 0 ),
		];
	}

	/**
	 * Narrow a mixed value to a non-negative int for the digest.
	 *
	 * The summary is typed `array<string,mixed>`, so its counts are `mixed` at
	 * the type level; this proves the int for both the reader and the analyzer.
	 *
	 * @param mixed $value Any value; only numerics contribute a count.
	 * @return int The value as an int, or 0 when not numeric.
	 */
	private function int_of( $value ) {
		return is_numeric( $value ) ? (int) $value : 0;
	}

	/**
	 * Map the highest finding severity to the Fleet Health `ok|warn|crit` grade.
	 *
	 * Critical/high map to crit (an agent-reachable write or missing gate is a
	 * fleet alarm); medium/low map to warn (a smell worth surfacing, not an
	 * alarm); info or no findings map to ok. Deliberately conservative: info-only
	 * sites (e.g. a bare ASA011 meta-tool awareness note) do not raise a grade.
	 *
	 * @param string|null $highest Highest present severity, or null.
	 * @return string One of 'ok'|'warn'|'crit'.
	 */
	private function derive_sev( $highest ) {
		switch ( $highest ) {
			case Finding::SEVERITY_CRITICAL:
			case Finding::SEVERITY_HIGH:
				return 'crit';
			case Finding::SEVERITY_MEDIUM:
			case Finding::SEVERITY_LOW:
				return 'warn';
			default:
				return 'ok';
		}
	}

	/**
	 * Statements about what this audit does NOT cover, or covers only partly.
	 *
	 * The auditor's honesty invariant (spec §4.5) forbids letting a surface it
	 * cannot see look like a clean one. The standing blind spot is the
	 * client-side (JavaScript) Abilities API (WP 7.0+): abilities registered in
	 * the browser via `registerAbility()` into the `@wordpress/abilities` store
	 * never reach the PHP registry, so this audit cannot inventory,
	 * expose-resolve, or analyze them. Their `permissionCallback` runs in the
	 * browser and is advisory, not a server-side boundary. We cannot count them
	 * from PHP without a runtime probe, so we disclose the category rather than
	 * guess a number.
	 *
	 * Conditional notes: abilities hidden from (or injected into)
	 * wp_get_abilities() by the WP 7.1+ listing filters, and MCP servers whose
	 * component lists could not be read (exposure through them may be
	 * under-reported).
	 *
	 * @param array<string, mixed>             $listing          Reader listing comparison.
	 * @param array<int, array<string, mixed>> $listing_hooks    Callbacks on the listing filters.
	 * @param mixed                            $inventory_errors MCP inventory errors.
	 * @return array<int, array<string, string>> One entry per limitation.
	 */
	private function coverage_notes( array $listing, array $listing_hooks, $inventory_errors ) {
		$notes = [
			[
				'id'      => 'client_side_abilities',
				'summary' => 'Client-side (JavaScript) abilities are not covered.',
				'detail'  => 'This audit reads the PHP abilities registry. Since WordPress 7.0 plugins can also '
					. 'register abilities in the browser via registerAbility() into the '
					. '@wordpress/abilities store; those never reach PHP, so they are not inventoried or '
					. 'analyzed here. Their permission callback runs client-side and is advisory, not a '
					. 'server-side access boundary — treat any client-registered ability as unaudited.',
			],
		];

		$hidden   = isset( $listing['hidden'] ) && is_array( $listing['hidden'] ) ? $listing['hidden'] : [];
		$injected = isset( $listing['injected'] ) && is_array( $listing['injected'] ) ? $listing['injected'] : [];

		if ( $hidden !== [] || $injected !== [] ) {
			$callbacks = [];
			foreach ( $listing_hooks as $hook ) {
				$hook_callbacks = isset( $hook['callbacks'] ) && is_array( $hook['callbacks'] ) ? $hook['callbacks'] : [];
				foreach ( $hook_callbacks as $callback ) {
					$info        = is_array( $callback ) && isset( $callback['callback'] ) && is_array( $callback['callback'] ) ? $callback['callback'] : [];
					$callbacks[] = ( isset( $hook['hook'] ) && is_string( $hook['hook'] ) ? $hook['hook'] : '?' ) . ' → '
						. ( isset( $info['name'] ) && is_string( $info['name'] ) ? $info['name'] : ( isset( $info['type'] ) && is_string( $info['type'] ) ? $info['type'] : 'unknown' ) )
						. ( isset( $info['file'] ) && is_string( $info['file'] ) ? ' (' . basename( $info['file'] ) . ')' : '' );
				}
			}

			$detail = 'wp_get_abilities() does not return the same set as the abilities registry in this request context. '
				. 'The audit reads the unfiltered registry, so every registered ability is still analyzed.';
			if ( $hidden !== [] ) {
				$detail .= ' Hidden from listings (' . count( $hidden ) . '): ' . implode( ', ', array_map( 'strval', $hidden ) ) . ' — see ASA012.';
			}
			if ( $injected !== [] ) {
				$detail .= ' Listed but not registered (' . count( $injected ) . '): ' . implode( ', ', array_map( 'strval', $injected ) )
					. ' — these cannot be run by name and are not audited.';
			}
			if ( $callbacks !== [] ) {
				$detail .= ' Listing filter callbacks: ' . implode( '; ', $callbacks ) . '.';
			}

			$notes[] = [
				'id'      => 'filtered_listing',
				'summary' => 'A plugin filters the abilities listing.',
				'detail'  => $detail,
			];
		}

		if ( is_array( $inventory_errors ) && $inventory_errors !== [] ) {
			$notes[] = [
				'id'      => 'mcp_inventory_incomplete',
				'summary' => 'Some MCP servers could not be fully inspected.',
				'detail'  => 'MCP exposure through the affected servers may be under-reported. '
					. implode( ' ', array_map( 'strval', $inventory_errors ) ),
			];
		}

		return $notes;
	}
}
