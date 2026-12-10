<?php
/**
 * Enumerates the abilities registry into normalized descriptors.
 *
 * @package ASA
 */

namespace ASA\Registry;

use ASA\Analysis\Callback_Capture;
use ASA\Analysis\Callback_Inspector;
use ASA\Model\Ability_Descriptor;
use ReflectionMethod;
use ReflectionProperty;
use Throwable;
use WP_Ability;

defined( 'ABSPATH' ) || exit;

/**
 * Reads every registered ability (the unfiltered registry when available,
 * wp_get_abilities() otherwise) and normalizes each WP_Ability into an
 * Ability_Descriptor.
 *
 * Fails safe per ability: a Throwable while reading one ability produces a
 * stub descriptor carrying the error message instead of fataling the request.
 * Nothing here executes an ability.
 */
class Ability_Registry_Reader {

	/**
	 * How the inventory was obtained and how it compares with the filtered
	 * wp_get_abilities() listing.
	 *
	 * @var array{source: string, hidden: string[], injected: string[]}
	 */
	private $listing = [
		'source'   => 'none',
		'hidden'   => [],
		'injected' => [],
	];

	/**
	 * Enumerate all registered abilities.
	 *
	 * The inventory comes from the unfiltered registry
	 * (WP_Abilities_Registry::get_all_registered()) when available: since WP
	 * 7.1, wp_get_abilities() runs the wp_get_abilities_item_include and
	 * wp_get_abilities_result filters, so a plugin could otherwise hide an
	 * ability from the audit. wp_get_abilities() is still read and compared;
	 * abilities missing from it are flagged (hidden_from_listing, ASA012), and
	 * names it returns that the registry does not hold are recorded as
	 * injected. Either list's first access triggers the registry's lazy
	 * initialization (wp_abilities_api_init), so Callback_Capture has observed
	 * every registration by the time this reads.
	 *
	 * @return Ability_Descriptor[] Descriptors keyed by ability name.
	 */
	public function read() {
		$descriptors = [];
		$registered  = $this->registered_abilities();
		$listed      = $this->listed_ability_names();

		if ( $registered !== null ) {
			$abilities                 = $registered;
			$this->listing['source']   = 'registry';
			$registered_names          = array_keys( $registered );
			$this->listing['hidden']   = $listed === null ? [] : array_values( array_diff( $registered_names, $listed ) );
			$this->listing['injected'] = $listed === null ? [] : array_values( array_diff( $listed, $registered_names ) );
		} elseif ( function_exists( 'wp_get_abilities' ) ) {
			$abilities               = wp_get_abilities();
			$this->listing['source'] = 'wp_get_abilities';
		} else {
			return $descriptors;
		}

		foreach ( $abilities as $ability ) {
			if ( ! $ability instanceof WP_Ability ) {
				continue;
			}

			try {
				$descriptor = $this->describe( $ability );
			} catch ( Throwable $t ) {
				$descriptor                  = new Ability_Descriptor();
				$descriptor->name            = $this->safe_name( $ability );
				$descriptor->analysis_errors = [
					'Could not analyze this ability: ' . $t->getMessage(),
				];
			}

			$descriptor->hidden_from_listing = in_array( $descriptor->name, $this->listing['hidden'], true );

			$descriptors[ $descriptor->name ] = $descriptor;
		}

		return $descriptors;
	}

	/**
	 * How the last read() obtained the inventory.
	 *
	 * @return array{source: string, hidden: string[], injected: string[]} Source
	 *         ('registry', 'wp_get_abilities' or 'none'), registered names missing
	 *         from wp_get_abilities(), and names wp_get_abilities() returned that
	 *         the registry does not hold.
	 */
	public function listing() {
		return $this->listing;
	}

	/**
	 * Every registered ability, unfiltered, straight from the registry.
	 *
	 * @return array<string, WP_Ability>|null Abilities keyed by name, or null
	 *                                        when the registry is unavailable.
	 */
	private function registered_abilities() {
		if ( ! class_exists( 'WP_Abilities_Registry' ) || ! method_exists( 'WP_Abilities_Registry', 'get_all_registered' ) ) {
			return null;
		}

		try {
			$registry = \WP_Abilities_Registry::get_instance();
			if ( $registry === null ) {
				return null;
			}

			$abilities = [];
			foreach ( $registry->get_all_registered() as $name => $ability ) {
				if ( $ability instanceof WP_Ability ) {
					$abilities[ (string) $name ] = $ability;
				}
			}

			return $abilities;
		} catch ( Throwable $t ) {
			return null;
		}
	}

	/**
	 * Names of the abilities wp_get_abilities() returns in this context.
	 *
	 * This runs other plugins' listing filters (that is the point of the
	 * comparison); it executes no ability.
	 *
	 * @return string[]|null Ability names, or null when unavailable.
	 */
	private function listed_ability_names() {
		if ( ! function_exists( 'wp_get_abilities' ) ) {
			return null;
		}

		try {
			$names = [];
			foreach ( wp_get_abilities() as $ability ) {
				if ( $ability instanceof WP_Ability ) {
					$names[] = $ability->get_name();
				}
			}

			return $names;
		} catch ( Throwable $t ) {
			return null;
		}
	}

	/**
	 * Normalize one ability into a descriptor.
	 *
	 * @param WP_Ability $ability The registered ability instance.
	 * @return Ability_Descriptor The normalized snapshot.
	 */
	private function describe( WP_Ability $ability ) {
		$descriptor = new Ability_Descriptor();

		$descriptor->name          = $ability->get_name();
		$descriptor->label         = $ability->get_label();
		$descriptor->description   = $ability->get_description();
		$descriptor->category      = $ability->get_category();
		$descriptor->input_schema  = $ability->get_input_schema();
		$descriptor->output_schema = $ability->get_output_schema();
		$descriptor->meta          = $ability->get_meta();
		$descriptor->class_name    = get_class( $ability );

		// Annotations: merge over null defaults so "declared false" stays
		// distinguishable from "never declared" (both matter to the rules).
		$annotations = $descriptor->meta['annotations'] ?? [];
		if ( is_array( $annotations ) ) {
			foreach ( [ 'readonly', 'destructive', 'idempotent' ] as $key ) {
				if ( array_key_exists( $key, $annotations ) && ( is_bool( $annotations[ $key ] ) || $annotations[ $key ] === null ) ) {
					$descriptor->annotations[ $key ] = $annotations[ $key ];
				}
			}
		}

		$descriptor->show_in_rest = ! empty( $descriptor->meta['show_in_rest'] );
		$descriptor->meta_public  = ( $descriptor->meta['public'] ?? null ) === true;

		$mcp_meta = $descriptor->meta['mcp'] ?? [];
		if ( is_array( $mcp_meta ) ) {
			$descriptor->mcp_public = ! empty( $mcp_meta['public'] );
			if ( isset( $mcp_meta['type'] ) && is_string( $mcp_meta['type'] ) && $mcp_meta['type'] !== '' ) {
				$descriptor->mcp_type = $mcp_meta['type'];
			}
		}

		$this->attach_required_capabilities( $ability, $descriptor );
		$this->attach_callbacks( $ability, $descriptor );

		return $descriptor;
	}

	/**
	 * Read the WP 7.2+ required capabilities and whether the class could
	 * bypass core's enforcement of them.
	 *
	 * Uses the public getter only: on WordPress versions without it core
	 * enforces no capability list, so nothing may be credited as a gate. A
	 * custom ability_class inherits the getter, so its declaration is read
	 * too; core skips argument validation for such classes, so the value is
	 * normalized defensively. Whether the class overrides check_permissions()
	 * is recorded so rules do not credit a list that may never be checked.
	 *
	 * @param WP_Ability         $ability    The ability instance.
	 * @param Ability_Descriptor $descriptor The descriptor being built.
	 * @return void
	 */
	private function attach_required_capabilities( WP_Ability $ability, Ability_Descriptor $descriptor ) {
		try {
			$declaring = ( new ReflectionMethod( $ability, 'check_permissions' ) )->getDeclaringClass()->getName();

			$descriptor->overrides_check_permissions = $declaring !== WP_Ability::class;
		} catch ( Throwable $t ) {
			$descriptor->overrides_check_permissions = true;
		}

		if ( ! method_exists( $ability, 'get_required_capabilities' ) ) {
			return;
		}

		$descriptor->required_capabilities_supported = true;

		try {
			$capabilities = $ability->get_required_capabilities();
		} catch ( Throwable $t ) {
			$descriptor->analysis_errors[] = 'Could not read required capabilities: ' . $t->getMessage();
			return;
		}

		if ( ! is_array( $capabilities ) ) {
			return;
		}

		foreach ( $capabilities as $capability ) {
			if ( is_string( $capability ) && trim( $capability ) !== '' ) {
				$descriptor->required_capabilities[] = $capability;
			}
		}

		$descriptor->required_capabilities = array_values( array_unique( $descriptor->required_capabilities ) );
	}

	/**
	 * Resolve the ability's callbacks without executing them.
	 *
	 * Preferred source is the documented wp_register_ability_args filter
	 * (Callback_Capture). When the registration was not observed — e.g. the
	 * registry initialized before this plugin loaded — we fall back to
	 * reflecting WP_Ability's protected properties, and record which path
	 * was used so findings can carry honest confidence.
	 *
	 * @param WP_Ability         $ability    The ability instance.
	 * @param Ability_Descriptor $descriptor The descriptor being built.
	 * @return void
	 */
	private function attach_callbacks( WP_Ability $ability, Ability_Descriptor $descriptor ) {
		$captured = Callback_Capture::get( $descriptor->name );

		if ( $captured !== null ) {
			$descriptor->callback_origin     = 'filter';
			$descriptor->permission_callback = Callback_Inspector::describe( $captured['permission_callback'] );
			$descriptor->execute_callback    = Callback_Inspector::describe( $captured['execute_callback'] );
		} else {
			try {
				$descriptor->callback_origin     = 'reflection';
				$descriptor->permission_callback = Callback_Inspector::describe(
					$this->read_protected( $ability, 'permission_callback' )
				);
				$descriptor->execute_callback    = Callback_Inspector::describe(
					$this->read_protected( $ability, 'execute_callback' )
				);
			} catch ( Throwable $t ) {
				$descriptor->callback_origin     = 'unavailable';
				$descriptor->permission_callback = Callback_Inspector::describe( null );
				$descriptor->execute_callback    = Callback_Inspector::describe( null );
				$descriptor->analysis_errors[]   = 'Could not read callbacks: ' . $t->getMessage();
			}
		}

		$descriptor->permission_analysis = Callback_Inspector::analyze( $descriptor->permission_callback );
		$descriptor->execute_analysis    = Callback_Inspector::analyze( $descriptor->execute_callback );
	}

	/**
	 * Read a protected property off a WP_Ability instance.
	 *
	 * WP_Ability exposes no getters for its callbacks, so this reflection read
	 * is the documented fallback. It reads state only — nothing is modified or
	 * invoked.
	 *
	 * @param WP_Ability $ability  The ability instance.
	 * @param string     $property The property name.
	 * @return mixed The property value.
	 */
	private function read_protected( WP_Ability $ability, $property ) {
		$reflection = new ReflectionProperty( WP_Ability::class, $property );
		$reflection->setAccessible( true );

		return $reflection->getValue( $ability );
	}

	/**
	 * Best-effort name for an ability that failed normalization.
	 *
	 * @param WP_Ability $ability The ability instance.
	 * @return string The ability name, or a placeholder when unreadable.
	 */
	private function safe_name( WP_Ability $ability ) {
		try {
			return $ability->get_name();
		} catch ( Throwable $t ) {
			return 'unknown-ability-' . spl_object_id( $ability );
		}
	}
}
