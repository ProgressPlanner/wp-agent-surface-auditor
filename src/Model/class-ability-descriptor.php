<?php
/**
 * Normalized, JSON-safe snapshot of one registered Ability.
 *
 * @package ASA
 */

namespace ASA\Model;

defined( 'ABSPATH' ) || exit;

/**
 * Value object describing a registered Ability.
 *
 * Deliberately holds no live callables (the auditor never executes an
 * ability). Callbacks are represented by the JSON-safe descriptions produced
 * by Analysis\Callback_Inspector, which carry the source file/line span the
 * heuristic rules read.
 */
class Ability_Descriptor {

	/**
	 * Ability name including namespace, e.g. `my-plugin/my-ability`.
	 *
	 * @var string
	 */
	public $name = '';

	/**
	 * Human-readable label.
	 *
	 * @var string
	 */
	public $label = '';

	/**
	 * Ability description.
	 *
	 * @var string
	 */
	public $description = '';

	/**
	 * Category slug.
	 *
	 * @var string
	 */
	public $category = '';

	/**
	 * JSON Schema for the input, empty array when absent.
	 *
	 * @var array<string, mixed>
	 */
	public $input_schema = [];

	/**
	 * JSON Schema for the output, empty array when absent.
	 *
	 * @var array<string, mixed>
	 */
	public $output_schema = [];

	/**
	 * Full meta array as reported by WP_Ability::get_meta().
	 *
	 * @var array<string, mixed>
	 */
	public $meta = [];

	/**
	 * Normalized annotations: readonly / destructive / idempotent, each
	 * bool or null (null = undeclared).
	 *
	 * @var array<string, bool|null>
	 */
	public $annotations = [
		'readonly'    => null,
		'destructive' => null,
		'idempotent'  => null,
	];

	/**
	 * Whether meta.show_in_rest is true (core wp-abilities/v1 run endpoint).
	 *
	 * @var bool
	 */
	public $show_in_rest = false;

	/**
	 * Whether meta.mcp.public is declared truthy (the explicit MCP Adapter
	 * default-server opt-in). This is the raw declaration only: the effective
	 * MCP exposure (which since adapter 0.6.0 also inherits meta.public) is
	 * resolved by Mcp_Exposure_Resolver into Exposure::$mcp_public.
	 *
	 * @var bool
	 */
	public $mcp_public = false;

	/**
	 * Whether meta.public is true (WP 7.1+ high-level "available to clients"
	 * flag; seeds show_in_rest in core and MCP exposure in adapter 0.6.0+).
	 *
	 * @var bool
	 */
	public $meta_public = false;

	/**
	 * MCP component type from meta.mcp.type: 'tool' (default), 'resource'
	 * or 'prompt'.
	 *
	 * @var string
	 */
	public $mcp_type = 'tool';

	/**
	 * Concrete PHP class of the ability instance (WP_Ability or a subclass
	 * registered via the ability_class arg).
	 *
	 * @var string
	 */
	public $class_name = '';

	/**
	 * Capabilities the ability requires on every execution
	 * (WP_Ability::get_required_capabilities(), WP 7.2+). Core checks each with
	 * current_user_can() before the permission_callback; with at least one
	 * declared, the permission_callback is optional. Empty when none are
	 * declared or the WordPress version has no such concept.
	 *
	 * @var string[]
	 */
	public $required_capabilities = [];

	/**
	 * Whether this WordPress version supports required_capabilities (the
	 * getter exists, WP 7.2+). On older versions the field is always empty
	 * and core enforces no capability list.
	 *
	 * @var bool
	 */
	public $required_capabilities_supported = false;

	/**
	 * Whether the concrete ability class overrides check_permissions(). A
	 * custom ability_class that does so may not enforce required_capabilities
	 * (or the permission_callback) the way core does, so neither is credited
	 * as a gate.
	 *
	 * @var bool
	 */
	public $overrides_check_permissions = false;

	/**
	 * True when the ability is registered but missing from wp_get_abilities()
	 * in the audit's request context — a callback on the WP 7.1+
	 * wp_get_abilities_item_include / wp_get_abilities_result filters removed
	 * it from listings (input to ASA012).
	 *
	 * @var bool
	 */
	public $hidden_from_listing = false;

	/**
	 * JSON-safe description of the permission callback.
	 *
	 * @var array<string, mixed>
	 */
	public $permission_callback = [];

	/**
	 * JSON-safe description of the execute callback.
	 *
	 * @var array<string, mixed>
	 */
	public $execute_callback = [];

	/**
	 * How the callbacks were obtained: 'filter' (wp_register_ability_args
	 * capture), 'reflection' (protected-property fallback), or 'unavailable'.
	 *
	 * @var string
	 */
	public $callback_origin = 'unavailable';

	/**
	 * Heuristic signals from the permission callback's source
	 * (Callback_Inspector::analyze()).
	 *
	 * @var array<string, mixed>
	 */
	public $permission_analysis = [ 'resolved' => false ];

	/**
	 * Heuristic signals from the execute callback's source
	 * (Callback_Inspector::analyze()).
	 *
	 * @var array<string, mixed>
	 */
	public $execute_analysis = [ 'resolved' => false ];

	/**
	 * Non-fatal problems encountered while reading this ability. A non-empty
	 * list means parts of the descriptor may be incomplete.
	 *
	 * @var string[]
	 */
	public $analysis_errors = [];

	/**
	 * The required capabilities core actually enforces for this ability.
	 *
	 * Empty when none are declared, and also when a custom ability_class
	 * overrides check_permissions() — then we cannot know whether core's
	 * capability check still runs, so the list is not credited as a gate.
	 *
	 * @return string[] Enforced capability names.
	 */
	public function enforced_required_capabilities() {
		if ( $this->overrides_check_permissions ) {
			return [];
		}

		return $this->required_capabilities;
	}

	/**
	 * Export as a JSON-serializable array.
	 *
	 * @return array<string, mixed> The descriptor as plain data.
	 */
	public function to_array() {
		return [
			'name'                            => $this->name,
			'label'                           => $this->label,
			'description'                     => $this->description,
			'category'                        => $this->category,
			'input_schema'                    => $this->input_schema,
			'output_schema'                   => $this->output_schema,
			'meta'                            => $this->meta,
			'annotations'                     => $this->annotations,
			'show_in_rest'                    => $this->show_in_rest,
			'mcp_public'                      => $this->mcp_public,
			'meta_public'                     => $this->meta_public,
			'mcp_type'                        => $this->mcp_type,
			'class_name'                      => $this->class_name,
			'required_capabilities'           => $this->required_capabilities,
			'required_capabilities_supported' => $this->required_capabilities_supported,
			'overrides_check_permissions'     => $this->overrides_check_permissions,
			'hidden_from_listing'             => $this->hidden_from_listing,
			'permission_callback'             => $this->permission_callback,
			'execute_callback'                => $this->execute_callback,
			'callback_origin'                 => $this->callback_origin,
			'permission_analysis'             => $this->permission_analysis,
			'execute_analysis'                => $this->execute_analysis,
			'analysis_errors'                 => $this->analysis_errors,
		];
	}
}
