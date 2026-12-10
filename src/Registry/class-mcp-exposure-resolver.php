<?php
/**
 * Resolves MCP Adapter state and per-ability MCP exposure.
 *
 * @package ASA
 */

namespace ASA\Registry;

use ASA\Model\Ability_Descriptor;
use ASA\Model\Exposure;
use ReflectionMethod;
use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

/**
 * Reads the MCP Adapter's in-process registry (never the MCP protocol) to
 * determine which servers exist and which abilities each one carries.
 *
 * Verified against mcp-adapter v0.5.0, v0.6.x and v0.7.0–0.7.3:
 *  - Detection: class_exists( \WP\MCP\Core\McpAdapter::class ). The adapter is
 *    not on wordpress.org and may be Composer-embedded in another plugin, so
 *    "is the plugin active" checks are wrong by design. Several copies can be
 *    loaded at once (each class autoloads from whichever copy registered
 *    first), so behavior is feature-detected per class, not inferred from
 *    McpAdapter::VERSION alone.
 *  - Timing: servers register inside the mcp_adapter_init action, which the
 *    adapter fires on rest_api_init priority 15 (init 20 under WP-CLI). On a
 *    plain admin request the server list is empty — the resolver then reports
 *    *intended* exposure from the meta flags and says so.
 *  - The default server exposes three meta-tools; every MCP-public ability is
 *    reachable through its execute-ability tool without appearing in the
 *    server's own tool list. Custom servers enumerate ability names
 *    explicitly and ignore the flags.
 *  - MCP-public: 0.5.x reads meta.mcp.public only. 0.6.0+ resolves it in
 *    WP\MCP\Abilities\McpAbilityExposure::is_meta_public(): an explicit
 *    meta.mcp.public wins (cast to bool), otherwise meta.public === true is
 *    inherited; a non-array meta.mcp fails closed.
 *  - Component lists: McpServer::get_tools()/get_resources()/get_prompts()
 *    take no argument up to 0.6.x; from 0.7.0 they require a
 *    WP\McpSchema\Schema (one per MCP protocol revision), obtained from
 *    McpServer::get_schemas()->forVersion( $revision ).
 *
 * All adapter access is runtime-guarded and wrapped: an incompatible adapter
 * version degrades to "adapter present, not inspectable" or a per-server
 * error in the report, never to a fatal or a silently empty list.
 */
class Mcp_Exposure_Resolver {

	/**
	 * The adapter class name checked for detection.
	 */
	const ADAPTER_CLASS = '\\WP\\MCP\\Core\\McpAdapter';

	/**
	 * The 0.6.0+ class that holds the adapter's MCP-public rule. Its presence
	 * means the default server inherits meta.public.
	 */
	const EXPOSURE_CLASS = '\\WP\\MCP\\Abilities\\McpAbilityExposure';

	/**
	 * The 0.7.0+ class listing the protocol revisions with their own schema.
	 */
	const NEGOTIATOR_CLASS = '\\WP\\MCP\\Core\\McpVersionNegotiator';

	/**
	 * The php-mcp-schema catalog class (0.7.0+), fallback revision source.
	 */
	const SCHEMAS_CLASS = '\\WP\\McpSchema\\Schemas';

	/**
	 * Minimum adapter version whose registry shape we know how to read.
	 */
	const MIN_SUPPORTED_ADAPTER = '0.5.0';

	/**
	 * Newest adapter version this resolver was verified against. Newer
	 * versions are still read, with a note that the result is best-effort.
	 */
	const TESTED_UP_TO_ADAPTER = '0.7.3';

	/**
	 * First adapter version whose default server inherits meta.public.
	 */
	const META_PUBLIC_SINCE_ADAPTER = '0.6.0';

	/**
	 * Exposure rule: meta.mcp.public, falling back to meta.public (0.6.0+).
	 */
	const RULE_INHERITS_META_PUBLIC = 'mcp.public, else public';

	/**
	 * Exposure rule: meta.mcp.public only (0.5.x).
	 */
	const RULE_MCP_PUBLIC_ONLY = 'mcp.public only';

	/**
	 * The ability name of the default server's execute meta-tool.
	 */
	const EXECUTE_META_ABILITY = 'mcp-adapter/execute-ability';

	/**
	 * The three meta-tool abilities the default server carries.
	 *
	 * @var string[]
	 */
	const META_TOOL_ABILITIES = [
		'mcp-adapter/discover-abilities',
		'mcp-adapter/get-ability-info',
		'mcp-adapter/execute-ability',
	];

	/**
	 * Cached adapter state for this request.
	 *
	 * @var array<string, mixed>|null
	 */
	private $adapter_state = null;

	/**
	 * Cached server inventory for this request.
	 *
	 * @var array<int, array<string, mixed>>|null
	 */
	private $servers = null;

	/**
	 * Errors met while reading the server inventory.
	 *
	 * @var string[]
	 */
	private $inventory_errors = [];

	/**
	 * Describe the adapter installation on this site.
	 *
	 * @return array<string, mixed> {
	 *     Adapter state.
	 *
	 *     @type bool        $active        Adapter code is present.
	 *     @type string|null $version       Adapter version when readable.
	 *     @type bool        $supported     Version is one we can inspect (>= 0.5.0).
	 *     @type bool        $tested        Version is not newer than TESTED_UP_TO_ADAPTER.
	 *     @type bool        $initialized   mcp_adapter_init has fired in this request.
	 *     @type string      $exposure_rule How MCP-public is resolved (RULE_* constants).
	 *     @type string      $note          Human-readable qualifier for the report.
	 * }
	 */
	public function adapter_state() {
		if ( $this->adapter_state !== null ) {
			return $this->adapter_state;
		}

		$state = [
			'active'        => false,
			'version'       => null,
			'supported'     => false,
			'tested'        => false,
			'initialized'   => false,
			'exposure_rule' => self::RULE_INHERITS_META_PUBLIC,
			'note'          => '',
		];

		if ( ! class_exists( self::ADAPTER_CLASS ) ) {
			// No adapter: MCP exposure is the declared intent, read with the
			// current adapter's rule (meta.public is meant for MCP too).
			$state['note']       = 'MCP Adapter not installed — MCP exposure shown is intended (from meta.mcp.public / meta.public), not live.';
			$this->adapter_state = $state;
			return $state;
		}

		$state['active'] = true;

		$version_constant = self::ADAPTER_CLASS . '::VERSION';
		if ( defined( $version_constant ) ) {
			$version          = constant( $version_constant );
			$state['version'] = is_string( $version ) ? $version : null;
		}

		$state['supported'] = is_string( $state['version'] )
			&& version_compare( $state['version'], self::MIN_SUPPORTED_ADAPTER, '>=' );

		$state['tested'] = $state['supported'] && is_string( $state['version'] )
			&& version_compare( $state['version'], self::TESTED_UP_TO_ADAPTER, '<=' );

		$state['initialized'] = did_action( 'mcp_adapter_init' ) > 0;

		$exposure_class_loaded = class_exists( self::EXPOSURE_CLASS );
		$version_inherits      = is_string( $state['version'] )
			&& version_compare( $state['version'], self::META_PUBLIC_SINCE_ADAPTER, '>=' );

		$state['exposure_rule'] = ( $exposure_class_loaded || $version_inherits )
			? self::RULE_INHERITS_META_PUBLIC
			: self::RULE_MCP_PUBLIC_ONLY;

		$notes = [];
		if ( ! $state['supported'] ) {
			$notes[] = 'MCP Adapter version is older than ' . self::MIN_SUPPORTED_ADAPTER . ' — server inventory is not inspectable; MCP exposure shown is intended, not live.';
		} elseif ( ! $state['initialized'] ) {
			$notes[] = 'MCP Adapter has not initialized in this request context (it initializes on rest_api_init) — MCP exposure shown is intended, not live.';
		}

		if ( $state['supported'] && ! $state['tested'] ) {
			$notes[] = 'MCP Adapter ' . (string) $state['version'] . ' is newer than the newest version this audit was verified against (' . self::TESTED_UP_TO_ADAPTER . ') — the server inventory is read best-effort.';
		}

		if ( $exposure_class_loaded && ! $version_inherits ) {
			$notes[] = 'More than one copy of the MCP Adapter is loaded: McpAdapter reports version ' . (string) $state['version']
				. ', but classes from a newer copy (0.6.0+) are in use, so meta.public is inherited as MCP exposure.';
		}

		$state['note'] = implode( ' ', $notes );

		$this->adapter_state = $state;
		return $state;
	}

	/**
	 * Inventory of registered MCP servers and the ability names they carry.
	 *
	 * @return array<int, array<string, mixed>> One entry per server: id, name,
	 *                                          description, version, route info,
	 *                                          is_default, component lists, and
	 *                                          an `error` key when the server
	 *                                          could not be fully inspected.
	 */
	public function servers() {
		if ( $this->servers !== null ) {
			return $this->servers;
		}

		$this->servers = [];
		$state         = $this->adapter_state();

		if ( ! $state['active'] || ! $state['supported'] || ! $state['initialized'] ) {
			return $this->servers;
		}

		try {
			$adapter_class = ltrim( self::ADAPTER_CLASS, '\\' );
			$adapter       = $adapter_class::instance();

			foreach ( $adapter->get_servers() as $server ) {
				$this->servers[] = $this->describe_server( $server );
			}
		} catch ( Throwable $t ) {
			$this->servers            = [];
			$this->inventory_errors[] = 'Could not read the MCP server list: ' . $t->getMessage();
		}

		$this->servers = self::mark_default_servers( $this->servers );

		foreach ( $this->servers as $server ) {
			if ( isset( $server['error'] ) && is_string( $server['error'] ) ) {
				$this->inventory_errors[] = 'Server ' . (string) $server['id'] . ': ' . $server['error'];
			}
		}

		return $this->servers;
	}

	/**
	 * Errors met while reading the server inventory (after servers() ran).
	 *
	 * A non-empty list means MCP exposure through the affected servers may be
	 * under-reported; the report surfaces it as a coverage note.
	 *
	 * @return string[] Error messages.
	 */
	public function inventory_errors() {
		$this->servers();

		return $this->inventory_errors;
	}

	/**
	 * Decide which server is the adapter's default server.
	 *
	 * The well-known id (`mcp-adapter-default-server`) decides when present.
	 * Carrying the execute-ability meta-tool alone does not: custom servers
	 * may list the three meta-tools too (seen live on a plugin's own server),
	 * and they still enumerate their other tools explicitly. Only when no
	 * server has the well-known id (the id was filtered) is a server whose
	 * tools are exclusively the adapter's meta-tools treated as the default.
	 *
	 * @param array<int, array<string, mixed>> $servers Described servers.
	 * @return array<int, array<string, mixed>> Servers with `is_default` set.
	 */
	public static function mark_default_servers( array $servers ) {
		$has_well_known = false;
		foreach ( $servers as $server ) {
			if ( ( $server['id'] ?? '' ) === 'mcp-adapter-default-server' ) {
				$has_well_known = true;
				break;
			}
		}

		foreach ( $servers as $index => $server ) {
			$servers[ $index ]['is_default'] = $has_well_known
				? ( $server['id'] ?? '' ) === 'mcp-adapter-default-server'
				: ! empty( $server['carries_execute_meta_tool'] ) && ! empty( $server['only_meta_tools'] );
		}

		return $servers;
	}

	/**
	 * Resolve the exposure of one ability across all channels.
	 *
	 * @param Ability_Descriptor $descriptor The ability being resolved.
	 * @return Exposure The resolved exposure.
	 */
	public function resolve( Ability_Descriptor $descriptor ) {
		$state    = $this->adapter_state();
		$servers  = $this->servers();
		$exposure = new Exposure();

		$mcp = self::mcp_public_from_meta(
			$descriptor->meta,
			$state['exposure_rule'] === self::RULE_INHERITS_META_PUBLIC
		);

		$exposure->rest              = $descriptor->show_in_rest;
		$exposure->mcp_public        = $mcp['public'];
		$exposure->mcp_public_source = $mcp['source'];
		$exposure->adapter_active    = $state['active'];

		// Live server state is only readable in an initialized, supported
		// adapter; otherwise MCP exposure degrades to declared intent.
		$live = $state['active'] && $state['supported'] && $state['initialized'];

		$exposure->mcp_intended_only = ! $live && $exposure->mcp_public;

		foreach ( $servers as $server ) {
			$listed = in_array( $descriptor->name, $server['ability_names'], true );

			if ( $listed && ! in_array( $server['id'], $exposure->mcp_servers, true ) ) {
				$exposure->mcp_servers[] = $server['id'];

				if ( ! $server['is_default'] ) {
					$exposure->mcp_custom_servers[] = $server['id'];
				}
			}

			// Every server carrying the execute-ability meta-tool reaches
			// MCP-public abilities through it — the default server, and any
			// custom server that also lists the meta-tools.
			if ( ( $server['is_default'] || ! empty( $server['carries_execute_meta_tool'] ) ) && $exposure->mcp_public ) {
				$exposure->mcp_default_server = true;

				if ( ! $server['is_default'] && ! in_array( $server['id'], $exposure->mcp_meta_tool_servers, true ) ) {
					$exposure->mcp_meta_tool_servers[] = $server['id'];
				}
			}
		}

		return $exposure;
	}

	/**
	 * Whether ability meta makes it MCP-public, mirroring the adapter.
	 *
	 * Mirrors McpAbilityExposure::is_meta_public() (adapter 0.6.0+) when
	 * `$inherits_meta_public` is true: a non-array meta.mcp fails closed; an
	 * explicit (non-null) meta.mcp.public wins, cast to bool; otherwise
	 * meta.public must be exactly true. With `$inherits_meta_public` false it
	 * mirrors 0.5.x: meta.mcp.public alone, cast to bool.
	 *
	 * @param array<string, mixed> $meta                 Ability meta.
	 * @param bool                 $inherits_meta_public Use the 0.6.0+ rule.
	 * @return array{public: bool, source: string|null} Result and the flag that decided it.
	 */
	public static function mcp_public_from_meta( array $meta, $inherits_meta_public ) {
		$mcp_meta = $meta['mcp'] ?? [];

		if ( ! is_array( $mcp_meta ) ) {
			return [
				'public' => false,
				'source' => null,
			];
		}

		if ( isset( $mcp_meta['public'] ) ) {
			$public = (bool) $mcp_meta['public'];

			return [
				'public' => $public,
				'source' => $public ? 'mcp.public' : null,
			];
		}

		if ( $inherits_meta_public && ( $meta['public'] ?? null ) === true ) {
			return [
				'public' => true,
				'source' => 'public',
			];
		}

		return [
			'public' => false,
			'source' => null,
		];
	}

	/**
	 * Normalize one McpServer into plain data.
	 *
	 * @param object $server A \WP\MCP\Core\McpServer instance.
	 * @return array<string, mixed> JSON-safe server description.
	 */
	private function describe_server( $server ) {
		$info = [
			'id'                        => '',
			'name'                      => '',
			'description'               => '',
			'version'                   => '',
			'namespace'                 => '',
			'route'                     => '',
			'url'                       => '',
			'is_default'                => false,
			'carries_execute_meta_tool' => false,
			'only_meta_tools'           => false,
			'tools'                     => [],
			'resources'                 => [],
			'prompts'                   => [],
			'ability_names'             => [],
		];

		try {
			$info['id']          = (string) $server->get_server_id();
			$info['name']        = (string) $server->get_server_name();
			$info['description'] = (string) $server->get_server_description();
			$info['version']     = (string) $server->get_server_version();
			$info['namespace']   = (string) $server->get_server_route_namespace();
			$info['route']       = (string) $server->get_server_route();
			$info['url']         = rest_url( trim( $info['namespace'], '/' ) . '/' . trim( $info['route'], '/' ) );

			$info['tools']     = $this->collect_component_abilities( $server, 'tool' );
			$info['resources'] = $this->collect_component_abilities( $server, 'resource' );
			$info['prompts']   = $this->collect_component_abilities( $server, 'prompt' );

			$ability_names = [];
			foreach ( [ 'tools', 'resources', 'prompts' ] as $component_type ) {
				foreach ( $info[ $component_type ] as $component ) {
					if ( is_string( $component['ability'] ) && $component['ability'] !== '' ) {
						$ability_names[] = $component['ability'];
					}
				}
			}
			$info['ability_names'] = array_values( array_unique( $ability_names ) );

			// Inputs to mark_default_servers() and to meta-tool reachability.
			$info['carries_execute_meta_tool'] = in_array( self::EXECUTE_META_ABILITY, $info['ability_names'], true );

			$tool_abilities = [];
			foreach ( $info['tools'] as $tool ) {
				$tool_abilities[] = is_string( $tool['ability'] ) ? $tool['ability'] : '';
			}
			$info['only_meta_tools'] = $tool_abilities !== []
				&& array_diff( $tool_abilities, self::META_TOOL_ABILITIES ) === [];
		} catch ( Throwable $t ) {
			$info['error'] = 'Could not fully inspect this server: ' . $t->getMessage();
		}

		return $info;
	}

	/**
	 * Call a server's component-list method under either adapter signature.
	 *
	 * Up to 0.6.x the list methods take no argument. From 0.7.0 they require
	 * a WP\McpSchema\Schema and return only the components that project onto
	 * that protocol revision; this unions the lists over every revision the
	 * adapter supports (the same per-server Schemas catalog the adapter's own
	 * `wp mcp-adapter list --protocol` command uses), keyed by component name.
	 *
	 * @param object $server      A \WP\MCP\Core\McpServer instance.
	 * @param string $list_method get_tools, get_resources or get_prompts.
	 * @return array<int|string, mixed> Components keyed by name/URI.
	 * @throws RuntimeException When the signature needs a schema we cannot obtain.
	 */
	private function call_list_method( $server, $list_method ) {
		$reflection = new ReflectionMethod( $server, $list_method );

		if ( $reflection->getNumberOfRequiredParameters() === 0 ) {
			$list = $server->{$list_method}();
			return is_array( $list ) ? $list : [];
		}

		if ( ! method_exists( $server, 'get_schemas' ) ) {
			throw new RuntimeException( 'The component list methods require a protocol schema, but this adapter version offers no get_schemas() to obtain one.' );
		}

		$schemas = $server->get_schemas();
		if ( ! is_object( $schemas ) || ! method_exists( $schemas, 'forVersion' ) ) {
			throw new RuntimeException( 'The server\'s schema catalog has no forVersion() method.' );
		}

		$revisions = self::protocol_revisions();
		if ( $revisions === [] ) {
			throw new RuntimeException( 'The component list methods require a protocol schema, but no supported MCP protocol revision could be determined.' );
		}

		$components = [];
		foreach ( $revisions as $revision ) {
			$list = $server->{$list_method}( $schemas->forVersion( $revision ) );
			if ( is_array( $list ) ) {
				$components += $list;
			}
		}

		return $components;
	}

	/**
	 * The MCP protocol revisions the loaded adapter has schemas for.
	 *
	 * @return string[] Revision identifiers, e.g. '2025-11-25'.
	 */
	private static function protocol_revisions() {
		$negotiator_constant = self::NEGOTIATOR_CLASS . '::SUPPORTED_PROTOCOL_VERSIONS';
		$revisions           = [];

		if ( class_exists( self::NEGOTIATOR_CLASS ) && defined( $negotiator_constant ) ) {
			$revisions = constant( $negotiator_constant );
		} elseif ( class_exists( self::SCHEMAS_CLASS ) ) {
			$callable = [ ltrim( self::SCHEMAS_CLASS, '\\' ), 'supportedVersions' ];
			if ( is_callable( $callable ) ) {
				$revisions = call_user_func( $callable );
			}
		}

		if ( ! is_array( $revisions ) ) {
			return [];
		}

		return array_values( array_filter( $revisions, 'is_string' ) );
	}

	/**
	 * List one component type of a server with its ability mapping.
	 *
	 * Uses the DTO lists for the component keys, then maps each entry back to
	 * its originating ability via the internal Mcp* wrappers' adapter meta
	 * (`adapter_meta['ability']`, set for ability-backed components since
	 * v0.5.0 and unchanged through 0.7.3). Entries built from raw callables
	 * have no ability and map null.
	 *
	 * @param object $server A \WP\MCP\Core\McpServer instance.
	 * @param string $type   'tool', 'resource' or 'prompt'.
	 * @return array<int, array<string, string|null>> Component name/key plus
	 *                                                originating ability name.
	 */
	private function collect_component_abilities( $server, $type ) {
		$components = [];

		$list_method   = 'get_' . $type . 's';
		$lookup_method = 'get_mcp_' . $type;

		if ( ! method_exists( $server, $list_method ) ) {
			return $components;
		}

		$dtos = $this->call_list_method( $server, $list_method );

		foreach ( array_keys( $dtos ) as $key ) {
			$entry = [
				'name'    => (string) $key,
				'ability' => null,
			];

			try {
				if ( method_exists( $server, $lookup_method ) ) {
					$wrapper = $server->{$lookup_method}( (string) $key );
					if ( is_object( $wrapper ) && method_exists( $wrapper, 'get_adapter_meta' ) ) {
						$adapter_meta = $wrapper->get_adapter_meta();
						if ( is_array( $adapter_meta ) && isset( $adapter_meta['ability'] ) && is_string( $adapter_meta['ability'] ) ) {
							$entry['ability'] = $adapter_meta['ability'];
						}
					}
				}
			} catch ( Throwable $t ) {
				unset( $t );
			}

			$components[] = $entry;
		}

		return $components;
	}
}
