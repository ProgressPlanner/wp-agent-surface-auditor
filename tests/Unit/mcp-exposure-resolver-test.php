<?php
/**
 * Mcp_Exposure_Resolver tests: MCP-public rule per adapter version, default
 * server detection, and the 0.5/0.6 vs 0.7 component-list signatures.
 *
 * @package ASA
 */

use ASA\Registry\Mcp_Exposure_Resolver;

require_once dirname( __DIR__ ) . '/fixtures/fake-mcp-adapter.php';

/**
 * Fake component wrapper exposing adapter meta like McpTool does.
 */
class ASA_Fake_Mcp_Component {

	/**
	 * Originating ability name.
	 *
	 * @var string|null
	 */
	private $ability;

	/**
	 * Constructor.
	 *
	 * @param string|null $ability Originating ability name.
	 */
	public function __construct( $ability ) {
		$this->ability = $ability;
	}

	/**
	 * Adapter meta.
	 *
	 * @return array<string, string> Meta.
	 */
	public function get_adapter_meta() {
		return $this->ability === null ? [] : [ 'ability' => $this->ability ];
	}
}

/**
 * Fake 0.5/0.6-style server: list methods take no argument.
 */
class ASA_Fake_Server_06 {

	/**
	 * Tools.
	 *
	 * @return array<string, object> Keyed by tool name.
	 */
	public function get_tools() {
		return [
			'acme-do-thing'                => new stdClass(),
			'mcp-adapter-execute-ability' => new stdClass(),
		];
	}

	/**
	 * Tool wrapper lookup.
	 *
	 * @param string $name Tool name.
	 * @return ASA_Fake_Mcp_Component Wrapper.
	 */
	public function get_mcp_tool( $name ) {
		return new ASA_Fake_Mcp_Component( $name === 'acme-do-thing' ? 'acme/do-thing' : 'mcp-adapter/execute-ability' );
	}
}

/**
 * Fake schema catalog (php-mcp-schema Schemas).
 */
class ASA_Fake_Schemas {

	/**
	 * One schema per revision.
	 *
	 * @param string $revision Protocol revision.
	 * @return stdClass Fake schema carrying its revision.
	 */
	public function forVersion( $revision ) {
		$schema           = new stdClass();
		$schema->revision = $revision;
		return $schema;
	}
}

/**
 * Fake 0.7-style server: list methods require a Schema.
 */
class ASA_Fake_Server_07 {

	/**
	 * Revisions get_tools() was called with.
	 *
	 * @var string[]
	 */
	public $seen = [];

	/**
	 * Tools available for one revision; one tool exists only in 2026-07-28.
	 *
	 * @param stdClass $schema Fake schema.
	 * @return array<string, object> Keyed by tool name.
	 */
	public function get_tools( $schema ) {
		$this->seen[] = $schema->revision;

		$tools = [ 'acme-read' => new stdClass() ];
		if ( $schema->revision === '2026-07-28' ) {
			$tools['acme-new-only'] = new stdClass();
		}
		return $tools;
	}

	/**
	 * The server's schema catalog.
	 *
	 * @return ASA_Fake_Schemas Catalog.
	 */
	public function get_schemas() {
		return new ASA_Fake_Schemas();
	}

	/**
	 * Tool wrapper lookup.
	 *
	 * @param string $name Tool name.
	 * @return ASA_Fake_Mcp_Component Wrapper.
	 */
	public function get_mcp_tool( $name ) {
		return new ASA_Fake_Mcp_Component( 'acme/' . substr( $name, 5 ) );
	}
}

/**
 * Fake broken server: requires a schema but offers no get_schemas().
 */
class ASA_Fake_Server_No_Schemas {

	/**
	 * Tools.
	 *
	 * @param object $schema Schema.
	 * @return array<string, object> Tools.
	 */
	public function get_tools( $schema ) {
		return [];
	}
}

/**
 * @covers \ASA\Registry\Mcp_Exposure_Resolver
 */
class Mcp_Exposure_Resolver_Test extends ASA_TestCase {

	/**
	 * Call the private collect_component_abilities().
	 *
	 * @param object $server Fake server.
	 * @return array<int, array<string, string|null>> Components.
	 */
	private function collect( $server ) {
		$method = new ReflectionMethod( Mcp_Exposure_Resolver::class, 'collect_component_abilities' );
		$method->setAccessible( true );

		return $method->invoke( new Mcp_Exposure_Resolver(), $server, 'tool' );
	}

	public function test_explicit_mcp_public_wins_under_both_rules() {
		$meta = [
			'public' => false,
			'mcp'    => [ 'public' => true ],
		];

		$this->assertSame( [ 'public' => true, 'source' => 'mcp.public' ], Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, true ) );
		$this->assertSame( [ 'public' => true, 'source' => 'mcp.public' ], Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, false ) );
	}

	public function test_meta_public_is_inherited_only_by_the_06_rule() {
		$meta = [ 'public' => true ];

		$this->assertSame( [ 'public' => true, 'source' => 'public' ], Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, true ) );
		$this->assertSame( [ 'public' => false, 'source' => null ], Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, false ) );
	}

	public function test_explicit_mcp_public_false_overrides_meta_public() {
		$meta = [
			'public' => true,
			'mcp'    => [ 'public' => false ],
		];

		$this->assertFalse( Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, true )['public'] );
	}

	public function test_null_mcp_public_falls_through_to_meta_public() {
		// The adapter uses isset(): an explicit null is "absent".
		$meta = [
			'public' => true,
			'mcp'    => [ 'public' => null ],
		];

		$this->assertTrue( Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, true )['public'] );
	}

	public function test_malformed_mcp_meta_fails_closed() {
		$meta = [
			'public' => true,
			'mcp'    => 'yes',
		];

		$this->assertFalse( Mcp_Exposure_Resolver::mcp_public_from_meta( $meta, true )['public'] );
	}

	public function test_truthy_non_bool_mcp_public_is_cast_like_the_adapter() {
		$this->assertTrue( Mcp_Exposure_Resolver::mcp_public_from_meta( [ 'mcp' => [ 'public' => 1 ] ], true )['public'] );
		$this->assertFalse( Mcp_Exposure_Resolver::mcp_public_from_meta( [ 'public' => 1 ], true )['public'], 'meta.public must be exactly true.' );
	}

	public function test_custom_server_carrying_meta_tools_is_not_the_default() {
		$servers = Mcp_Exposure_Resolver::mark_default_servers(
			[
				[
					'id'                        => 'mcp-adapter-default-server',
					'carries_execute_meta_tool' => true,
					'only_meta_tools'           => true,
				],
				[
					'id'                        => 'acme-server',
					'carries_execute_meta_tool' => true,
					'only_meta_tools'           => false,
				],
			]
		);

		$this->assertTrue( $servers[0]['is_default'] );
		$this->assertFalse( $servers[1]['is_default'] );
	}

	public function test_filtered_default_id_falls_back_to_meta_tools_only_server() {
		$servers = Mcp_Exposure_Resolver::mark_default_servers(
			[
				[
					'id'                        => 'renamed-default',
					'carries_execute_meta_tool' => true,
					'only_meta_tools'           => true,
				],
				[
					'id'                        => 'acme-server',
					'carries_execute_meta_tool' => true,
					'only_meta_tools'           => false,
				],
			]
		);

		$this->assertTrue( $servers[0]['is_default'] );
		$this->assertFalse( $servers[1]['is_default'] );
	}

	public function test_reads_06_style_lists_without_argument() {
		$components = $this->collect( new ASA_Fake_Server_06() );

		$this->assertSame(
			[
				[ 'name' => 'acme-do-thing', 'ability' => 'acme/do-thing' ],
				[ 'name' => 'mcp-adapter-execute-ability', 'ability' => 'mcp-adapter/execute-ability' ],
			],
			$components
		);
	}

	public function test_reads_07_style_lists_across_every_protocol_revision() {
		$server     = new ASA_Fake_Server_07();
		$components = $this->collect( $server );

		$this->assertSame( [ '2026-07-28', '2025-11-25' ], $server->seen );
		$this->assertSame(
			[
				[ 'name' => 'acme-read', 'ability' => 'acme/read' ],
				[ 'name' => 'acme-new-only', 'ability' => 'acme/new-only' ],
			],
			$components
		);
	}

	public function test_schema_signature_without_schema_source_throws_instead_of_returning_empty() {
		$this->expectException( RuntimeException::class );

		$this->collect( new ASA_Fake_Server_No_Schemas() );
	}
}
