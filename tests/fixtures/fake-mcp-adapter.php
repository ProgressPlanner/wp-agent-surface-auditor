<?php
/**
 * Minimal stand-ins for MCP Adapter classes, for the unit suite only.
 *
 * Only what Mcp_Exposure_Resolver reads without WordPress: the 0.7.x
 * protocol-revision list. Declared conditionally so a real adapter (in an
 * integration run) always wins.
 *
 * @package ASA
 */

namespace WP\MCP\Core;

if ( ! class_exists( __NAMESPACE__ . '\\McpVersionNegotiator', false ) ) {
	/**
	 * Fake of the adapter's 0.7.x version negotiator.
	 */
	final class McpVersionNegotiator {
		const SUPPORTED_PROTOCOL_VERSIONS = [ '2026-07-28', '2025-11-25' ];
	}
}
