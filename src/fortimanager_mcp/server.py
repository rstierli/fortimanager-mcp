"""Main MCP server implementation for FortiManager.

Uses the MCPServer decorator pattern for tool registration.
Supports two modes:
- full: All 253 tools loaded (default)
- dynamic: Only discovery tools loaded (~90% context reduction)
"""

import asyncio
import contextlib
import hmac
import json
import logging
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.utilities.func_metadata import func_metadata
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError as PydanticValidationError

from fortimanager_mcp import __version__
from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.utils.adom_locks import release_held_locks
from fortimanager_mcp.utils.config import SingleLineLogFormatter, get_settings
from fortimanager_mcp.utils.errors import client_safe_error

# Get settings
settings = get_settings()

# Configure logging
console_handler = logging.StreamHandler()
console_handler.setFormatter(SingleLineLogFormatter(settings.LOG_FORMAT))
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    handlers=[console_handler],
)
logger = logging.getLogger(__name__)

# Global client instance
_fmg_client: FortiManagerClient | None = None


def get_fmg_client() -> FortiManagerClient | None:
    """Get the global FortiManager client instance."""
    return _fmg_client


#: What the SDK allows by itself when it is handed no settings
#: (``MCPServer.streamable_http_app``, whose ``host`` defaults to 127.0.0.1
#: whatever address the server is bound to). Settings of our own replace that
#: list, so the loopback entries are put back by hand.
_LOOPBACK_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_LOOPBACK_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")


def transport_security_for(
    allowed_hosts: list[str], allowed_origins: list[str]
) -> TransportSecuritySettings:
    """The host and origin checks of the HTTP transport, always switched on.

    Loopback, plus what ``MCP_ALLOWED_HOSTS`` lists, plus what
    ``MCP_ALLOWED_ORIGINS`` lists (#139). The configured hosts are added to
    the loopback entries, not put in their place: a health probe or a local
    client on 127.0.0.1 keeps working once a proxy hostname is configured.
    The origins are added to the loopback origins the same way, for a browser
    client that reaches the public hostname; every other ``Origin`` gets 403.

    With neither setting this is the loopback-only check the SDK applies when
    it is handed nothing, also for a server bound to 0.0.0.0. Passing it
    explicitly lets either setting be used without the other.
    """
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[*_LOOPBACK_HOSTS, *allowed_hosts],
        allowed_origins=[*_LOOPBACK_ORIGINS, *allowed_origins],
    )


# Create the MCP server.
#
# Lifecycle ownership of the process-global ``_fmg_client`` is deliberately
# held by exactly one path: ``run_http``'s ``app_lifespan`` in HTTP mode and
# ``run_stdio`` in stdio mode. We do NOT pass a ``lifespan`` here. The server
# runs its ``lifespan`` per request/session in stateless-HTTP-style
# transports, which would connect-then-disconnect the shared client around
# every call and drop the session out from under concurrent requests.
#
# ``stateless_http`` and ``transport_security`` are NOT constructor arguments
# on mcp 2.x -- they moved to the transport layer, so they are passed to
# ``streamable_http_app()`` in ``run_http`` instead. Both still have to be
# set: dropping them here without setting them there would silently make the
# HTTP deployment stateful and unbound by the allowed-hosts list.
mcp = MCPServer(
    "fortimanager-mcp",
    version=__version__,
    dependencies=["pyfmg", "pydantic-settings"],
)

if settings.MASKING_ENABLED:
    # Must run before ANY tool is registered, including health_check below:
    # tool modules self-register at import time, and this patches mcp.tool.
    #
    # Fail-closed by design: MaskingError propagates and aborts startup when
    # FMG_MASKING_KEY is missing or invalid. A deployment that asked for
    # masking must not run without it.
    from fortimanager_mcp.masking.wrapper import install_masking  # noqa: E402

    install_masking(mcp)
    logger.info(
        "MASKING_ENABLED - tool outputs are masked and masking tokens are "
        "refused as tool arguments (issue #34)"
    )


# Health check tool (always available)
@mcp.tool()
async def health_check() -> str:
    """Check FortiManager MCP server health and connection status."""
    mode = settings.FMG_TOOL_MODE
    if mode == "full":
        tool_info = "All 253 tools loaded"
    else:
        tool_info = "Discovery tools + dynamic execution"
    return f"FortiManager MCP Server is healthy (mode: {mode}, {tool_info})"


# Dynamic mode: lightweight discovery tools
def register_dynamic_tools(mcp_server: MCPServer) -> None:
    """Register discovery tools for dynamic mode only."""

    @mcp_server.tool()
    async def find_fortimanager_tool(operation: str) -> dict[str, Any]:
        """Discover FortiManager tools by operation name/keywords.

        Args:
            operation: Search term or operation description

        Returns:
            Matching tools with usage instructions
        """
        op = operation.lower().strip()

        # Define available tools and their categories (253 tools total)
        tool_catalog = {
            "system": [
                ("get_system_status", "Get FortiManager system status and version info"),
                ("get_ha_status", "Get High Availability cluster status"),
                ("list_adoms", "List all Administrative Domains"),
                ("get_adom", "Get specific ADOM details"),
                ("list_devices", "List devices in an ADOM"),
                ("get_device", "Get specific device information"),
                ("list_device_groups", "List device groups in an ADOM"),
                ("list_tasks", "List background tasks"),
                ("get_task", "Get task details by ID"),
                ("wait_for_task", "Wait for a task to complete"),
                ("list_packages", "List policy packages in an ADOM"),
                ("get_package", "Get policy package details"),
                ("install_package", "Install policy package to devices"),
                ("install_device_settings", "Install device settings only"),
                ("lock_adom", "Lock ADOM for editing (workspace mode)"),
                ("unlock_adom", "Unlock ADOM"),
                ("commit_adom", "Commit ADOM changes"),
            ],
            "device": [
                ("list_device_vdoms", "List VDOMs for a device"),
                ("get_device_status", "Get device connection and sync status"),
                ("search_devices", "Search devices with filters"),
                ("add_device", "Add a new device to FortiManager"),
                ("add_model_device", "Add offline model device"),
                ("list_metadata_variables", "List metadata variables and per-device values"),
                ("check_device_variables", "Check a device's metadata variables"),
                ("set_metadata_variable", "Set a device's value for a metadata variable"),
                ("delete_device", "Remove a device from FortiManager"),
                ("add_devices_bulk", "Add multiple devices at once"),
                ("delete_devices_bulk", "Remove multiple devices at once"),
                ("update_device", "Update device metadata"),
                ("reload_device_list", "Refresh device list cache"),
                ("get_device_realtime_status", "Get live device status"),
                ("get_device_interfaces", "Get device interface information"),
                (
                    "get_device_interface_config",
                    "Read device-DB interface config, filter by VLAN/name",
                ),
                (
                    "get_device_client_location",
                    "Asset Identity: locate a client (ip/mac/hostname) -> AP/switch/VLAN",
                ),
            ],
            "device_config": [
                ("create_device_interface", "Create VLAN subinterface in device DB"),
                ("update_device_interface", "Update device-DB interface fields"),
                ("delete_device_interface", "Delete device-DB interface"),
                ("list_device_dhcp_servers", "List device-DB DHCP server scopes"),
                ("create_device_dhcp_server", "Create DHCP scope (range/gateway/DNS)"),
                ("update_device_dhcp_server", "Update DHCP scope by id"),
                ("delete_device_dhcp_server", "Delete DHCP scope by id"),
                ("list_device_vaps", "List wireless VAPs (SSIDs) in device DB"),
                ("create_device_vap", "Create wireless VAP/SSID with VLAN mapping"),
                ("delete_device_vap", "Delete wireless VAP"),
                ("assign_vap_to_wtp_profile", "Add VAP to FortiAP profile radios"),
                ("list_device_wtp_profiles", "List FortiAP (WTP) profiles in device DB"),
                ("get_device_wtp_profile", "Get a FortiAP (WTP) profile, radios included"),
                (
                    "update_device_wtp_profile_radio",
                    "Update one radio's channel/channel-bonding",
                ),
                ("list_device_wtps", "List managed FortiAPs (wtp) in device DB"),
                ("get_device_wtp", "Get a managed FortiAP by wtp-id (serial)"),
                ("create_device_wtp", "Register a managed FortiAP (wtp-id, wtp-profile)"),
                ("update_device_wtp", "Update a managed FortiAP's fields"),
                ("delete_device_wtp", "Delete a managed FortiAP registration"),
                ("create_device_sniffer", "Create a firewall sniffer definition on a device"),
                (
                    "create_device_on_demand_sniffer",
                    "Create a bounded on-demand packet sniffer on a device",
                ),
            ],
            "policy": [
                ("create_package", "Create a new policy package"),
                ("delete_package", "Delete a policy package"),
                ("clone_package", "Clone an existing package"),
                ("assign_package", "Assign package to devices"),
                ("list_firewall_policies", "List policies in a package"),
                ("get_firewall_policy", "Get policy details"),
                ("get_policy_services", "Resolve a policy's services to details"),
                ("create_firewall_policy", "Create a new firewall policy"),
                ("update_firewall_policy", "Update an existing policy"),
                ("delete_firewall_policy", "Delete a firewall policy"),
                ("delete_firewall_policies_bulk", "Bulk delete policies"),
                ("move_firewall_policy", "Reorder policy position"),
                ("search_firewall_policies", "Search policies with filters"),
                ("list_policy_blocks", "List policy blocks in an ADOM"),
                ("list_policy_block_policies", "List the policies held in a policy block"),
                ("preview_install", "Preview the CLI a package/device-settings install would push"),
                ("get_preview_result", "Re-fetch an install preview result"),
                ("create_local_in_policy", "Create a new IPv4 local-in policy"),
                ("create_local_in_policy6", "Create a new IPv6 local-in policy"),
                ("delete_local_in_policy", "Delete an IPv4 local-in policy"),
                ("delete_local_in_policy6", "Delete an IPv6 local-in policy"),
                (
                    "get_local_in_policy",
                    "Get detailed information about a specific IPv4 local-in policy",
                ),
                (
                    "get_local_in_policy6",
                    "Get detailed information about a specific IPv6 local-in policy",
                ),
                ("list_local_in_policies", "List IPv4 local-in policies in a policy package"),
                ("list_local_in_policies6", "List IPv6 local-in policies in a policy package"),
                ("update_local_in_policy", "Update an existing IPv4 local-in policy"),
                ("update_local_in_policy6", "Update an existing IPv6 local-in policy"),
            ],
            "object": [
                ("list_addresses", "List firewall address objects"),
                ("get_address", "Get address object details"),
                ("create_address_subnet", "Create subnet address"),
                ("create_address_host", "Create host address"),
                ("create_address_fqdn", "Create FQDN address"),
                ("create_address_range", "Create IP range address"),
                ("update_address", "Update address object"),
                ("delete_address", "Delete address object"),
                ("list_address_groups", "List address groups"),
                ("get_address_group", "Get address group details"),
                ("create_address_group", "Create address group"),
                ("update_address_group", "Update address group"),
                ("delete_address_group", "Delete address group"),
                ("list_services", "List service objects"),
                ("get_service", "Get service details"),
                ("create_service_tcp_udp", "Create TCP/UDP service"),
                ("create_service_icmp", "Create ICMP service"),
                ("update_service", "Update service object"),
                ("delete_service", "Delete service object"),
                ("list_service_groups", "List service groups"),
                ("get_service_group", "Get service group details"),
                ("create_service_group", "Create service group"),
                ("update_service_group", "Update service group members and comment"),
                ("delete_service_group", "Delete service group"),
                ("search_objects", "Search all object types"),
            ],
            "script": [
                ("list_scripts", "List CLI scripts in ADOM"),
                ("get_script", "Get script content and details"),
                ("create_script", "Create a new CLI script"),
                ("update_script", "Update existing script"),
                ("delete_script", "Delete a script"),
                ("execute_script_on_device", "Run script on single device"),
                ("execute_script_on_devices", "Run script on multiple devices"),
                ("execute_script_on_device_group", "Run script on device group"),
                ("execute_script_on_package", "Run script on package/ADOM DB"),
                ("get_script_log_latest", "Get latest execution log"),
                ("get_script_log_summary", "Get execution history"),
                ("get_script_log_output", "Get specific log output"),
            ],
            "template": [
                ("list_templates", "List provisioning templates"),
                ("get_template", "Get template details"),
                ("list_system_templates", "List system templates (devprof)"),
                ("get_system_template", "Get system template details"),
                ("assign_system_template", "Assign template to device"),
                ("assign_system_template_bulk", "Bulk assign system template"),
                ("unassign_system_template", "Remove template assignment"),
                ("list_cli_templates", "List CLI templates"),
                ("get_cli_template", "Read a CLI template and its script"),
                ("list_cli_template_groups", "List CLI template groups"),
                ("get_cli_template_group", "Get CLI template group"),
                ("create_cli_template_group", "Create CLI template group"),
                ("delete_cli_template_group", "Delete CLI template group"),
                ("list_template_groups", "List template groups"),
                ("get_template_group", "Get template group"),
                ("assign_template_group", "Assign template group"),
                ("validate_template", "Validate template against device"),
            ],
            "sdwan": [
                ("list_sdwan_templates", "List SD-WAN templates"),
                ("get_sdwan_template", "Get SD-WAN template details"),
                ("create_sdwan_template", "Create SD-WAN template"),
                ("delete_sdwan_template", "Delete SD-WAN template"),
                ("assign_sdwan_template", "Assign template to device"),
                ("assign_sdwan_template_bulk", "Bulk assign SD-WAN template"),
                ("unassign_sdwan_template", "Remove template assignment"),
                ("get_device_sdwan", "Get device-DB SD-WAN config (members/zones/rules)"),
                ("get_sdwan_template_config", "Get SD-WAN template body (members/SLAs/rules)"),
                ("get_bgp_template", "Get BGP template body (AS/neighbors/networks)"),
                ("update_bgp_template", "Change neighbor-group options in a BGP template"),
                ("get_device_bgp", "Get device-DB BGP config (AS/neighbors/networks)"),
                ("get_device_static_routes", "Get device-DB IPv4 static routes"),
                (
                    "get_device_sdwan_monitor",
                    "Live SD-WAN Monitor: member link/bandwidth + SLA health",
                ),
                ("get_device_bgp_status", "Live BGP: peer state, learned paths, BGP routes"),
                (
                    "diagnose_ipsec_tunnel",
                    "Diagnose a down IPsec overlay tunnel: underlay, IKE, health checks, hub",
                ),
                ("resolve_datasource", "Resolve objects a config attribute can reference"),
            ],
            "security_profile": [
                ("get_profile_group", "Get a firewall security profile group"),
                ("create_antivirus_profile", "Create an antivirus profile"),
                ("create_application_list", "Create an application-control list"),
                ("create_dnsfilter_profile", "Create a DNS filter profile"),
                ("create_webfilter_profile", "Create a web filter profile"),
                ("delete_antivirus_profile", "Delete an antivirus profile"),
                ("delete_application_list", "Delete an application-control list"),
                ("delete_dnsfilter_profile", "Delete a DNS filter profile"),
                ("delete_webfilter_profile", "Delete a web filter profile"),
                ("get_antivirus_profile", "Get detailed information about an antivirus profile"),
                (
                    "get_application_list",
                    "Get detailed information about an application-control list",
                ),
                ("get_dnsfilter_profile", "Get detailed information about a DNS filter profile"),
                ("get_webfilter_profile", "Get detailed information about a web filter profile"),
                ("list_antivirus_profiles", "List antivirus profiles in an ADOM"),
                ("list_application_lists", "List application-control lists in an ADOM"),
                ("list_dnsfilter_profiles", "List DNS filter profiles in an ADOM"),
                ("list_webfilter_profiles", "List web filter profiles in an ADOM"),
                ("update_antivirus_profile", "Update an existing antivirus profile"),
                ("update_application_list", "Update an existing application-control list"),
                ("update_dnsfilter_profile", "Update an existing DNS filter profile"),
                ("update_webfilter_profile", "Update an existing web filter profile"),
            ],
            "security_profile_advanced": [
                (
                    "add_ips_sensor_signature_override",
                    "Add a signature filter/override entry to an IPS sensor",
                ),
                ("create_dlp_profile", "Create a DLP (Data Loss Prevention) profile"),
                ("create_ips_sensor", "Create an IPS sensor"),
                ("create_ssl_ssh_profile", "Create an SSL/SSH inspection profile"),
                ("create_waf_profile", "Create a WAF (Web Application Firewall) profile"),
                ("delete_dlp_profile", "Delete a DLP profile"),
                ("delete_ips_sensor", "Delete an IPS sensor"),
                ("delete_ssl_ssh_profile", "Delete an SSL/SSH inspection profile"),
                ("delete_waf_profile", "Delete a WAF profile"),
                ("get_dlp_profile", "Get detailed information about a DLP profile"),
                ("get_ips_sensor", "Get detailed information about an IPS sensor"),
                (
                    "get_ssl_ssh_profile",
                    "Get detailed information about an SSL/SSH inspection profile",
                ),
                ("get_waf_profile", "Get detailed information about a WAF profile"),
                ("list_dlp_profiles", "List DLP (Data Loss Prevention) profiles in an ADOM"),
                (
                    "list_ips_sensor_signature_overrides",
                    "List the signature-filter/override entries of an IPS sensor",
                ),
                ("list_ips_sensors", "List IPS sensors in an ADOM"),
                ("list_ssl_ssh_profiles", "List SSL/SSH inspection profiles in an ADOM"),
                ("list_waf_profiles", "List WAF (Web Application Firewall) profiles in an ADOM"),
                (
                    "remove_ips_sensor_signature_override",
                    "Remove a signature filter/override entry from an IPS sensor",
                ),
                ("update_dlp_profile", "Update a DLP profile's top-level settings"),
                ("update_ips_sensor", "Update an IPS sensor's top-level settings"),
                ("update_ssl_ssh_profile", "Update an SSL/SSH inspection profile"),
                ("update_waf_profile", "Update a WAF profile's top-level settings"),
            ],
            "vpn": [
                (
                    "create_device_ipsec_phase1_interface",
                    "Create an IPsec phase1-interface (remote gateway / IKE SA) in a device's device DB",
                ),
                (
                    "create_device_ipsec_phase2_interface",
                    "Create an IPsec phase2-interface (tunnel/traffic selector) in a device's device DB",
                ),
                (
                    "delete_device_ipsec_phase1_interface",
                    "Delete an IPsec phase1-interface from a device's device DB",
                ),
                (
                    "delete_device_ipsec_phase2_interface",
                    "Delete an IPsec phase2-interface from a device's device DB",
                ),
                (
                    "get_device_ipsec_phase1_interface",
                    "Get one IPsec phase1-interface (remote gateway) from a device's device DB",
                ),
                (
                    "get_device_ipsec_phase2_interface",
                    "Get one IPsec phase2-interface (tunnel/selector) from a device's device DB",
                ),
                (
                    "get_device_sslvpn_settings",
                    "Get the SSL-VPN (Agentless VPN) settings object from a device's device DB",
                ),
                (
                    "get_device_sslvpn_web_portal",
                    "Get an SSL-VPN web portal from a device's device DB",
                ),
                (
                    "list_device_ipsec_phase1_interfaces",
                    "List IPsec phase1-interface (remote gateway) definitions in a device's device DB",
                ),
                (
                    "list_device_ipsec_phase2_interfaces",
                    "List IPsec phase2-interface (tunnel/selector) definitions in a device's device DB",
                ),
                (
                    "update_device_ipsec_phase1_interface",
                    "Update fields on a device-DB IPsec phase1-interface, unspecified fields unchanged",
                ),
                (
                    "update_device_ipsec_phase2_interface",
                    "Update fields on a device-DB IPsec phase2-interface, unspecified fields unchanged",
                ),
                (
                    "update_device_sslvpn_settings",
                    "Update the SSL-VPN (Agentless VPN) settings object in a device's device DB",
                ),
                (
                    "update_device_sslvpn_web_portal",
                    "Update an SSL-VPN web portal in a device's device DB",
                ),
            ],
            "revision": [
                (
                    "diff_adom_revision",
                    "Diff a past ADOM DB revision against the CURRENT live ADOM",
                ),
                (
                    "diff_device_revision",
                    "Diff a past device DB revision against the CURRENT device DB",
                ),
                (
                    "diff_policy_package",
                    "Diff a policy package's objects at a past ADOM revision against its CURRENT live state",
                ),
                ("get_adom_revision", "Get one ADOM DB revision's metadata"),
                (
                    "get_device_revision",
                    "Check out one device DB revision's stored configuration text",
                ),
                ("list_adom_revisions", "List the ADOM DB revision history for an ADOM"),
                (
                    "list_device_revisions",
                    "List the device DB revision history for a managed device",
                ),
                (
                    "list_policy_revisions",
                    "List the change log for a policy package's firewall policies",
                ),
                ("revert_adom_revision", "Revert the live ADOM DB to a past revision"),
                ("revert_device_revision", "Revert a device's device DB to a past revision"),
                (
                    "revert_firewall_policy",
                    "Restore a firewall policy to a past change-log snapshot",
                ),
            ],
            "fmg_ops": [
                ("add_packet_capture", "Add a new FortiManager packet capture definition"),
                ("delete_task", "Delete a task record from FortiManager's task list"),
                ("get_fmg_license", "Get the FortiManager license/contract status"),
                (
                    "get_packet_capture_status",
                    "Get the running/packet-count status of packet captures",
                ),
                ("list_packet_captures", "List existing FortiManager packet capture definitions"),
                ("start_packet_capture", "Start a packet capture from an existing definition"),
                ("stop_packet_capture", "Stop a running packet capture"),
                ("trigger_fmg_backup", "Trigger a FortiManager system backup to a remote server"),
                (
                    "trigger_fmg_restore",
                    "Restore the FortiManager system from a backup on a remote server",
                ),
            ],
            "device_group": [
                ("add_device_to_group", "Add a single device to a device group"),
                ("add_devices_to_group_bulk", "Add multiple devices to a device group in one call"),
                ("add_group_to_group", "Nest a device group inside another device group"),
                (
                    "create_device_group",
                    "Create a device group in FortiManager's device manager database",
                ),
                ("delete_device_group", "Delete a device group from FortiManager"),
                ("remove_device_from_group", "Remove a single device from a device group"),
                (
                    "remove_devices_from_group_bulk",
                    "Remove multiple devices from a device group in one call",
                ),
                ("remove_group_from_group", "Remove a nested group from its parent device group"),
            ],
            "firmware": [
                (
                    "create_firmware_template",
                    "Create a firmware template enforcing a version per platform",
                ),
                ("delete_firmware_template", "Delete an unassigned firmware template"),
                (
                    "list_firmware_templates",
                    "List firmware templates with versions, schedule and assignment",
                ),
                (
                    "get_firmware_upgrade_path",
                    "Preview the multi-step firmware upgrade path to a target version",
                ),
                (
                    "get_firmware_upgrade_report",
                    "Get the firmware upgrade report for a device under a named profile",
                ),
                ("list_available_firmware", "List firmware versions available for a platform"),
                (
                    "list_firmware_images",
                    "List firmware image files stored on the FortiManager's local disk",
                ),
                ("upgrade_device_firmware", "Trigger a firmware upgrade on a managed device"),
            ],
            "object_usage": [
                (
                    "find_duplicate_objects",
                    "Find objects with identical content configured under different names",
                ),
                ("find_object_usage", "Find everywhere an ADOM object is referenced (where-used)"),
            ],
            "policy_lookup": [
                (
                    "policy_lookup",
                    "Simulate a firewall policy lookup for a traffic 5-tuple against a managed device",
                ),
            ],
            "device_proxy": [
                ("query_device_api", "Read an allowlisted FortiOS diagnostic API path on a device"),
            ],
            "policy_sync": [
                (
                    "get_package_install_status",
                    "Per-device policy package assignment and install status",
                ),
                (
                    "check_device_policy_sync",
                    "Compare a device's policies (revision / device DB) with its package",
                ),
            ],
        }

        # Search for matching tools
        matches = []
        keywords = op.split()

        # An exact category name lists that category alone: "policy_sync"
        # would otherwise also pull in all of "policy" (a substring of it)
        # and the 20-result cap below would cut its own tools off.
        exact = op.replace(" ", "_")
        if exact in tool_catalog:
            tool_catalog = {exact: tool_catalog[exact]}

        for category, tools in tool_catalog.items():
            # Check if searching by category
            if op in category or category in op:
                matches.extend([(name, desc, category) for name, desc in tools])
                continue

            # Search by keywords in tool names and descriptions
            for name, desc in tools:
                if any(kw in name.lower() or kw in desc.lower() for kw in keywords):
                    matches.append((name, desc, category))

        if not matches:
            return {
                "found": False,
                "message": f"No tools found for '{operation}'",
                "hint": "Try broader terms like: policy, device, script, template, sdwan, object, system",
                "categories": list(tool_catalog.keys()),
            }

        return {
            "found": True,
            "count": len(matches),
            "tools": [
                {"name": name, "description": desc, "category": cat}
                for name, desc, cat in matches[:20]  # Limit to 20 results
            ],
            "usage": "Use execute_fortimanager_tool(tool_name, parameters) to run a tool",
        }

    @mcp_server.tool()
    async def list_fortimanager_categories() -> dict[str, Any]:
        """List all FortiManager tool categories and their tool counts.

        Returns:
            Categories with descriptions and tool counts
        """
        return {
            "total_tools": 253,
            "categories": {
                "system": {
                    "count": 17,
                    "description": "System status, ADOM management, tasks, packages",
                },
                "device": {
                    "count": 17,
                    "description": (
                        "Device management, VDOMs, bulk operations, interface config, "
                        "client location"
                    ),
                },
                "device_config": {
                    "count": 21,
                    "description": (
                        "Device-DB configuration: VLAN interfaces, DHCP servers, "
                        "wireless VAPs/SSIDs, FortiAP profile assignment, WTP-profile "
                        "radio channel/bonding, managed FortiAP (wtp) registration, "
                        "firewall sniffer + on-demand-sniffer definitions"
                    ),
                },
                "policy": {
                    "count": 27,
                    "description": "Firewall policies, packages, installation, local-in policies",
                },
                "object": {
                    "count": 25,
                    "description": "Addresses, services, groups, object search",
                },
                "script": {
                    "count": 12,
                    "description": "CLI scripts, execution, logs",
                },
                "template": {
                    "count": 17,
                    "description": "Provisioning templates, system templates, CLI template groups",
                },
                "sdwan": {
                    "count": 17,
                    "description": (
                        "SD-WAN templates, assignment, device config + live monitor, "
                        "datasource resolution"
                    ),
                },
                "security_profile": {
                    "count": 21,
                    "description": (
                        "Antivirus, application-control, DNS filter, and web filter profile CRUD"
                    ),
                },
                "security_profile_advanced": {
                    "count": 23,
                    "description": (
                        "DLP, IPS sensor (incl. signature overrides), SSL/SSH "
                        "inspection, and WAF profile CRUD"
                    ),
                },
                "vpn": {
                    "count": 14,
                    "description": (
                        "Device-DB IPsec phase1/phase2 interfaces, SSL-VPN settings and web portals"
                    ),
                },
                "revision": {
                    "count": 11,
                    "description": "ADOM/device/policy-package revision history, diff, and revert",
                },
                "fmg_ops": {
                    "count": 9,
                    "description": (
                        "FortiManager license, system backup/restore, task deletion, packet capture"
                    ),
                },
                "device_group": {
                    "count": 8,
                    "description": "Device group CRUD, membership, and group nesting",
                },
                "firmware": {
                    "count": 8,
                    "description": (
                        "Firmware image listing, upgrade path preview, device firmware upgrade, "
                        "and firmware templates"
                    ),
                },
                "object_usage": {
                    "count": 2,
                    "description": "Duplicate-object detection and object where-used lookup",
                },
                "policy_lookup": {
                    "count": 1,
                    "description": "Simulate a firewall policy lookup for a traffic 5-tuple",
                },
                "device_proxy": {
                    "count": 1,
                    "description": "Read-only FortiOS API access to devices through FortiManager",
                },
                "policy_sync": {
                    "count": 2,
                    "description": (
                        "Package install status per device, and device-vs-package policy comparison"
                    ),
                },
            },
            "usage": "Use find_fortimanager_tool(category) to see tools in a category",
        }

    @mcp_server.tool()
    async def execute_fortimanager_tool(
        tool_name: str, parameters: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Execute a FortiManager tool by name with parameters.

        Args:
            tool_name: Name of the tool to execute (e.g., 'list_devices')
            parameters: Dictionary of parameters for the tool

        Returns:
            Tool execution result
        """
        # Import tools module dynamically
        try:
            import importlib

            # Allowlist of valid tool names (auto-generated from tool modules)
            _TOOL_MODULES = {
                "system_tools": {
                    "get_system_status",
                    "get_ha_status",
                    "list_adoms",
                    "get_adom",
                    "list_devices",
                    "get_device",
                    "list_device_groups",
                    "list_tasks",
                    "get_task",
                    "wait_for_task",
                    "list_packages",
                    "get_package",
                    "install_package",
                    "install_device_settings",
                    "lock_adom",
                    "unlock_adom",
                    "commit_adom",
                },
                "dvm_tools": {
                    "list_device_vdoms",
                    "get_device_status",
                    "search_devices",
                    "add_device",
                    "add_model_device",
                    "list_metadata_variables",
                    "check_device_variables",
                    "set_metadata_variable",
                    "delete_device",
                    "add_devices_bulk",
                    "delete_devices_bulk",
                    "update_device",
                    "reload_device_list",
                    "get_device_realtime_status",
                    "get_device_interfaces",
                    "get_device_interface_config",
                    "get_device_client_location",
                },
                "device_config_tools": {
                    "create_device_interface",
                    "update_device_interface",
                    "delete_device_interface",
                    "list_device_dhcp_servers",
                    "create_device_dhcp_server",
                    "update_device_dhcp_server",
                    "delete_device_dhcp_server",
                    "list_device_vaps",
                    "create_device_vap",
                    "delete_device_vap",
                    "assign_vap_to_wtp_profile",
                    "list_device_wtp_profiles",
                    "get_device_wtp_profile",
                    "update_device_wtp_profile_radio",
                    "list_device_wtps",
                    "get_device_wtp",
                    "create_device_wtp",
                    "update_device_wtp",
                    "delete_device_wtp",
                    "create_device_sniffer",
                    "create_device_on_demand_sniffer",
                },
                "policy_tools": {
                    "list_policy_blocks",
                    "list_policy_block_policies",
                    "create_package",
                    "delete_package",
                    "clone_package",
                    "assign_package",
                    "list_firewall_policies",
                    "get_firewall_policy",
                    "get_policy_services",
                    "create_firewall_policy",
                    "update_firewall_policy",
                    "delete_firewall_policy",
                    "delete_firewall_policies_bulk",
                    "move_firewall_policy",
                    "search_firewall_policies",
                    "preview_install",
                    "get_preview_result",
                    # local-in-policy (2026-08-14 batch, adjacent to #58's fix in PR #61 -
                    # deliberately left get_policy_services/update_service_group untouched
                    # here so that PR merges cleanly)
                    "list_local_in_policies",
                    "get_local_in_policy",
                    "create_local_in_policy",
                    "update_local_in_policy",
                    "delete_local_in_policy",
                    "list_local_in_policies6",
                    "get_local_in_policy6",
                    "create_local_in_policy6",
                    "update_local_in_policy6",
                    "delete_local_in_policy6",
                },
                "object_tools": {
                    "list_addresses",
                    "get_address",
                    "create_address_subnet",
                    "create_address_host",
                    "create_address_fqdn",
                    "create_address_range",
                    "update_address",
                    "delete_address",
                    "list_address_groups",
                    "get_address_group",
                    "create_address_group",
                    "update_address_group",
                    "delete_address_group",
                    "list_services",
                    "get_service",
                    "create_service_tcp_udp",
                    "create_service_icmp",
                    "update_service",
                    "delete_service",
                    "list_service_groups",
                    "get_service_group",
                    "create_service_group",
                    "update_service_group",
                    "delete_service_group",
                    "search_objects",
                },
                "script_tools": {
                    "list_scripts",
                    "get_script",
                    "create_script",
                    "update_script",
                    "delete_script",
                    "execute_script_on_device",
                    "execute_script_on_devices",
                    "execute_script_on_device_group",
                    "execute_script_on_package",
                    "get_script_log_latest",
                    "get_script_log_summary",
                    "get_script_log_output",
                },
                "template_tools": {
                    "list_templates",
                    "get_template",
                    "list_system_templates",
                    "get_system_template",
                    "assign_system_template",
                    "assign_system_template_bulk",
                    "unassign_system_template",
                    "list_cli_templates",
                    "get_cli_template",
                    "list_cli_template_groups",
                    "get_cli_template_group",
                    "create_cli_template_group",
                    "delete_cli_template_group",
                    "list_template_groups",
                    "get_template_group",
                    "assign_template_group",
                    "validate_template",
                },
                "sdwan_tools": {
                    "list_sdwan_templates",
                    "get_sdwan_template",
                    "create_sdwan_template",
                    "delete_sdwan_template",
                    "assign_sdwan_template",
                    "assign_sdwan_template_bulk",
                    "unassign_sdwan_template",
                    "get_device_sdwan",
                    "get_device_sdwan_monitor",
                    "get_device_bgp_status",
                    "diagnose_ipsec_tunnel",
                    "get_sdwan_template_config",
                    "get_bgp_template",
                    "update_bgp_template",
                    "get_device_bgp",
                    "get_device_static_routes",
                    "resolve_datasource",
                },
                # --- 2026-08-14 high-priority tool expansion batch ---
                "security_profile_tools": {
                    "get_profile_group",
                    "list_antivirus_profiles",
                    "get_antivirus_profile",
                    "create_antivirus_profile",
                    "update_antivirus_profile",
                    "delete_antivirus_profile",
                    "list_webfilter_profiles",
                    "get_webfilter_profile",
                    "create_webfilter_profile",
                    "update_webfilter_profile",
                    "delete_webfilter_profile",
                    "list_dnsfilter_profiles",
                    "get_dnsfilter_profile",
                    "create_dnsfilter_profile",
                    "update_dnsfilter_profile",
                    "delete_dnsfilter_profile",
                    "list_application_lists",
                    "get_application_list",
                    "create_application_list",
                    "update_application_list",
                    "delete_application_list",
                },
                "security_profile_advanced_tools": {
                    "list_ips_sensors",
                    "get_ips_sensor",
                    "create_ips_sensor",
                    "update_ips_sensor",
                    "delete_ips_sensor",
                    "list_ips_sensor_signature_overrides",
                    "add_ips_sensor_signature_override",
                    "remove_ips_sensor_signature_override",
                    "list_ssl_ssh_profiles",
                    "get_ssl_ssh_profile",
                    "create_ssl_ssh_profile",
                    "update_ssl_ssh_profile",
                    "delete_ssl_ssh_profile",
                    "list_dlp_profiles",
                    "get_dlp_profile",
                    "create_dlp_profile",
                    "update_dlp_profile",
                    "delete_dlp_profile",
                    "list_waf_profiles",
                    "get_waf_profile",
                    "create_waf_profile",
                    "update_waf_profile",
                    "delete_waf_profile",
                },
                "vpn_tools": {
                    "list_device_ipsec_phase1_interfaces",
                    "get_device_ipsec_phase1_interface",
                    "create_device_ipsec_phase1_interface",
                    "update_device_ipsec_phase1_interface",
                    "delete_device_ipsec_phase1_interface",
                    "list_device_ipsec_phase2_interfaces",
                    "get_device_ipsec_phase2_interface",
                    "create_device_ipsec_phase2_interface",
                    "update_device_ipsec_phase2_interface",
                    "delete_device_ipsec_phase2_interface",
                    "get_device_sslvpn_settings",
                    "update_device_sslvpn_settings",
                    "get_device_sslvpn_web_portal",
                    "update_device_sslvpn_web_portal",
                },
                "device_group_tools": {
                    "create_device_group",
                    "delete_device_group",
                    "add_device_to_group",
                    "remove_device_from_group",
                    "add_devices_to_group_bulk",
                    "remove_devices_from_group_bulk",
                    "add_group_to_group",
                    "remove_group_from_group",
                },
                "revision_tools": {
                    "list_device_revisions",
                    "get_device_revision",
                    "diff_device_revision",
                    "revert_device_revision",
                    "list_adom_revisions",
                    "get_adom_revision",
                    "diff_adom_revision",
                    "revert_adom_revision",
                    "list_policy_revisions",
                    "diff_policy_package",
                    "revert_firewall_policy",
                },
                "firmware_tools": {
                    "get_firmware_upgrade_path",
                    "list_available_firmware",
                    "list_firmware_images",
                    "upgrade_device_firmware",
                    "get_firmware_upgrade_report",
                    "list_firmware_templates",
                    "create_firmware_template",
                    "delete_firmware_template",
                },
                "object_usage_tools": {
                    "find_object_usage",
                    "find_duplicate_objects",
                },
                "fmg_ops_tools": {
                    "trigger_fmg_backup",
                    "trigger_fmg_restore",
                    "list_packet_captures",
                    "add_packet_capture",
                    "start_packet_capture",
                    "stop_packet_capture",
                    "get_packet_capture_status",
                    "get_fmg_license",
                    "delete_task",
                },
                "policy_lookup_tools": {
                    "policy_lookup",
                },
                "device_proxy_tools": {
                    "query_device_api",
                },
                "policy_sync_tools": {
                    "get_package_install_status",
                    "check_device_policy_sync",
                },
            }

            # Find the tool function via allowlist. In dynamic mode the tool
            # submodules are never imported at startup, so a package-attribute
            # lookup would always miss — import the owning module on first use
            # (registration side effects are harmless; the initial tools/list
            # already went out with only the discovery tools).
            tool_func = None
            for module_name, allowed_names in _TOOL_MODULES.items():
                if tool_name in allowed_names:
                    module = importlib.import_module(f"fortimanager_mcp.tools.{module_name}")
                    tool_func = getattr(module, tool_name, None)
                    break

            if not tool_func:
                return {
                    "error": f"Tool '{tool_name}' not found",
                    "hint": "Use find_fortimanager_tool() to discover available tools",
                }

            # Execute the tool. The arguments are validated and coerced the
            # way a direct MCP call validates them (Tool.run), or a "false"
            # string opens a confirm gate and a string is iterated as a list
            # of ids. One difference is kept: the SDK model drops a name it
            # does not know, and a misspelt ``adom`` would then run against
            # the default ADOM, so an unknown name is refused, by name.
            params = parameters or {}
            metadata = func_metadata(tool_func, structured_output=False)
            accepted = {
                field.alias or name for name, field in metadata.arg_model.model_fields.items()
            }
            unknown = sorted(set(params) - accepted)
            if unknown:
                return {
                    "error": (
                        f"Unknown argument(s): {', '.join(unknown)}. "
                        f"Accepted: {', '.join(sorted(accepted)) or 'none'}."
                    ),
                    "error_code": "validation_error",
                    "tool": tool_name,
                }
            try:
                validated = metadata.validate_arguments(params)
            except PydanticValidationError as exc:
                # Where and why only: pydantic's own text repeats the value.
                details = "; ".join(
                    f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
                    for err in exc.errors()
                )
                return {
                    "error": f"Invalid arguments: {details}",
                    "error_code": "validation_error",
                    "tool": tool_name,
                }
            result = await tool_func(**validated)
            # A tool reports its own failure as a result, under an "error"
            # key or status "error": the call ran, it did not succeed.
            failed = isinstance(result, dict) and (
                "error" in result or result.get("status") == "error"
            )
            return {"success": not failed, "result": result}

        except Exception as e:
            # Scrubbed like the tools scrub their own: an API error names
            # the endpoint it failed on.
            msg, code = client_safe_error(e)
            return {
                "error": msg,
                "error_code": code,
                "tool": tool_name,
            }


# Prompts load in both tool modes: a client only pays for one it requests
from fortimanager_mcp import prompts  # noqa: E402, F401

# Conditional tool loading based on FMG_TOOL_MODE
if settings.FMG_TOOL_MODE == "dynamic":
    # Dynamic mode: register discovery tools only
    logger.info("Loading in DYNAMIC mode - discovery tools only (~90% context reduction)")
    register_dynamic_tools(mcp)

else:
    # Full mode: Load all tools (default behavior)
    logger.info("Loading in FULL mode - all 253 tools")

    # Import all tool modules (registers them with the server)
    from fortimanager_mcp.tools import (  # noqa: E402, F401
        device_config_tools,
        device_group_tools,
        device_proxy_tools,
        dvm_tools,
        firmware_tools,
        fmg_ops_tools,
        object_tools,
        object_usage_tools,
        policy_lookup_tools,
        policy_sync_tools,
        policy_tools,
        revision_tools,
        script_tools,
        sdwan_tools,
        security_profile_advanced_tools,
        security_profile_tools,
        system_tools,
        template_tools,
        vpn_tools,
    )


def main() -> None:
    """Entry point for the MCP server."""
    import sys

    # Determine server mode from settings
    server_mode = settings.MCP_SERVER_MODE

    if server_mode == "auto":
        # Auto-detect: stdio if no TTY, http otherwise
        if not sys.stdin.isatty():
            server_mode = "stdio"
        else:
            server_mode = "http"

    logger.info(f"Starting FortiManager MCP Server in {server_mode} mode...")
    logger.info(f"Tool mode: {settings.FMG_TOOL_MODE}")

    if server_mode == "stdio":
        # Claude Desktop / stdio mode
        run_stdio()
    else:
        # HTTP mode for Docker/web
        logger.info(
            f"Starting MCP server in HTTP mode on {settings.MCP_SERVER_HOST}:{settings.MCP_SERVER_PORT}"
        )
        run_http()


async def _connect_in_background(client: FortiManagerClient) -> None:
    """Make the startup connect attempt without holding up the transport.

    Awaiting it before serving made ``initialize`` wait out the whole connect
    timeout when FortiManager was unreachable: 30 s by default, which is also
    Claude Code's MCP connect timeout, so the server showed as failed. A
    failure here only logs. The client keeps trying on each tool call
    (``ensure_connected``), so tools work once FortiManager is reachable.
    """
    try:
        await client.ensure_connected()
        logger.info("FortiManager connection established")
    except Exception as e:
        logger.warning(
            f"FortiManager connection failed: {e}. Tools retry the connection on their next call."
        )


def _start_fmg_client() -> "asyncio.Task[None] | None":
    """Create the global client and start connecting it in the background.

    Returns the connect task, for :func:`_stop_fmg_client` to cancel.
    """
    global _fmg_client

    if not settings.FORTIMANAGER_HOST:
        logger.warning(
            "FORTIMANAGER_HOST not configured. Set environment variables or .env file to connect."
        )
        _fmg_client = None
        return None

    logger.info("Initializing FortiManager connection")
    _fmg_client = FortiManagerClient.from_settings(settings, connect_on_demand=True)
    return asyncio.create_task(_connect_in_background(_fmg_client))


async def _stop_fmg_client(connect_task: "asyncio.Task[None] | None") -> None:
    """Cancel a pending connect, release held ADOM locks, disconnect.

    The client's requests are capped first (``prepare_shutdown``), so neither
    the unlock nor the logout waits out FORTIMANAGER_TIMEOUT when FortiManager
    has stopped answering.
    """
    if connect_task is not None:
        connect_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await connect_task
    logger.info("Closing FortiManager connection")
    if _fmg_client:
        _fmg_client.prepare_shutdown()
        await release_held_locks(_fmg_client)
        await _fmg_client.disconnect()


def run_stdio() -> None:
    """Run MCP server in stdio mode for Claude Desktop / LM Studio.

    Owns the FortiManager-client lifecycle for the server's full lifetime
    (single-owner pattern — see the note next to ``mcp = MCPServer(...)``).
    Starts serving at once and connects in the background; disconnects once
    at shutdown.
    """

    async def stdio_main() -> None:
        connect_task = _start_fmg_client()
        try:
            await mcp.run_stdio_async()
        finally:
            await _stop_fmg_client(connect_task)

    asyncio.run(stdio_main())


class _BodyTooLarge(Exception):
    """Raised inside the wrapped receive when a body outgrows its cap."""


class BodyLimitMiddleware:
    """ASGI middleware that bounds the size of a request body.

    The Streamable HTTP handler buffers the entire body into memory before
    decoding it, so an unbounded body is an unbounded allocation. Reject
    anything over ``max_bytes`` with 413. ``max_bytes <= 0`` disables the guard.
    """

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or self.max_bytes <= 0:
            await self.app(scope, receive, send)
            return

        declared = dict(scope.get("headers", [])).get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > self.max_bytes:
                    await self._reject(send)
                    return
            except ValueError:
                pass  # malformed header: fall through to counting the real bytes

        # Content-Length is advisory (absent on chunked bodies, and a client may
        # simply lie), so also count what actually arrives.
        received = 0
        over_limit = False
        responded = False

        async def counting_receive() -> Any:
            nonlocal received, over_limit
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    over_limit = True
                    raise _BodyTooLarge
            return message

        async def gated_send(message: Any) -> None:
            nonlocal responded
            # Once the cap trips, drop whatever downstream emits. Starlette's
            # ServerErrorMiddleware turns the abort into a 500 and re-raises;
            # letting that through would both mislabel the error and make the
            # 413 below a second response on the same request.
            if over_limit:
                return
            if message["type"] == "http.response.start":
                responded = True
            await send(message)

        try:
            await self.app(scope, counting_receive, gated_send)
        except _BodyTooLarge:
            pass

        # Checked outside the except so the guard still answers if some
        # middleware swallows the abort instead of re-raising it.
        if over_limit and not responded:
            await self._reject(send)

    async def _reject(self, send: Any) -> None:
        logger.warning("Rejected request body over MCP_MAX_REQUEST_BYTES (%d)", self.max_bytes)
        payload = json.dumps(
            {"error": "Payload Too Large", "detail": f"Request body exceeds {self.max_bytes} bytes"}
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


def _ensure_http_auth_or_die() -> None:
    """Fail closed: refuse to expose the HTTP transport without authentication.

    The HTTP server fronts the full tool surface (including destructive device
    add/delete, policy install, and script execution on managed devices), so it
    must never run unauthenticated. Require ``MCP_AUTH_TOKEN`` unless the
    operator explicitly opts out with ``MCP_ALLOW_NO_AUTH=true`` (only safe on
    a trusted, isolated bind such as 127.0.0.1 behind a gateway), in which case
    we log a CRITICAL warning.

    Raises ``SystemExit`` when no token is configured and the opt-out is not set,
    or when the token cannot be encoded as UTF-8.
    """
    if settings.MCP_AUTH_TOKEN:
        # A non-UTF-8 byte in the environment reaches us as a lone surrogate,
        # which the Bearer check cannot encode: every request would be a 500.
        try:
            settings.MCP_AUTH_TOKEN.encode()
        except UnicodeEncodeError:
            raise SystemExit(
                "FATAL: MCP_AUTH_TOKEN is not valid UTF-8, so no request could match "
                "it. Set a token such as the output of `openssl rand -hex 32`."
            ) from None
        return
    if not settings.MCP_ALLOW_NO_AUTH:
        raise SystemExit(
            "FATAL: refusing to start the HTTP transport without MCP_AUTH_TOKEN -- every "
            "tool (including device add/delete, policy install, and script execution on "
            "managed devices) would be exposed unauthenticated. Set a token (e.g. "
            "`openssl rand -hex 32`), or set MCP_ALLOW_NO_AUTH=true to explicitly run "
            "without auth (not recommended; only safe on a trusted, isolated bind such "
            "as 127.0.0.1 behind a gateway)."
        )
    logger.critical(
        "MCP_ALLOW_NO_AUTH=true: HTTP transport is running WITHOUT authentication on "
        "%s:%s -- every tool is exposed to anyone who can reach this port.",
        settings.MCP_SERVER_HOST,
        settings.MCP_SERVER_PORT,
    )


# Seconds uvicorn waits at shutdown for open connections, then cancels what
# is left; a tool call still running then is cancelled too. The lifespan
# shutdown that follows spends up to FortiManagerClient._SHUTDOWN_IO_BUDGET
# on FortiManager, and the two together must fit docker stop's 10 s. 3 s, as
# in fortianalyzer-mcp (#165).
GRACEFUL_SHUTDOWN_TIMEOUT = 3


def run_http() -> None:
    """Run MCP server in HTTP mode with Starlette wrapper and optional auth."""
    _ensure_http_auth_or_die()

    from collections.abc import AsyncIterator
    from contextlib import asynccontextmanager

    import uvicorn
    from starlette.applications import Starlette
    from starlette.middleware import Middleware
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Mount, Route
    from starlette.types import ASGIApp, Receive, Scope, Send

    # Health check endpoint
    async def health_endpoint(request: Request) -> JSONResponse:
        """HTTP health check endpoint for Docker health checks."""
        # /health is unauthenticated, so it must not make FortiManager calls.
        is_connected = _fmg_client is not None and _fmg_client.is_reachable
        return JSONResponse(
            {
                "status": "healthy",
                "service": "fortimanager-mcp",
                "fortimanager_connected": is_connected,
            },
            status_code=200,
        )

    # Auth middleware
    class AuthMiddleware:
        """ASGI middleware that enforces Bearer token auth when MCP_AUTH_TOKEN is set."""

        def __init__(self, app: ASGIApp) -> None:
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] not in ("http", "websocket"):
                await self.app(scope, receive, send)
                return

            # Allow health endpoint without auth
            path = scope.get("path", "")
            if path == "/health":
                await self.app(scope, receive, send)
                return

            # No token => unauthenticated mode. run_http() only reaches here when
            # the operator explicitly set MCP_ALLOW_NO_AUTH=true (otherwise it
            # refuses to start), so this is an acknowledged, logged opt-out.
            token = settings.MCP_AUTH_TOKEN
            if not token:
                await self.app(scope, receive, send)
                return

            # Check Authorization header. Compare raw bytes: the caller picks
            # the header, so it need not be UTF-8, and compare_digest raises
            # on non-ASCII str. Decoding first turns a wrong token into a 500.
            headers = dict(scope.get("headers", []))
            auth_header = headers.get(b"authorization", b"")

            if not hmac.compare_digest(auth_header, f"Bearer {token}".encode()):
                response = JSONResponse(
                    {"error": "Unauthorized", "detail": "Invalid or missing Bearer token"},
                    status_code=401,
                )
                await response(scope, receive, send)
                return

            await self.app(scope, receive, send)

    # Lifespan context manager
    @asynccontextmanager
    async def app_lifespan(app: Starlette) -> AsyncIterator[None]:
        """Ensure MCP session manager and FortiManager client start."""
        async with mcp.session_manager.run():
            connect_task = _start_fmg_client()
            try:
                yield
            finally:
                await _stop_fmg_client(connect_task)

    # Create Starlette app with health route, MCP mount, and auth middleware
    app = Starlette(
        routes=[
            Route("/health", health_endpoint, methods=["GET"]),
            # stateless_http/transport_security live here on mcp 2.x; see
            # the MCPServer construction above.
            Mount(
                "/",
                app=mcp.streamable_http_app(
                    stateless_http=settings.MCP_STATELESS_HTTP,
                    transport_security=transport_security_for(
                        settings.MCP_ALLOWED_HOSTS, settings.MCP_ALLOWED_ORIGINS
                    ),
                ),
            ),
        ],
        lifespan=app_lifespan,
        # Auth first so unauthenticated callers are rejected on headers alone,
        # before the body cap has to read anything.
        middleware=[
            Middleware(AuthMiddleware),
            Middleware(BodyLimitMiddleware, max_bytes=settings.MCP_MAX_REQUEST_BYTES),
        ],
    )

    uvicorn.run(
        app,
        host=settings.MCP_SERVER_HOST,
        port=settings.MCP_SERVER_PORT,
        log_level=settings.LOG_LEVEL.lower(),
        # None is uvicorn's own "unbounded" sentinel.
        limit_concurrency=settings.MCP_MAX_CONCURRENT_REQUESTS or None,
        # Bound the wait for open connections at shutdown. Without it uvicorn
        # waits for every one before the lifespan shutdown, and an MCP client
        # keeps a standing event stream open, so a stop waited for the
        # supervisor's SIGKILL (90 s under systemd).
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_TIMEOUT,
    )


if __name__ == "__main__":
    main()
