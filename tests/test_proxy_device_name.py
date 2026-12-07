"""A proxied read refuses a device name with a ``[vdom]`` suffix (#142 review).

``validate_device_name`` accepts ``name[vdom]``, and the proxy tools put the
name into the ``/sys/proxy/json`` target as given. A target names a device
or a group only. Measured by the maintainer on FortiManager 8.0.2:
``query_device_api(device="<name>[root]")`` is answered with -11 "No
permission for the resource", which reaches the caller as
``permission_denied`` and costs a re-login. Each proxy tool refuses the
suffix before any read and points at its ``vdom`` argument instead.
"""

from types import ModuleType
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from fortimanager_mcp.tools import device_proxy_tools, dvm_tools, policy_lookup_tools, sdwan_tools
from fortimanager_mcp.utils.validation import ValidationError

ENVELOPE = [{"response": {"results": []}, "status": {"code": 0, "message": "OK"}}]
GATEWAY = {"name": "HUB1-VPN2", "type": 0, "interface": ["port2"], "network-id": 2}

#: (module, tool, arguments). Every place a device name becomes a proxy target.
PROXY_TOOLS = [
    pytest.param(
        device_proxy_tools,
        "query_device_api",
        {"path": "/api/v2/monitor/system/status", "device": "branch1[root]"},
        id="query_device_api",
    ),
    pytest.param(
        dvm_tools,
        "get_device_realtime_status",
        {"adom": "demo", "device": "branch1[root]"},
        id="get_device_realtime_status",
    ),
    pytest.param(
        dvm_tools,
        "get_device_interfaces",
        {"adom": "demo", "device": "branch1[root]"},
        id="get_device_interfaces",
    ),
    pytest.param(
        dvm_tools,
        "get_device_client_location",
        {"adom": "demo", "device": "branch1[root]"},
        id="get_device_client_location",
    ),
    pytest.param(
        policy_lookup_tools,
        "policy_lookup",
        {"adom": "demo", "device": "branch1[root]", "dest": "198.51.100.8", "protocol": 6},
        id="policy_lookup",
    ),
    pytest.param(
        sdwan_tools,
        "get_device_sdwan_monitor",
        {"adom": "demo", "device": "branch1[root]"},
        id="get_device_sdwan_monitor",
    ),
    pytest.param(
        sdwan_tools,
        "get_device_bgp_status",
        {"adom": "demo", "device": "branch1[root]"},
        id="get_device_bgp_status",
    ),
    pytest.param(
        sdwan_tools,
        "diagnose_ipsec_tunnel",
        {"adom": "demo", "device": "branch1[root]", "tunnel": "HUB1-VPN2"},
        id="diagnose_ipsec_tunnel device",
    ),
    pytest.param(
        sdwan_tools,
        "diagnose_ipsec_tunnel",
        {"adom": "demo", "device": "branch1", "tunnel": "HUB1-VPN2", "hub_device": "hub1[root]"},
        id="diagnose_ipsec_tunnel hub_device",
    ),
]


def _client() -> AsyncMock:
    """A FortiManager that answers every read: only the check can refuse."""
    client = AsyncMock()
    client.proxy_call = AsyncMock(return_value=ENVELOPE)
    client.get_device_ipsec_phase1_interface = AsyncMock(return_value=GATEWAY)
    client.list_device_ipsec_phase1_interfaces = AsyncMock(return_value=[])
    client.get_device_interface_config = AsyncMock(return_value=[])
    return client


@pytest.mark.parametrize(("module", "tool", "kwargs"), PROXY_TOOLS)
async def test_a_bracketed_device_is_refused_before_any_read(
    module: ModuleType, tool: str, kwargs: dict[str, Any]
) -> None:
    client = _client()
    with patch.object(module, "get_fmg_client", return_value=client):
        result = await getattr(module, tool)(**kwargs)

    assert result.get("error_code") == "validation_error", result
    assert "vdom" in (result.get("error") or result.get("message") or "")
    # method_calls, not mock_calls: the tools test the client for truth first.
    assert client.method_calls == []


@pytest.mark.parametrize(("module", "tool", "kwargs"), PROXY_TOOLS)
async def test_the_plain_name_still_reaches_the_proxy(
    module: ModuleType, tool: str, kwargs: dict[str, Any]
) -> None:
    """The other direction, so the check cannot become a blanket refusal."""
    plain = {k: v.removesuffix("[root]") if isinstance(v, str) else v for k, v in kwargs.items()}
    client = _client()
    with patch.object(module, "get_fmg_client", return_value=client):
        result = await getattr(module, tool)(**plain)

    assert result.get("error_code") != "validation_error", result
    targets = [c.kwargs["target"] for c in client.proxy_call.call_args_list]
    assert targets, result
    assert all("[" not in t[0] for t in targets)


class TestValidateProxyDeviceName:
    @pytest.mark.parametrize("name", ["branch1[root]", "branch1[", "branch1[root]x", " fw[a] "])
    def test_any_bracket_is_refused(self, name: str) -> None:
        from fortimanager_mcp.utils.validation import validate_proxy_device_name

        with pytest.raises(ValidationError, match="vdom"):
            validate_proxy_device_name(name)

    def test_a_plain_name_is_validated_and_stripped(self) -> None:
        from fortimanager_mcp.utils.validation import validate_proxy_device_name

        assert validate_proxy_device_name(" branch1.fw ") == "branch1.fw"

    @pytest.mark.parametrize("name", ["", "../x", "a/b"])
    def test_the_device_name_rules_still_apply(self, name: str) -> None:
        from fortimanager_mcp.utils.validation import validate_proxy_device_name

        with pytest.raises(ValidationError):
            validate_proxy_device_name(name)
