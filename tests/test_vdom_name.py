"""The live readers check ``vdom`` as a VDOM name (#142 review, point 3).

They checked it with ``validate_object_name``, whose pattern accepts dots,
colons, parentheses, spaces and up to 79 characters: more than a VDOM name
uses. ``validate_vdom_name`` applies the rule this repo already uses for a
VDOM name in ``device_group_tools._validate_vdom_name``, the install-scope
helpers and the ``name[vdom]`` suffix: the ADOM name pattern, 1-64 letters,
digits, ``_`` or ``-``. That is the repo's rule; FortiOS's own limit is not
written down anywhere in this repo.
"""

from types import ModuleType
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from fortimanager_mcp.tools import dvm_tools, policy_lookup_tools, sdwan_tools
from fortimanager_mcp.utils.validation import ValidationError

ENVELOPE = [{"response": {"results": []}, "status": {"code": 0, "message": "OK"}}]
GATEWAY = {"name": "HUB1-VPN2", "type": 0, "interface": ["port2"], "network-id": 2}
HUB_GATEWAYS = [{"name": "VPN2", "type": 1, "interface": ["port2"], "network-id": 2}]

#: Accepted by validate_object_name, refused as a VDOM name.
LOOSER = ["vd.1", "lab 2", "a:b", "x(1)", "v" * 65]

#: (module, tool, arguments, the argument that takes the VDOM).
VDOM_ARGUMENTS = [
    pytest.param(dvm_tools, "get_device_realtime_status", {}, "vdom", id="realtime_status"),
    pytest.param(dvm_tools, "get_device_interfaces", {}, "vdom", id="interfaces"),
    pytest.param(dvm_tools, "get_device_client_location", {}, "vdom", id="client_location"),
    pytest.param(sdwan_tools, "get_device_sdwan_monitor", {}, "vdom", id="sdwan_monitor"),
    pytest.param(sdwan_tools, "get_device_bgp_status", {}, "vdom", id="bgp_status"),
    pytest.param(
        policy_lookup_tools,
        "policy_lookup",
        {"dest": "198.51.100.8", "protocol": 6},
        "vdom",
        id="policy_lookup",
    ),
    pytest.param(
        sdwan_tools, "diagnose_ipsec_tunnel", {"tunnel": "HUB1-VPN2"}, "vdom", id="diagnose vdom"
    ),
    pytest.param(
        sdwan_tools,
        "diagnose_ipsec_tunnel",
        {"tunnel": "HUB1-VPN2", "hub_device": "hub1"},
        "hub_vdom",
        id="diagnose hub_vdom",
    ),
]


def _client() -> AsyncMock:
    """A FortiManager that answers every read: only the check can refuse."""
    client = AsyncMock()
    client.proxy_call = AsyncMock(return_value=ENVELOPE)
    client.get_device_ipsec_phase1_interface = AsyncMock(return_value=GATEWAY)
    client.list_device_ipsec_phase1_interfaces = AsyncMock(return_value=HUB_GATEWAYS)
    client.get_device_interface_config = AsyncMock(return_value=[])
    return client


@pytest.mark.parametrize(("module", "tool", "kwargs", "argument"), VDOM_ARGUMENTS)
@pytest.mark.parametrize("vdom", LOOSER)
async def test_a_name_no_vdom_has_is_refused_before_any_read(
    module: ModuleType, tool: str, kwargs: dict[str, Any], argument: str, vdom: str
) -> None:
    client = _client()
    with patch.object(module, "get_fmg_client", return_value=client):
        result = await getattr(module, tool)(
            adom="demo", device="branch1", **kwargs, **{argument: vdom}
        )

    assert result.get("error_code") == "validation_error", result
    # method_calls, not mock_calls: the tools test the client for truth first.
    assert client.method_calls == []


@pytest.mark.parametrize(("module", "tool", "kwargs", "argument"), VDOM_ARGUMENTS)
async def test_a_vdom_name_still_goes_out_stripped(
    module: ModuleType, tool: str, kwargs: dict[str, Any], argument: str
) -> None:
    client = _client()
    with patch.object(module, "get_fmg_client", return_value=client):
        result = await getattr(module, tool)(
            adom="demo", device="branch1", **kwargs, **{argument: " customer_A-1 "}
        )

    assert result.get("error_code") != "validation_error", result
    resources = [c.kwargs["resource"] for c in client.proxy_call.call_args_list]
    assert any(r.endswith("vdom=customer_A-1") for r in resources), resources


class TestValidateVdomName:
    @pytest.mark.parametrize(
        "vdom", ["", "   ", *LOOSER, "root&scope=global", "../x", "ro\not", "rööt"]
    )
    def test_refused(self, vdom: str) -> None:
        from fortimanager_mcp.utils.validation import validate_vdom_name

        with pytest.raises(ValidationError):
            validate_vdom_name(vdom)

    @pytest.mark.parametrize(
        ("vdom", "checked"),
        [
            ("root", "root"),
            (" customer_A-1 ", "customer_A-1"),
            ("root\n", "root"),
            ("v" * 64, "v" * 64),
        ],
    )
    def test_accepted(self, vdom: str, checked: str) -> None:
        from fortimanager_mcp.utils.validation import validate_vdom_name

        assert validate_vdom_name(vdom) == checked
