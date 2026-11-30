"""The FQDN forms create_address_fqdn and update_address send and refuse.

Both check a name with one pattern (update_address since #139). The write
is mocked to succeed, so only the check can refuse.
"""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from fortimanager_mcp.tools import object_tools

#: Names DNS allows and both FQDN tools send: an underscore in a label other
#: than the last, and a top-level domain in its punycode form. Whether
#: FortiManager stores them is not measured.
FQDN_ACCEPTED = [
    "host_1.example.com",
    "_sip._tcp.example.com",
    "example.xn--p1ai",
    "xn--bcher-kva.example",
]
#: Names both FQDN tools refuse.
FQDN_REFUSED = [
    "*.example.com",
    "example.com.",
    "intranet",
    "srv1.corp.internal1",
    "-host.example.com",
    "host-.example.com",
    "host.example.co_m",
    "example.xn--",
    "example.xn--p1ai-",
]

FQDN_TOOLS = pytest.mark.parametrize("tool", ["create_address_fqdn", "update_address"])


async def _send_fqdn(tool: str, fqdn: str) -> dict[str, Any]:
    if tool == "create_address_fqdn":
        return await object_tools.create_address_fqdn(adom="root", name="web", fqdn=fqdn)
    return await object_tools.update_address(adom="root", name="web", fqdn=fqdn)


def _sent_fqdn(fmg: MagicMock, tool: str) -> Any:
    if tool == "create_address_fqdn":
        return fmg.add.call_args.kwargs["data"]["fqdn"]
    return fmg.update.call_args.kwargs["fqdn"]


@FQDN_TOOLS
@pytest.mark.parametrize("fqdn", FQDN_ACCEPTED)
@pytest.mark.asyncio
async def test_a_name_dns_allows_is_sent(
    mock_client: MagicMock, mock_fmg_instance: MagicMock, tool: str, fqdn: str
) -> None:
    mock_fmg_instance.add.return_value = (0, {})
    mock_fmg_instance.update.return_value = (0, {})

    with patch.object(object_tools, "get_fmg_client", return_value=mock_client):
        result = await _send_fqdn(tool, fqdn)

    assert result["status"] == "success", result
    assert _sent_fqdn(mock_fmg_instance, tool) == fqdn


@FQDN_TOOLS
@pytest.mark.parametrize("fqdn", FQDN_REFUSED)
@pytest.mark.asyncio
async def test_other_forms_are_refused(
    mock_client: MagicMock, mock_fmg_instance: MagicMock, tool: str, fqdn: str
) -> None:
    mock_fmg_instance.add.return_value = (0, {})
    mock_fmg_instance.update.return_value = (0, {})

    with patch.object(object_tools, "get_fmg_client", return_value=mock_client):
        result = await _send_fqdn(tool, fqdn)

    assert result == {
        "status": "error",
        "error_code": "validation_error",
        "message": f"Invalid FQDN '{fqdn}'",
    }
    mock_fmg_instance.add.assert_not_called()
    mock_fmg_instance.update.assert_not_called()
