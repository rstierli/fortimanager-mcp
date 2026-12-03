"""The FQDN forms create_address_fqdn and update_address send and refuse.

Both check a name with one pattern (update_address since #139). The write
is mocked to succeed, so only the check can refuse.
"""

import itertools
import re
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from fortimanager_mcp.tools import object_tools
from fortimanager_mcp.utils.validation import ValidationError, validate_fqdn

#: Names DNS allows and both FQDN tools send: an underscore in a label other
#: than the last, and a top-level domain in its punycode form. Whether
#: FortiManager stores them is not measured.
FQDN_ACCEPTED = [
    "host_1.example.com",
    "_sip._tcp.example.com",
    "_dmarc.example.com",
    "_acme-challenge.example.com",
    "example.xn--p1ai",
    "xn--bcher-kva.example",
]
#: Names both FQDN tools refuse. A label holds at least one letter or digit
#: and ends with one, and a punycode last label must decode.
FQDN_REFUSED = [
    "_.example.com",
    "_-_.example.com",
    "a_.example.com",
    "a.xn--0",
    "a.xn--abc",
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


#: The pattern of 1.13.2 and main before #139, as a literal.
MAIN_FQDN = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\Z")
#: Labels to build names from: forms main accepts and forms it refuses.
LABELS = [
    "a",
    "z9",
    "0",
    "ab",
    "a-b",
    "a--b",
    "1a",
    "com",
    "Ab1",
    "x" * 63,
    "x" * 64,
    "xn--0",
    "xn--p1ai",
    "xn--bcher-kva",
    "_",
    "_a",
    "a_",
    "a_b",
    "_-_",
    "-a",
    "a-",
    "co_m",
]


def test_every_name_main_accepts_is_still_accepted() -> None:
    """The check only widens: every name of two or three of these labels that
    main's pattern takes passes validate_fqdn too."""
    names = [
        ".".join(labels) for count in (2, 3) for labels in itertools.product(LABELS, repeat=count)
    ]
    taken_by_main = [name for name in names if MAIN_FQDN.fullmatch(name.lower())]
    assert len(taken_by_main) > 700
    refused = []
    for name in taken_by_main:
        try:
            validate_fqdn(name)
        except ValidationError:
            refused.append(name)
    assert refused == []
