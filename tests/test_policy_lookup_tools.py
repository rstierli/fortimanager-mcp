"""Tests for policy_lookup_tools module."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import policy_lookup_tools

# Proxy envelope shape as documented in the How-To Guide's "How to do a
# policy lookup?" example (008_policy_package_management.rst) -- a no-match
# result against 8.8.8.8. Neutral/example values only.
MOCK_NO_MATCH = [
    {
        "response": {
            "action": "select",
            "build": 8348,
            "http_method": "GET",
            "name": "policy-lookup",
            "path": "firewall",
            "results": {"success": False},
            "status": "success",
            "vdom": "root",
        },
        "status": {"code": 0, "message": "OK"},
        "target": "branch1_fgt",
    }
]

# A matched-policy shape is not documented anywhere in the FNDN swagger or
# How-To Guide, so tests only assert on the fields that ARE documented
# (results.success) and pass the rest of the payload through unchanged.
MOCK_MATCH = [
    {
        "response": {
            "results": {"success": True, "policyid": 3},
        },
        "status": {"code": 0, "message": "OK"},
        "target": "branch1_fgt",
    }
]

# What /sys/proxy/json answers for a device FortiManager cannot reach: a
# per-target status and no "response". The JSON-RPC call itself succeeds.
MOCK_UNREACHABLE = [
    {
        "status": {"code": -1, "message": "branch1_fgt(228) error: No tunnel 80."},
        "target": "/adom/DEMO/device/branch1_fgt",
    }
]

# The proxy reached the device and the device's own API answered an error.
MOCK_DEVICE_API_ERROR = [
    {
        "response": {"http_status": 500, "status": "error"},
        "status": {"code": 0, "message": "OK"},
        "target": "branch1_fgt",
    }
]


def _client(proxy_return: object) -> AsyncMock:
    client = AsyncMock()
    client.proxy_call = AsyncMock(return_value=proxy_return)
    return client


class TestPolicyLookup:
    @pytest.mark.asyncio
    async def test_no_match_returns_matched_false(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device="branch1_fgt",
                srcintf="vl_lan",
                protocol=6,
                dest="8.8.8.8",
            )

        assert result["status"] == "success"
        assert result["matched"] is False
        assert result["result"] == {"success": False}

    @pytest.mark.asyncio
    async def test_match_passes_through_result(self) -> None:
        client = _client(MOCK_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="10.0.0.5",
            )

        assert result["matched"] is True
        assert result["result"]["policyid"] == 3

    @pytest.mark.asyncio
    async def test_query_and_target_shape(self) -> None:
        """protocol is sent as BOTH protocol and protocol_number (How-To Guide
        example carries both, identically valued); target follows the same
        adom/device proxy path used elsewhere in this codebase."""
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device="branch1_fgt",
                srcintf="vl_lan",
                protocol=6,
                sourceip="192.0.2.1",
                sourceport=1234,
                destport=443,
                dest="8.8.8.8",
            )

        assert result["query"] == {
            "protocol": 6,
            "protocol_number": 6,
            "dest": "8.8.8.8",
            "destport": 443,
            "srcintf": "vl_lan",
            "sourceip": "192.0.2.1",
            "sourceport": 1234,
        }
        call_kwargs = client.proxy_call.call_args.kwargs
        assert call_kwargs["action"] == "get"
        assert call_kwargs["target"] == ["/adom/DEMO/device/branch1_fgt"]
        assert call_kwargs["resource"].startswith("/api/v2/monitor/firewall/policy-lookup/select?")
        assert "protocol=6" in call_kwargs["resource"]
        assert "protocol_number=6" in call_kwargs["resource"]

    @pytest.mark.asyncio
    async def test_optional_fields_omitted_when_not_given(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="8.8.8.8",
            )

        # destport defaults to 0 ("any port") per the How-To Guide example;
        # srcintf/sourceip/sourceport stay absent rather than being sent empty.
        assert result["query"] == {
            "protocol": 6,
            "protocol_number": 6,
            "dest": "8.8.8.8",
            "destport": 0,
        }

    @pytest.mark.asyncio
    async def test_package_is_echoed_not_sent(self) -> None:
        """package has no effect on the RPC -- the documented endpoint has no
        package selector -- but is echoed back for the caller's own bookkeeping."""
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="8.8.8.8",
                package="default",
            )

        assert result["package_hint"] == "default"
        assert "package" not in result["query"]

    @pytest.mark.asyncio
    async def test_not_connected(self) -> None:
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=None):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="8.8.8.8",
            )
        assert result["status"] == "error"

    @pytest.mark.asyncio
    async def test_invalid_protocol_rejected(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=99,
                dest="8.8.8.8",
            )
        assert result["status"] == "error"
        assert result["error_code"] == "validation_error"
        assert client.proxy_call.await_count == 0

    @pytest.mark.asyncio
    async def test_invalid_dest_ip_rejected(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="not-an-ip",
            )
        assert result["status"] == "error"
        assert result["error_code"] == "validation_error"

    @pytest.mark.asyncio
    async def test_invalid_device_name_rejected(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="bad name; drop",
                protocol=6,
                dest="8.8.8.8",
            )
        assert result["status"] == "error"

    @pytest.mark.asyncio
    async def test_invalid_port_rejected(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="8.8.8.8",
                destport=70000,
            )
        assert result["status"] == "error"
        assert result["error_code"] == "validation_error"

    @pytest.mark.asyncio
    async def test_off_shape_proxy_response_yields_none_matched(self) -> None:
        client = _client({"unexpected": "shape"})
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root",
                device="FGT-HQ",
                protocol=6,
                dest="8.8.8.8",
            )
        assert result["status"] == "success"
        assert result["matched"] is None
        assert result["result"] is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("envelope", "message"),
        [
            pytest.param(
                MOCK_UNREACHABLE, "branch1_fgt(228) error: No tunnel 80.", id="no-response"
            ),
            pytest.param(
                MOCK_DEVICE_API_ERROR, "device API error (HTTP 500)", id="response-status-error"
            ),
        ],
    )
    async def test_device_failure_is_an_error(self, envelope: list[dict], message: str) -> None:
        """upstream #127: FortiManager answers the JSON-RPC call for a device
        that did not, so nothing raises. That is not "no matching policy"."""
        client = _client(envelope)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device="branch1_fgt",
                protocol=6,
                dest="192.0.2.10",
            )

        assert result == {
            "status": "error",
            "message": message,
            "error_code": "device_proxy_error",
        }


class TestProxyResultsHelper:
    def test_off_shape_returns_none(self) -> None:
        assert policy_lookup_tools._proxy_results({"no": "envelope"}) is None
        assert policy_lookup_tools._proxy_results([]) is None

    def test_unwraps_documented_envelope(self) -> None:
        assert policy_lookup_tools._proxy_results(MOCK_NO_MATCH) == {"success": False}


class TestProtocolAllowlist:
    """upstream #71: the allowlist stopped at ICMP/TCP/UDP and refused GRE,
    ESP, AH and SCTP, which a firewall policy can match on just as well. A
    VPN transit policy is exactly the kind of rule an operator wants to
    test."""

    @pytest.mark.parametrize(
        ("protocol", "name"), [(47, "GRE"), (50, "ESP"), (51, "AH"), (132, "SCTP")]
    )
    def test_the_protocols_that_used_to_be_refused_are_known(self, protocol, name):
        assert policy_lookup_tools._KNOWN_PROTOCOLS[protocol] == name

    @pytest.mark.parametrize("protocol", [1, 6, 17])
    def test_the_original_three_still_work(self, protocol):
        assert protocol in policy_lookup_tools._KNOWN_PROTOCOLS

    def test_an_unassigned_protocol_is_still_refused(self):
        """Still an allowlist, not an open field."""
        assert 253 not in policy_lookup_tools._KNOWN_PROTOCOLS


class TestIcmpV6IsUnanswerable:
    """ICMPv6 with an IPv4-only destination is not a risky query, it is an
    impossible one (#84).

    PR #74 widened ``_KNOWN_PROTOCOLS`` to admit 58 because refusing the
    non-port protocols blocked legitimate lookups. But ``dest`` and
    ``sourceip`` are validated as IPv4 and there is no IPv6 field on this
    tool, so a protocol-58 lookup can only ever be sent with an address
    family that contradicts it. The appliance answers something; it just
    cannot be the answer to the question asked.

    Refused rather than warned, because a warning would hand back results
    for a query the caller did not make.
    """

    @pytest.mark.asyncio
    async def test_icmpv6_with_an_ipv4_destination_is_refused(
        self, mock_client: FortiManagerClient, mock_fmg_instance: MagicMock
    ) -> None:
        mock_fmg_instance.execute.return_value = (0, {})
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=mock_client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root", device="FGT-01", dest="203.0.113.9", protocol=58
            )
        assert result["status"] == "error"
        assert result.get("error_code") == "validation_error"
        assert "ICMPv6" in result["message"]
        mock_fmg_instance.execute.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("protocol", [1, 6, 17, 47, 50, 51, 132])
    async def test_every_other_known_protocol_still_works(
        self,
        mock_client: FortiManagerClient,
        mock_fmg_instance: MagicMock,
        protocol: int,
    ) -> None:
        """The regression guard. #74 widened this set on purpose and this
        fix must narrow exactly one member of it, not undo that work."""
        mock_fmg_instance.execute.return_value = (0, {})
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=mock_client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root", device="FGT-01", dest="203.0.113.9", protocol=protocol
            )
        assert result["status"] != "error" or result.get("error_code") != "validation_error"

    @pytest.mark.asyncio
    async def test_an_unknown_protocol_still_reports_the_protocol_list(
        self, mock_client: FortiManagerClient
    ) -> None:
        """The pre-existing message must not be replaced by the new one."""
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=mock_client):
            result = await policy_lookup_tools.policy_lookup(
                adom="root", device="FGT-01", dest="203.0.113.9", protocol=99
            )
        assert result["status"] == "error"
        assert "Invalid protocol" in result["message"]


class TestPolicyLookupVdom:
    """A proxy target names a device, never a VDOM (#139 item 1): the VDOM
    goes into the query, as the five live readers send it."""

    @pytest.mark.asyncio
    async def test_the_vdom_is_sent_in_the_query(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device="branch1_fgt",
                srcintf="vl_lan",
                protocol=6,
                dest="8.8.8.8",
                vdom="customerA",
            )

        assert result["status"] == "success"
        call_kwargs = client.proxy_call.call_args.kwargs
        assert call_kwargs["resource"].endswith("&vdom=customerA")
        assert call_kwargs["target"] == ["/adom/DEMO/device/branch1_fgt"]

    @pytest.mark.asyncio
    async def test_without_a_vdom_the_request_names_none(self) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            await policy_lookup_tools.policy_lookup(
                adom="DEMO", device="branch1_fgt", srcintf="vl_lan", protocol=6, dest="8.8.8.8"
            )

        assert "vdom=" not in client.proxy_call.call_args.kwargs["resource"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("device", "vdom"), [("branch1_fgt[root]", None), ("branch1_fgt", "root&x=y")]
    )
    async def test_a_bracket_suffix_or_a_bad_vdom_is_refused_before_any_call(
        self, device: str, vdom: str | None
    ) -> None:
        client = _client(MOCK_NO_MATCH)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device=device,
                srcintf="vl_lan",
                protocol=6,
                dest="8.8.8.8",
                vdom=vdom,
            )

        assert result["status"] == "error"
        client.proxy_call.assert_not_called()


class TestALookupTheDeviceRefusesWith424:
    """FortiOS 7.6.7 answers a lookup without srcintf or sourceip with a bare
    HTTP 424 (measured on a FortiGate-120G); the error says what was left out."""

    MOCK_424 = [
        {
            "response": {"http_status": 424, "status": "error", "error": -6},
            "status": {"code": 0, "message": "OK"},
            "target": "branch1_fgt",
        }
    ]

    @pytest.mark.asyncio
    async def test_the_error_names_the_missing_sourceip(self) -> None:
        client = _client(self.MOCK_424)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO", device="branch1_fgt", srcintf="vl_lan", protocol=6, dest="8.8.8.8"
            )

        assert result["error_code"] == "device_proxy_error"
        assert "without sourceip" in result["message"]
        assert "without sourceip," in result["message"]

    @pytest.mark.asyncio
    async def test_no_hint_when_both_were_sent(self) -> None:
        client = _client(self.MOCK_424)
        with patch.object(policy_lookup_tools, "get_fmg_client", return_value=client):
            result = await policy_lookup_tools.policy_lookup(
                adom="DEMO",
                device="branch1_fgt",
                srcintf="vl_lan",
                sourceip="192.0.2.1",
                protocol=6,
                dest="8.8.8.8",
            )

        assert result["error_code"] == "device_proxy_error"
        assert "without" not in result["message"]
