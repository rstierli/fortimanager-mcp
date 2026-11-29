"""Policy lookup (traffic simulation) tool for FortiManager.

Based on the FortiManager JSON-RPC How-To Guide, "How to do a policy lookup?"
(``008_policy_package_management.rst``). FortiManager itself has no dedicated
policy-lookup RPC object -- the FMG UI performs this by proxying a FortiGate
monitor-API call (``/api/v2/monitor/firewall/policy-lookup/select``) to the
managed device through ``EXEC /sys/proxy/json``, the same device-proxy
mechanism already used by ``get_device_realtime_status`` and
``get_device_client_location`` (see ``dvm_tools.py``) via
``FortiManagerClient.proxy_call``.

This is a read-only simulation against the device's currently installed
policy -- it does not accept a policy-package selector, because the
documented endpoint has no such parameter (it reflects whatever package is
actually installed on the device/VDOM at query time, not an arbitrary one).
No install/preview flow applies here.
"""

import logging
from typing import Any
from urllib.parse import urlencode

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.server import get_fmg_client, mcp
from fortimanager_mcp.utils.device_proxy import in_vdom as _in_vdom
from fortimanager_mcp.utils.device_proxy import proxy_error as _proxy_error
from fortimanager_mcp.utils.device_proxy import proxy_results as _proxy_results
from fortimanager_mcp.utils.errors import client_safe_error
from fortimanager_mcp.utils.validation import (
    ValidationError,
    validate_adom,
    validate_device_name,
    validate_interface_name,
    validate_ipv4_address,
    validate_object_name,
)

logger = logging.getLogger(__name__)

# IP protocol numbers accepted by the FortiGate policy-lookup monitor API,
# per the How-To Guide example (TCP=6). UDP/ICMP are the standard IANA
# protocol numbers for the same field; not independently confirmed against
# a live device for this specific endpoint.
#
# The set used to stop at ICMP/TCP/UDP, described as "the only protocol
# values a firewall policy lookup is meaningful for". That was wrong:
# FortiOS services cover GRE, ESP, AH and SCTP, a policy can match on any
# of them, and refusing them blocked legitimate lookups -- a VPN transit
# policy is exactly the kind of rule an operator wants to test
# (upstream #71). These are the IANA numbers, and none of them needs a
# port: destport already defaults to 0, "any port".
_KNOWN_PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    132: "SCTP",
}

#: The one member of the set above this tool cannot express a destination
#: for: dest and sourceip are IPv4-only and there is no IPv6 field.
_ICMPV6 = 58


def _get_client() -> FortiManagerClient:
    """Get the FortiManager client instance."""
    client = get_fmg_client()
    if not client:
        raise RuntimeError("FortiManager client not initialized")
    return client


def _validate_port(port: int | None, label: str) -> int | None:
    """Validate an optional port number is in the 0-65535 range.

    0 is accepted (and is the documented "any" value for destport in the
    How-To Guide example) in addition to the normal 1-65535 port range.
    """
    if port is None:
        return None
    if not (0 <= port <= 65535):
        raise ValidationError(f"{label} must be between 0 and 65535")
    return port


@mcp.tool()
async def policy_lookup(
    adom: str,
    device: str,
    dest: str,
    protocol: int,
    srcintf: str | None = None,
    sourceip: str | None = None,
    sourceport: int | None = None,
    destport: int | None = None,
    package: str | None = None,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Simulate a firewall policy lookup for a traffic 5-tuple against a managed device.

    Proxies FortiGate's ``policy-lookup`` monitor API through FortiManager to
    ask "which policy would match this traffic right now" -- the same
    operation the FortiManager UI's Policy Lookup dialog performs. This
    queries the device's currently installed/active policy; it does not
    take a policy-package argument (the documented endpoint has none -- see
    module docstring).

    Args:
        adom: ADOM name
        device: Managed device name (e.g. "FGT-HQ"). A "device[vdom]"
            suffix is refused: a proxy target names a device, not a VDOM
            (FortiManager answers it with -11). Use vdom instead.
        dest: Destination IPv4 address to test (e.g. "8.8.8.8")
        protocol: IP protocol number to test -- 6=TCP, 17=UDP, 1=ICMP,
            47=GRE, 50=ESP, 51=AH, 58=ICMPv6, 132=SCTP.
            Sent to the device as both the ``protocol`` and
            ``protocol_number`` query fields, mirroring the one documented
            request/response pair in the How-To Guide where both fields
            carried the same value; the guide does not show a case where
            they differ.
        srcintf: Ingress interface name the traffic would arrive on (e.g.
            "internal"). Pass it: the How-To Guide example sends it, and
            FortiOS 7.6.7 answers a lookup without it with HTTP 424 and one
            with ``any`` (not an interface) with HTTP 400, both returned as
            ``device_proxy_error``. Omitted from the query when not given.
        sourceip: Source IPv4 address to test. Pass it: FortiOS 7.6.7
            answers a lookup without it with HTTP 424 on every interface
            type, although the How-To Guide's example queried with this
            field empty. Omitted from the query when not given.
        sourceport: Source port to test (optional; omitted when not given)
        destport: Destination port to test (optional; 0 -- "any port",
            per the How-To Guide example -- when not given)
        package: Informational only, NOT sent to the device. The FortiGate
            policy-lookup endpoint has no package selector; it always
            reflects whatever package is currently installed. Pass this if
            you want it echoed back (as package_hint) in the result to
            cross-check against what you expect to be installed.
        vdom: VDOM to look the traffic up in (optional). Sent to the
            device as ``vdom=`` in the query. Without it the request names
            no VDOM, and the device answers for its management VDOM.

    Returns:
        dict: Lookup result with keys:
            - status: "success" or "error"
            - adom, device
            - package_hint: the caller-supplied `package` argument, echoed
              back unverified -- NOT confirmation that this package is what
              actually matched (named package_hint, not package, so it
              can't be misread as verified match data)
            - query: the traffic-tuple fields actually sent to the device
            - matched: bool from the device's ``results.success`` field
              when present, else None (the How-To Guide only documents the
              no-match case: ``{"success": false}``; a positive match's
              full field set is not documented here, so it is not
              reshaped -- see ``result``)
            - result: the raw ``results`` payload returned by the device,
              passed through unchanged
            - message: Error message if failed

    Example:
        >>> result = await policy_lookup(
        ...     adom="root",
        ...     device="branch1_fgt",
        ...     srcintf="vl_lan",
        ...     protocol=6,
        ...     dest="8.8.8.8",
        ... )
        >>> result["matched"]
        False
    """
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        if "[" in device:
            raise ValidationError(
                f"device '{device}' carries a [vdom] suffix, which a proxy target "
                "cannot express. Pass the device name alone and the VDOM as vdom."
            )
        vdom = validate_object_name(vdom, "VDOM") if vdom else None
        dest = validate_ipv4_address(dest)
        if protocol not in _KNOWN_PROTOCOLS:
            raise ValidationError(
                f"Invalid protocol '{protocol}'. Must be one of "
                f"{sorted(_KNOWN_PROTOCOLS)} ({', '.join(_KNOWN_PROTOCOLS.values())})."
            )
        if protocol == _ICMPV6:
            # dest and sourceip are IPv4-only and this tool has no IPv6
            # field, so an ICMPv6 lookup can only ever be sent with an
            # address family that contradicts it. Refused rather than
            # warned: the appliance would answer, but not the question the
            # caller asked, and a caveat attached to wrong results is
            # worse than no results (upstream #84). #71 admitted 58 to
            # this set on purpose; this narrows that one member without
            # touching the rest.
            raise ValidationError(
                "protocol 58 (ICMPv6) cannot be looked up: dest and sourceip "
                "are IPv4-only and this tool has no IPv6 address field, so the "
                "query would carry a destination of the wrong address family. "
                "Use protocol 1 (ICMP) for an IPv4 lookup."
            )
        if srcintf is not None:
            srcintf = validate_interface_name(srcintf)
        if sourceip is not None and sourceip != "":
            sourceip = validate_ipv4_address(sourceip)
        sourceport = _validate_port(sourceport, "sourceport")
        destport = _validate_port(destport, "destport")

        client = _get_client()

        query: dict[str, Any] = {
            "protocol": protocol,
            "protocol_number": protocol,
            "dest": dest,
            "destport": destport if destport is not None else 0,
        }
        if srcintf is not None:
            query["srcintf"] = srcintf
        if sourceip is not None:
            query["sourceip"] = sourceip
        if sourceport is not None:
            query["sourceport"] = sourceport

        resource = _in_vdom(
            f"/api/v2/monitor/firewall/policy-lookup/select?{urlencode(query)}", vdom
        )

        raw = await client.proxy_call(
            action="get",
            resource=resource,
            target=[f"/adom/{adom}/device/{device}"],
        )
        # The JSON-RPC call succeeds for a device that did not answer, and
        # a lookup that never ran is not "no matching policy".
        error = _proxy_error(raw)
        if error:
            missing = [f for f, v in (("srcintf", srcintf), ("sourceip", sourceip)) if not v]
            if missing and "424" in error:
                # FortiOS 7.6.7 answers a lookup without either field with
                # a bare 424, which says nothing about what is missing.
                error = (
                    f"{error}. The lookup was sent without {' and '.join(missing)}, "
                    "which FortiOS 7.6.7 answers with HTTP 424; pass srcintf and sourceip."
                )
            return {"status": "error", "message": error, "error_code": "device_proxy_error"}
        results = _proxy_results(raw)
        matched = results.get("success") if isinstance(results, dict) else None

        return {
            "status": "success",
            "adom": adom,
            "device": device,
            "package_hint": package,
            "query": query,
            "matched": matched,
            "result": results,
        }
    except Exception as e:
        logger.error(f"Policy lookup failed for {device} in {adom}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}
