"""Pure summaries for routes, policy counters, IPsec status, and package diff.

These keep chat payloads small. They do not call FortiManager.
"""

import ipaddress
from typing import Any

# Compared after rules are paired by name. policyid is kept on each row for
# display but is not a match key — package and firewall IDs are independent.
_COMPARE_FIELDS = (
    "status",
    "action",
    "srcintf",
    "dstintf",
    "srcaddr",
    "dstaddr",
    "service",
)

_STATUS = {0: "disable", 1: "enable", "0": "disable", "1": "enable"}
_ACTION = {0: "deny", 1: "accept", "0": "deny", "1": "accept"}


def _names(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, dict):
        name = value.get("name") or value.get("q_origin_key")
        return [str(name)] if name else []
    if isinstance(value, list):
        names: list[str] = []
        for item in value:
            names.extend(_names(item))
        return names
    return [str(value)]


def _token(value: Any, mapping: dict[Any, str]) -> str | None:
    if value is None or value == "":
        return None
    if value in mapping:
        return mapping[value]
    text = str(value).strip().lower()
    return mapping.get(text, text)


def _normalize_destination(value: Any) -> str | None:
    """Normalize a destination to CIDR text for comparing live vs configured routes."""
    if value is None or value == "":
        return None
    if isinstance(value, (list, tuple)) and len(value) >= 2:
        try:
            return str(ipaddress.IPv4Network(f"{value[0]}/{value[1]}", strict=False))
        except (ValueError, TypeError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if " " in text and "/" not in text:
        ip, mask = text.split(None, 1)
        try:
            return str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False))
        except (ValueError, TypeError):
            return text
    try:
        return str(ipaddress.IPv4Network(text, strict=False))
    except (ValueError, TypeError):
        return text


def summarize_routes(results: Any) -> list[dict[str, Any]]:
    """Live IPv4 routes from the FortiGate router monitor."""
    if not isinstance(results, list):
        return []
    rows = []
    for route in results:
        if not isinstance(route, dict):
            continue
        destination = _normalize_destination(route.get("ip_mask")) or route.get("ip_mask")
        rows.append(
            {
                "type": route.get("type"),
                "destination": destination,
                "gateway": route.get("gateway"),
                "interface": route.get("interface"),
                "distance": route.get("distance"),
                "metric": route.get("metric"),
            }
        )
    rows.sort(key=lambda item: (item.get("destination") != "0.0.0.0/0", str(item.get("destination") or "")))
    return rows


def summarize_static_routes(results: Any) -> list[dict[str, Any]]:
    """Configured static routes from the firewall configuration."""
    if not isinstance(results, list):
        return []
    rows = []
    for route in results:
        if not isinstance(route, dict):
            continue
        destination = _normalize_destination(route.get("dst")) or route.get("dst")
        rows.append(
            {
                "destination": destination,
                "gateway": route.get("gateway"),
                "interface": route.get("device"),
                "distance": route.get("distance"),
                "status": _token(route.get("status"), _STATUS),
            }
        )
    return rows


def mark_static_route_activity(
    static_routes: list[dict[str, Any]],
    live_routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mark each configured static route active/inactive against the live table.

    NCP-4410: enabled statics that are missing from the live table (e.g. via a
    down IPsec tunnel) must not be described as live.
    """
    live_destinations = {
        dest
        for route in live_routes
        if (dest := _normalize_destination(route.get("destination"))) is not None
    }
    annotated: list[dict[str, Any]] = []
    inactive: list[dict[str, Any]] = []
    for route in static_routes:
        dest = _normalize_destination(route.get("destination"))
        active = dest is not None and dest in live_destinations
        row = {**route, "active": active}
        if route.get("status") == "enable" and not active:
            row["note"] = (
                "Configured but not in the live routing table "
                "(for example, tunnel down)."
            )
            inactive.append(row)
        annotated.append(row)
    return annotated, inactive


def _policy_names_by_id(policies: Any) -> dict[Any, str | None]:
    """Map firewall policyid -> name from a cmdb policy list."""
    names: dict[Any, str | None] = {}
    for row in _as_rows(policies):
        if not isinstance(row, dict):
            continue
        policyid = row.get("policyid")
        if policyid is None:
            continue
        name = row.get("name")
        names[policyid] = name if isinstance(name, str) and name.strip() else None
    return names


def summarize_hit_counters(
    results: Any,
    policies: Any = None,
) -> list[dict[str, Any]]:
    """Current per-policy packet, byte, and hit counters.

    policyid 0 is the implicit rule counter when the firewall includes it.
    These numbers are since the firewall last cleared them, not a 30-day history.

    When ``policies`` (cmdb firewall policy list) is provided, each row also
    gets the rule ``name``. IDs are the firewall's, not FortiManager package IDs.
    """
    if not isinstance(results, list):
        return []
    names_by_id = _policy_names_by_id(policies) if policies is not None else {}
    rows = []
    for item in results:
        if not isinstance(item, dict):
            continue
        policyid = item.get("policyid")
        if policyid == 0:
            name = names_by_id.get(policyid) or "implicit deny"
        else:
            name = names_by_id.get(policyid)
        rows.append(
            {
                "policyid": policyid,
                "name": name,
                "hit_count": item.get("hit_count"),
                "packets": item.get("packets"),
                "bytes": item.get("bytes"),
                "active_sessions": item.get("active_sessions"),
                "last_used": item.get("last_used"),
                "implicit": policyid == 0,
            }
        )
    rows.sort(key=lambda item: (item.get("policyid") is None, item.get("policyid") or 0))
    return rows


def summarize_ipsec_tunnels(results: Any) -> list[dict[str, Any]]:
    """Live IPsec tunnel state. A tunnel is up when any phase-2 is up."""
    if not isinstance(results, list):
        return []
    rows = []
    for tunnel in results:
        if not isinstance(tunnel, dict):
            continue
        phases = []
        for phase in tunnel.get("proxyid") or []:
            if not isinstance(phase, dict):
                continue
            phases.append(
                {
                    "name": phase.get("p2name") or phase.get("name"),
                    "status": _token(phase.get("status"), {}) or "unknown",
                }
            )
        if any(phase["status"] == "up" for phase in phases):
            status = "up"
        elif phases:
            status = "down"
        else:
            status = "unknown"
        rows.append(
            {
                "name": tunnel.get("name"),
                "remote_gateway": tunnel.get("rgwy"),
                "status": status,
                "phase2": phases,
            }
        )
    rows.sort(key=lambda item: (item.get("status") != "down", str(item.get("name") or "")))
    return rows


def _as_rows(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def decode_policy_enums(policy: dict[str, Any]) -> dict[str, Any]:
    """Replace raw FMG action/status integers with readable words (NCP-4406/4298).

    FortiManager returns ``action`` 0/1 and ``status`` 0/1 unless verbose mode
    is on. Leaving the integers in tool output makes the model echo
    ``deny (action 0)`` or misread every rule as disabled.
    """
    out = dict(policy)
    if "status" in out:
        decoded = _token(out["status"], _STATUS)
        if decoded is not None:
            out["status"] = decoded
    if "action" in out:
        decoded = _token(out["action"], _ACTION)
        if decoded is not None:
            out["action"] = decoded
    return out


def count_policy_status(policies: list[dict[str, Any]]) -> dict[str, int]:
    """Count enabled vs disabled after ``decode_policy_enums`` (or raw ints)."""
    enabled = 0
    disabled = 0
    for policy in policies:
        status = policy.get("status")
        token = _token(status, _STATUS) if status is not None else None
        if token == "enable":
            enabled += 1
        elif token == "disable":
            disabled += 1
    return {"enabled_count": enabled, "disabled_count": disabled}


def _policy_view(policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "policyid": policy.get("policyid"),
        "name": policy.get("name"),
        "status": _token(policy.get("status"), _STATUS),
        "action": _token(policy.get("action"), _ACTION),
        "srcintf": _names(policy.get("srcintf")),
        "dstintf": _names(policy.get("dstintf")),
        "srcaddr": _names(policy.get("srcaddr")),
        "dstaddr": _names(policy.get("dstaddr")),
        "service": _names(policy.get("service")),
    }


def _policy_key(row: dict[str, Any]) -> str | None:
    """Pair rules by name. Package and firewall policy IDs are not the same namespace.

    Unnamed rows fall back to policyid so they are still reported, not dropped.
    """
    name = row.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    policyid = row.get("policyid")
    if policyid is None:
        return None
    return f"__policyid__:{policyid}"


def compare_policies(package_rows: Any, device_rows: Any) -> dict[str, Any]:
    """Compare a FortiManager package with the policy on the firewall.

    Rules are paired by **name**, not policy ID. The same ID can be a different
    rule on each side (e.g. package id 5 = ncp-qa-deny-dns, firewall id 5 =
    SJC-MUM-out). Integers from the package (status 0, action 0) match the
    firewall words disable and deny. Interface and address objects match by name.
    """
    package = [_policy_view(row) for row in _as_rows(package_rows) if isinstance(row, dict)]
    device = [_policy_view(row) for row in _as_rows(device_rows) if isinstance(row, dict)]
    package_by_name = {
        key: row for row in package if (key := _policy_key(row)) is not None
    }
    device_by_name = {
        key: row for row in device if (key := _policy_key(row)) is not None
    }

    only_in_package = [
        package_by_name[key] for key in package_by_name if key not in device_by_name
    ]
    only_on_device = [
        device_by_name[key] for key in device_by_name if key not in package_by_name
    ]
    different = []
    identical = 0
    for key in package_by_name:
        if key not in device_by_name:
            continue
        left = package_by_name[key]
        right = device_by_name[key]
        fields = {}
        for field in _COMPARE_FIELDS:
            if left.get(field) != right.get(field):
                fields[field] = {"package": left.get(field), "device": right.get(field)}
        if fields:
            different.append(
                {
                    "name": left.get("name") or right.get("name"),
                    "package_policyid": left.get("policyid"),
                    "device_policyid": right.get("policyid"),
                    "fields": fields,
                }
            )
        else:
            identical += 1

    match = not only_in_package and not only_on_device and not different
    summary = (
        f"{len(only_in_package)} only in package, "
        f"{len(only_on_device)} only on firewall, "
        f"{len(different)} differ, "
        f"{identical} identical"
    )
    return {
        "package_count": len(package_by_name),
        "device_count": len(device_by_name),
        "match": match,
        "summary": summary,
        "only_in_package": only_in_package,
        "only_on_device": only_on_device,
        "different": different,
    }
