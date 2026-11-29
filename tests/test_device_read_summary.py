"""Summaries for routes, policy counters, IPsec status, and package compare."""

from fortimanager_mcp.tools.device_read_summary import (
    compare_policies,
    count_policy_status,
    decode_policy_enums,
    mark_static_route_activity,
    summarize_hit_counters,
    summarize_ipsec_tunnels,
    summarize_routes,
    summarize_static_routes,
)


def test_routes_keep_destination_gateway_and_interface():
    rows = summarize_routes(
        [
            {"type": "connect", "ip_mask": "172.17.0.0/24", "gateway": "0.0.0.0", "interface": "port1", "distance": 0, "metric": 0},
            {"type": "static", "ip_mask": "0.0.0.0/0", "gateway": "172.17.0.26", "interface": "wan1", "distance": 10, "metric": 0},
        ]
    )
    assert rows[0]["destination"] == "0.0.0.0/0"
    assert rows[0]["gateway"] == "172.17.0.26"
    assert rows[0]["interface"] == "wan1"


def test_static_routes_use_the_device_field_as_interface():
    rows = summarize_static_routes(
        [{"dst": "10.0.0.0 255.0.0.0", "gateway": "172.17.0.26", "device": "wan1", "status": "enable", "distance": 10}]
    )
    assert rows[0]["interface"] == "wan1"
    assert rows[0]["status"] == "enable"
    assert rows[0]["destination"] == "10.0.0.0/8"


def test_static_routes_missing_from_live_table_are_inactive():
    """NCP-4410: IPsec statics stay in config when the tunnels are down."""
    live = summarize_routes(
        [
            {
                "type": "static",
                "ip_mask": "0.0.0.0/0",
                "gateway": "172.17.0.26",
                "interface": "wan1",
                "distance": 10,
                "metric": 0,
            },
            {
                "type": "connect",
                "ip_mask": "172.17.0.0/24",
                "gateway": "0.0.0.0",
                "interface": "port1",
                "distance": 0,
                "metric": 0,
            },
        ]
    )
    static = summarize_static_routes(
        [
            {
                "dst": "0.0.0.0 0.0.0.0",
                "gateway": "172.17.0.26",
                "device": "wan1",
                "status": "enable",
                "distance": 10,
            },
            {
                "dst": "172.16.24.0 255.255.255.0",
                "gateway": "115.112.102.22",
                "device": "SJC-MUM-IPSEC",
                "status": "enable",
                "distance": 25,
            },
            {
                "dst": "172.16.26.0 255.255.255.0",
                "gateway": "65.23.36.33",
                "device": "SJC-SIN-IPSEC",
                "status": "enable",
                "distance": 10,
            },
        ]
    )
    annotated, inactive = mark_static_route_activity(static, live)
    by_dest = {row["destination"]: row for row in annotated}
    assert by_dest["0.0.0.0/0"]["active"] is True
    assert by_dest["172.16.24.0/24"]["active"] is False
    assert by_dest["172.16.26.0/24"]["active"] is False
    assert [row["destination"] for row in inactive] == [
        "172.16.24.0/24",
        "172.16.26.0/24",
    ]


def test_hit_counters_mark_policy_zero_as_implicit():
    rows = summarize_hit_counters(
        [
            {
                "policyid": 0,
                "packets": 10,
                "bytes": 100,
                "active_sessions": 0,
                "hit_count": 2,
                "asic_bytes": 1,
            }
        ]
    )
    assert rows[0]["implicit"] is True
    assert rows[0]["packets"] == 10
    assert rows[0]["hit_count"] == 2
    assert rows[0]["name"] == "implicit deny"
    assert "asic_bytes" not in rows[0]


def test_hit_counters_join_rule_names_from_policy_list():
    """NCP-4412: counters alone have no names; join from cmdb policy list."""
    rows = summarize_hit_counters(
        [
            {"policyid": 5, "hit_count": 3, "packets": 23, "bytes": 2300, "active_sessions": 0},
            {"policyid": 0, "hit_count": 1, "packets": 5, "bytes": 50, "active_sessions": 0},
        ],
        policies=[
            {"policyid": 5, "name": "SJC-MUM-out"},
            {"policyid": 4, "name": "block-suspicious-ips"},
        ],
    )
    by_id = {row["policyid"]: row for row in rows}
    assert by_id[5]["name"] == "SJC-MUM-out"
    assert by_id[5]["hit_count"] == 3
    assert by_id[0]["name"] == "implicit deny"


def test_decode_policy_enums_and_status_counts():
    """NCP-4406/4298: FMG ints become words; counts stop 'all disabled' slips."""
    rows = [
        decode_policy_enums({"policyid": 1, "name": "a", "action": 0, "status": 0}),
        decode_policy_enums({"policyid": 4, "name": "block-suspicious-ips", "action": 0, "status": 1}),
        decode_policy_enums({"policyid": 5, "name": "b", "action": "1", "status": "0"}),
    ]
    assert rows[0]["action"] == "deny"
    assert rows[0]["status"] == "disable"
    assert rows[1]["status"] == "enable"
    assert rows[2]["action"] == "accept"
    counts = count_policy_status(rows)
    assert counts == {"enabled_count": 1, "disabled_count": 2}


def test_ipsec_tunnel_is_down_when_every_phase2_is_down():
    rows = summarize_ipsec_tunnels(
        [
            {"name": "SJC-MUM-IPSEC", "rgwy": "203.0.113.10", "proxyid": [{"p2name": "SJC-MUM-IPSEC", "status": "down"}]},
            {"name": "UP-TUN", "rgwy": "203.0.113.11", "proxyid": [{"p2name": "p2", "status": "up"}]},
        ]
    )
    by_name = {row["name"]: row["status"] for row in rows}
    assert by_name["SJC-MUM-IPSEC"] == "down"
    assert by_name["UP-TUN"] == "up"


def _rule(policyid, name, status, action, srcintf="port1", dstintf="wan1"):
    if isinstance(status, int) or isinstance(action, int):
        return {
            "policyid": policyid,
            "name": name,
            "status": status,
            "action": action,
            "srcintf": [srcintf],
            "dstintf": [dstintf],
            "srcaddr": ["all"],
            "dstaddr": ["all"],
            "service": ["ALL"],
        }
    return {
        "policyid": policyid,
        "name": name,
        "status": status,
        "action": action,
        "srcintf": [{"name": srcintf}],
        "dstintf": [{"name": dstintf}],
        "srcaddr": [{"name": "all"}],
        "dstaddr": [{"name": "all"}],
        "service": [{"name": "ALL"}],
    }


def test_compare_treats_package_integers_as_disable_and_deny():
    compared = compare_policies(
        package_rows=[_rule(1, "sandbox-test", 0, 0)],
        device_rows=[
            _rule(1, "sandbox-test", "disable", "deny"),
            _rule(3, "only-on-firewall", "enable", "accept"),
        ],
    )
    assert compared["match"] is False
    assert compared["different"] == []
    assert compared["only_on_device"][0]["name"] == "only-on-firewall"
    assert compared["only_in_package"] == []
    assert compared["summary"] == "0 only in package, 1 only on firewall, 0 differ, 1 identical"


def test_compare_pairs_by_name_not_policy_id():
    """NCP-4404: same policy ID can be a different rule on each side."""
    package = [
        _rule(1, "sandbox-test", 0, 0),
        _rule(2, "sandbox-test-2", 0, 0),
        _rule(3, "sandbox-check", 0, 0),
        _rule(4, "block-suspicious-ips", 1, 0),
        _rule(5, "ncp-qa-deny-dns", 0, 0),
    ]
    device = [
        _rule(1, "sandbox-test", "disable", "deny"),
        _rule(2, "sandbox-test-2", "disable", "deny"),
        _rule(3, "sandbox-check", "disable", "deny"),
        _rule(4, "block-suspicious-ips", "enable", "deny"),
        _rule(5, "SJC-MUM-out", "enable", "accept"),
        _rule(6, "SJC-MUM-in", "enable", "accept"),
        _rule(7, "SJC-MUM-deny-demo", "enable", "deny"),
    ]
    compared = compare_policies(package, device)
    assert compared["match"] is False
    assert compared["summary"] == "1 only in package, 3 only on firewall, 0 differ, 4 identical"
    assert [row["name"] for row in compared["only_in_package"]] == ["ncp-qa-deny-dns"]
    assert [row["name"] for row in compared["only_on_device"]] == [
        "SJC-MUM-out",
        "SJC-MUM-in",
        "SJC-MUM-deny-demo",
    ]
    assert compared["different"] == []
