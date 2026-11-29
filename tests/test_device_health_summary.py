"""Summaries for the live FortiGate health tools."""

from fortimanager_mcp.tools.device_health_summary import (
    INTERFACE_MONITOR_RESOURCE,
    log_resource,
    merge_interfaces_with_inventory,
    summarize_interface_counters,
    summarize_logs,
    summarize_performance,
    unwrap_proxy,
)


def test_performance_summary_uses_idle_and_reboot_clock():
    summary = summarize_performance(
        performance={
            "cpu": {"user": 1, "system": 2, "idle": 97, "iowait": 0, "cores": [{}, {}]},
            "mem": {"total": 200 * 1024 * 1024, "used": 50 * 1024 * 1024, "free": 150 * 1024 * 1024},
        },
        usage={"session": [{"current": 23, "historical": {"1-min": {"average": 24, "max": 29, "values": [1]}}}]},
        ui_state={"utc_last_reboot": 1_000_000, "snapshot_utc_time": 1_000_000 + 90_000},
    )
    assert summary["cpu"]["utilization_percent"] == 3
    assert summary["cpu"]["core_count"] == 2
    assert summary["memory"]["used_mb"] == 50
    assert summary["memory"]["used_percent"] == 25
    assert summary["sessions"]["current"] == 23
    assert "values" not in summary["sessions"]
    assert summary["uptime_seconds"] == 90
    assert summary["uptime"] == "0d 0h 1m"


def test_interface_counters_mark_link_and_keep_bytes():
    rows = summarize_interface_counters(
        {"wan1": {"name": "wan1", "link": True, "tx_bytes": 10, "rx_bytes": 4, "tx_errors": 0}}
    )
    assert rows[0]["link"] == "up"
    assert rows[0]["tx_bytes"] == 10


def test_interface_monitor_includes_vlan_and_aggregate_flags():
    assert "include_vlan=true" in INTERFACE_MONITOR_RESOURCE
    assert "include_aggregate=true" in INTERFACE_MONITOR_RESOURCE


def test_merge_interfaces_keeps_vlans_tunnels_and_hard_switch():
    """NCP-4408: cmdb inventory brings interfaces the physical-only monitor omits."""
    monitor = {
        "port1": {
            "name": "port1",
            "link": True,
            "tx_bytes": 100,
            "rx_bytes": 50,
            "tx_packets": 1,
            "rx_packets": 2,
            "tx_errors": 0,
            "rx_errors": 0,
        }
    }
    cmdb = [
        {"name": "port1", "type": "physical", "alias": "Towards Spine-2"},
        {"name": "SJC-MUM-PIP", "type": "vlan", "alias": ""},
        {"name": "SJC-MUM-IPSEC", "type": "tunnel", "alias": ""},
        {"name": "lan", "type": "hard-switch", "alias": ""},
        {"name": "fortilink", "type": "aggregate", "alias": ""},
    ]
    rows, by_type = merge_interfaces_with_inventory(monitor, cmdb)
    names = {row["name"] for row in rows}
    assert names == {"port1", "SJC-MUM-PIP", "SJC-MUM-IPSEC", "lan", "fortilink"}
    assert by_type == {
        "physical": 1,
        "vlan": 1,
        "tunnel": 1,
        "hard-switch": 1,
        "aggregate": 1,
    }
    port1 = next(row for row in rows if row["name"] == "port1")
    assert port1["tx_bytes"] == 100
    assert port1["type"] == "physical"


def test_logs_drop_empty_fields_and_reject_unknown_type():
    rows = summarize_logs("traffic", [{"srcip": "10.0.0.1", "dstip": "1.1.1.1", "msg": ""}])
    assert rows == [{"srcip": "10.0.0.1", "dstip": "1.1.1.1"}]
    try:
        log_resource("syslog", 20)
    except ValueError as exc:
        assert "traffic" in str(exc)
    else:
        raise AssertionError("syslog is not a FortiGate log type")


def test_proxy_error_is_not_treated_as_data():
    results, err = unwrap_proxy([{"status": {"code": -6, "message": "Invalid url"}, "response": {}}])
    assert results is None
    assert err["status"] == "error"
