"""get_device_overview is one read and does not return the raw device record."""

from unittest.mock import AsyncMock, patch

import pytest

from fortimanager_mcp.tools import device_insight_tools


def _proxy(resource: str):
    if resource.startswith("/api/v2/monitor/system/performance"):
        results = {"cpu": {"idle": 97, "user": 3, "system": 0, "iowait": 0, "cores": [{}, {}, {}, {}]}, "mem": {"total": 1000, "used": 400, "free": 600}}
    elif resource.startswith("/api/v2/monitor/system/resource"):
        results = {"session": {"current": 31}}
    elif resource.startswith("/api/v2/monitor/web-ui"):
        results = {}
    elif "interface" in resource:
        results = {"wan1": {"name": "wan1", "link": True}, "dmz": {"name": "dmz", "link": False}}
    elif resource.endswith("/system/ha"):
        results = {"mode": "standalone"}
    else:
        results = {}
    return [{"status": {"code": 0, "message": "OK"}, "response": {"status": "success", "results": results}}]


@pytest.mark.asyncio
async def test_overview_returns_counts_not_the_device_record() -> None:
    client = AsyncMock()
    client.get = AsyncMock(
        return_value={
            "name": "fgt-lab-29",
            "ip": "10.20.11.29",
            "sn": "FGVM123",
            "platform_str": "FortiGate-VM64",
            "os_ver": 7,
            "mr": 0,
            "patch": 12,
            "build": 523,
            "conn_status": 1,
            "conf_status": 1,
            "latitude": "37.3",
            "mgmt_uuid": "abc",
        }
    )
    client.proxy_call = AsyncMock(side_effect=lambda **kwargs: _proxy(kwargs["resource"]))
    with patch.object(device_insight_tools, "get_fmg_client", return_value=client):
        result = await device_insight_tools.get_device_overview(adom="root", device="fgt-lab-29")

    assert result["status"] == "success"
    assert result["identity"]["firmware_version"] == "7.0.12 build 0523"
    assert result["identity"]["conn_status"] == "up"
    assert "latitude" not in result["identity"]
    assert "mgmt_uuid" not in result
    assert result["interfaces"]["total"] == 2
    assert result["ha"]["mode"] == "standalone"
    assert result["performance"]["sessions"]["current"] == 31
    assert client.get.await_args.kwargs["fields"] == device_insight_tools._OVERVIEW_FIELDS
    assert "latitude" not in client.get.await_args.kwargs["fields"]
