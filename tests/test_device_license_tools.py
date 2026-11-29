"""get_device_license reads the firewall, not the FortiManager license."""

from unittest.mock import AsyncMock, patch

import pytest

from fortimanager_mcp.tools import device_insight_tools

_EXPIRED = [
    {
        "status": {"code": 0, "message": "OK"},
        "response": {
            "status": "success",
            "results": {
                "antivirus": {"status": "expired", "expires": 1682294400},
            },
        },
    }
]


@pytest.mark.asyncio
async def test_get_device_license_proxies_fortigate_license_status() -> None:
    client = AsyncMock()
    client.proxy_call = AsyncMock(return_value=_EXPIRED)
    with patch.object(device_insight_tools, "get_fmg_client", return_value=client):
        result = await device_insight_tools.get_device_license(adom="root", device="fgt-lab-29")

    assert result["status"] == "success"
    assert result["device"] == "fgt-lab-29"
    assert result["services"][0]["expired_on"] == "2023-04-24"
    kwargs = client.proxy_call.call_args.kwargs
    assert kwargs["resource"] == "/api/v2/monitor/license/status"
    assert kwargs["target"] == ["/adom/root/device/fgt-lab-29"]
    assert kwargs["action"] == "get"
