"""NCP-4401 / NCP-4398: status words and stable firmware_version."""

from fortimanager_mcp.tools.device_status_summary import (
    decode_device_status,
    format_firmware_version,
)


def test_format_firmware_version_matches_lab_fgt():
    assert (
        format_firmware_version({"os_ver": 7, "mr": 0, "patch": 12, "build": 523})
        == "7.0.12 build 0523"
    )


def test_format_firmware_version_handles_string_os_ver():
    assert (
        format_firmware_version({"os_ver": "7.0", "patch": 12, "build": 523})
        == "7.0.12 build 0523"
    )


def test_decode_status_replaces_ints_and_adds_firmware():
    out = decode_device_status(
        {
            "name": "fgt-lab-29",
            "conn_status": 1,
            "conf_status": 1,
            "os_ver": 7,
            "mr": 0,
            "patch": 12,
            "build": 523,
        }
    )
    assert out["conn_status"] == "up"
    assert out["conf_status"] == "in_sync"
    assert out["conn_status_str"] == "up"
    assert out["firmware_version"] == "7.0.12 build 0523"
    assert isinstance(out["conn_status"], str)
