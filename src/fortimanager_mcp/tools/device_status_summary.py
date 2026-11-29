"""Decode device status codes.

Pure helpers — no FortiManager calls. Used by list/get/status tools so
answers do not show raw ints (NCP-4401).
"""

from typing import Any

CONN_STATUS = {0: "unknown", 1: "up", 2: "down"}
CONF_STATUS = {0: "unknown", 1: "in_sync", 2: "out_of_sync"}
DB_STATUS = {0: "unknown", 1: "no_changes", 2: "modified"}
DEV_STATUS = {
    0: "none",
    1: "unknown",
    2: "checkedin",
    3: "in_progress",
    4: "installed",
    5: "aborted",
}


def decode_device_status(device: dict[str, Any]) -> dict[str, Any]:
    """Replace raw status integers with words.

    Replaces the ints in place (NCP-4401) so answers cannot show
    ``Up (conn_status = 1)``. ``*_str`` aliases stay for older callers.
    """
    result = dict(device)
    if "conn_status" in result:
        decoded = CONN_STATUS.get(result["conn_status"], "unknown")
        result["conn_status"] = decoded
        result["conn_status_str"] = decoded
    if "conf_status" in result:
        decoded = CONF_STATUS.get(result["conf_status"], "unknown")
        result["conf_status"] = decoded
        result["conf_status_str"] = decoded
    if "db_status" in result:
        decoded = DB_STATUS.get(result["db_status"], "unknown")
        result["db_status"] = decoded
        result["db_status_str"] = decoded
    if "dev_status" in result:
        decoded = DEV_STATUS.get(result["dev_status"], "unknown")
        result["dev_status"] = decoded
        result["dev_status_str"] = decoded
    return result
