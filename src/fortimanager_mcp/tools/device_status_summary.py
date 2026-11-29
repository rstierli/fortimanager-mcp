"""Decode device status codes and format a stable firmware string.

Pure helpers — no FortiManager calls. Used by list/get/status tools so
answers do not show raw ints or invent version strings (NCP-4401, NCP-4398).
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


def format_firmware_version(device: dict[str, Any]) -> str | None:
    """One stable FortiOS string so answers do not invent versions (NCP-4398).

    FortiManager stores ``os_ver`` / ``mr`` / ``patch`` / ``build`` as separate
    integers. Without a single field the model reassembles them differently
    each time (e.g. ``7.0 (build 700, patch 12)`` vs ``7.0.12 build 523``).
    """
    os_ver = device.get("os_ver")
    mr = device.get("mr")
    patch = device.get("patch")
    build = device.get("build")
    if os_ver is None and mr is None and patch is None:
        return None

    major: str | None = None
    minor: str | None = None
    if isinstance(os_ver, int):
        major = str(os_ver)
        if isinstance(mr, int):
            minor = str(mr)
    elif isinstance(os_ver, str) and os_ver.strip():
        text = os_ver.strip()
        if "." in text:
            major, _, rest = text.partition(".")
            minor = rest.split(".", 1)[0] or None
        else:
            major = text
            if isinstance(mr, int):
                minor = str(mr)
    elif isinstance(mr, int):
        major = "0"
        minor = str(mr)

    if major is None:
        return None

    parts = [major]
    if minor is not None:
        parts.append(minor)
        if isinstance(patch, int):
            parts.append(str(patch))
        elif isinstance(patch, str) and patch.strip().isdigit():
            parts.append(patch.strip())
    version = ".".join(parts)

    if isinstance(build, int):
        return f"{version} build {build:04d}"
    if isinstance(build, str) and build.strip():
        digits = build.strip()
        if digits.isdigit():
            return f"{version} build {int(digits):04d}"
        return f"{version} build {digits}"
    return version


def decode_device_status(device: dict[str, Any]) -> dict[str, Any]:
    """Replace raw status integers with words; add ``firmware_version``.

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
    firmware = format_firmware_version(result)
    if firmware:
        result["firmware_version"] = firmware
    return result
