"""Device Manager (DVM) tools for FortiManager.

Based on FNDN FortiManager 7.6.5 DVM and DVMDB API specifications.
Provides device management operations including add/delete devices,
model device provisioning, and device group management.
"""

import asyncio
import logging
import math
import re
from decimal import Decimal
from typing import Annotated, Any

from pydantic import BeforeValidator

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.server import get_fmg_client, mcp
from fortimanager_mcp.utils.config import get_default_adom, get_default_device, get_settings
from fortimanager_mcp.utils.device_proxy import in_vdom as _in_vdom
from fortimanager_mcp.utils.device_proxy import proxy_error as _proxy_error
from fortimanager_mcp.utils.device_proxy import proxy_results as _proxy_results
from fortimanager_mcp.utils.errors import ResourceNotFoundError, client_safe_error
from fortimanager_mcp.utils.install_gate import task_state
from fortimanager_mcp.utils.redaction import safe_device_message, strip_secret_fields
from fortimanager_mcp.utils.responses import (
    DEVICE_CREDENTIAL_KEYS,
    strip_device_credentials,
)
from fortimanager_mcp.utils.validation import (
    MASK_VALUE,
    ValidationError,
    and_filters,
    coerce_device_name_list,
    substring_filter,
    validate_adom,
    validate_device_dict_list,
    validate_device_name,
    validate_device_serial,
    validate_object_name,
    validate_package_name,
    validate_proxy_device_name,
    validate_vdom_name,
)

logger = logging.getLogger(__name__)


def _get_client() -> FortiManagerClient:
    """Get the FortiManager client instance."""
    client = get_fmg_client()
    if not client:
        raise RuntimeError("FortiManager client not initialized")
    return client


#: A meta-variable name as FMG accepts it (``port1``, ``port1_gw``,
#: ``vm_interface_number``). Kept tight because the name is interpolated into
#: templates as ``$(name)``.
_META_VARIABLE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_\-]{0,63}")
_META_VARIABLE_MAX_VALUE = 255
#: Text a meta-variable value cannot hold, with what it would do in the
#: template that pastes it in: end a quoted CLI value, escape the next
#: character, open a Jinja expression, statement or comment, or read another
#: meta variable (a password one included). A bare ``#`` is allowed: real
#: values hold it (``Store #12``, PSKs), and inside a quoted CLI value it is
#: literal.
_META_VALUE_FORBIDDEN = {
    '"': "would end a quoted CLI value",
    "\\": "would escape the next CLI character",
    "{{": "opens a Jinja expression",
    "{%": "opens a Jinja statement",
    "{#": "opens a Jinja comment",
    "$(": "reads another meta variable",
}


def _is_meta_control(ch: str) -> bool:
    """C0 and C1 controls, DEL, and the Unicode line/paragraph separators."""
    code = ord(ch)
    return code < 32 or 127 <= code <= 159 or code in (0x2028, 0x2029)


def _refuse_bool_value(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("must be a string or number, not a boolean")
    return value


#: A meta-variable value as a caller sends it: a string, or a number that
#: _validate_meta_variables turns into the string FortiManager stores. Both
#: MCP routes validate tool arguments with pydantic in lax mode, which reads
#: JSON ``true`` as ``1`` where an ``int`` is allowed, so the boolean is
#: refused in the argument model, as ``utils.validation.Id`` does for an id.
MetaValue = Annotated[str | int | float, BeforeValidator(_refuse_bool_value)]


def _validate_meta_variables(meta_variables: Any) -> dict[str, str]:
    """Validate per-device meta-variable values for a model device.

    FMG stores every value as a string, so numbers are coerced (a float
    without a fraction as the integer, 2.0 as "2"). A number is judged as
    JSON parsing left it, so a value whose digits matter (7.10, a long
    decimal) must be sent as a string. NaN, an infinity, a float written
    with an exponent (0.00001), a whole number the float does not hold
    exactly (1e23), and anything else (a list, a dict, None) is refused
    rather than stringified.

    A value is pasted verbatim into every CLI template that references it
    as ``$(name)`` and is installed with the next install_device_settings,
    so a newline in a value would add CLI lines of its own. Control
    characters (C0, DEL, C1) and the Unicode line and paragraph separators
    are therefore refused, and so is the text listed in
    _META_VALUE_FORBIDDEN, which would end a quoted value, start a comment
    or be read as template syntax. The redaction marker this server puts in
    place of password values is refused too (writing it back would store
    the marker as the secret). Quoting is left to the template: a value can
    sit inside "..." safely because it cannot close the quote. Single quotes
    stay allowed (names such as O'Hare), so a template should quote with
    double quotes.
    """
    if not isinstance(meta_variables, dict):
        raise ValidationError("meta_variables must be an object of name -> value")
    validated: dict[str, str] = {}
    for key, value in meta_variables.items():
        if not isinstance(key, str) or not _META_VARIABLE_NAME.fullmatch(key):
            raise ValidationError(
                f"Invalid meta-variable name {key!r}: use letters, digits, '_' or '-' (max 64)"
            )
        if isinstance(value, bool) or not isinstance(value, str | int | float):
            raise ValidationError(f"Meta-variable {key!r} must be a string or number")
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValidationError(f"Meta-variable {key!r} must be a finite number")
            # The number is judged as JSON parsing left it, and the text
            # below is what is stored. A whole number is stored as the
            # integer, unless the float does not hold the number its repr
            # names (1e23 is 99999999999999991611392 as an integer). Any
            # other float is stored as Python writes it, which is refused
            # only with an exponent (0.00001 is "1e-05").
            not_as_sent = (
                int(value) != Decimal(repr(value)) if value.is_integer() else "e" in repr(value)
            )
            if not_as_sent:
                raise ValidationError(
                    f"Meta-variable {key!r} is a number that would not be stored as sent "
                    "(its text has an exponent, or it is a whole number the float does not "
                    "hold exactly); pass the value as a string"
                )
            if value.is_integer():
                # A JSON client may write the integer 2 as 2.0; "2.0" would be
                # stored, and would not match a stored "2".
                value = int(value)
        text = str(value)
        if len(text) > _META_VARIABLE_MAX_VALUE:
            raise ValidationError(
                f"Meta-variable {key!r} is longer than {_META_VARIABLE_MAX_VALUE} characters"
            )
        if any(_is_meta_control(ch) for ch in text):
            raise ValidationError(
                f"Meta-variable {key!r} cannot contain control characters or newlines: "
                "templates substitute the value into CLI as is"
            )
        for token, effect in _META_VALUE_FORBIDDEN.items():
            if token in text:
                raise ValidationError(
                    f"Meta-variable {key!r} cannot contain {token!r}: templates substitute "
                    f"the value into CLI as is, where it {effect}"
                )
        if MASK_VALUE in text:
            raise ValidationError(
                f"Meta-variable {key!r} holds the redaction marker {MASK_VALUE!r}, "
                "not a value; pass the real value"
            )
        validated[key] = text
    return validated


#: HA modes a model cluster can be declared with (the dvmcmd HA_MODE_OPTIONS
#: values that describe a FortiGate FGCP cluster).
_MODEL_HA_MODES = frozenset({"AP", "AA"})
_HA_PRIORITY_MAX = 255
#: dvmcmd ADD_DEV_ATTRS ``ha_group_name`` is a 36-byte string.
_HA_GROUP_NAME_MAX = 36


def _validate_ha_priority(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer")
    priority: int = value
    if not 0 <= priority <= _HA_PRIORITY_MAX:
        raise ValidationError(f"{label} must be between 0 and {_HA_PRIORITY_MAX}")
    return priority


def _build_ha_slave(
    primary_name: str,
    primary_sn: str,
    primary_priority: Any,
    members: Any,
) -> list[dict[str, Any]]:
    """Build the ``ha_slave`` table for a model HA cluster.

    The table lists every cluster member, the primary included (role
    "master"), which is how FMG stores ``/dvmdb/device/<name>/ha_slave``.
    """
    if not isinstance(members, list) or not members:
        raise ValidationError("ha_members must list at least one secondary member")
    table: list[dict[str, Any]] = [
        {
            "name": primary_name,
            "sn": primary_sn,
            "prio": _validate_ha_priority(primary_priority, "ha_priority"),
            "role": "master",
            "idx": 0,
        }
    ]
    seen_sn = {primary_sn}
    seen_names = {primary_name}
    for idx, member in enumerate(members, start=1):
        if not isinstance(member, dict):
            raise ValidationError("Each ha_members entry must be an object")
        name = validate_device_name(member.get("name", ""))
        sn = member.get("serial_number") or member.get("sn")
        if not isinstance(sn, str) or not sn:
            raise ValidationError(f"HA member {name!r} needs a serial_number")
        sn = validate_device_serial(sn)
        if sn in seen_sn or name in seen_names:
            raise ValidationError(f"HA member {name!r} repeats a name or serial in the cluster")
        seen_sn.add(sn)
        seen_names.add(name)
        table.append(
            {
                "name": name,
                "sn": sn,
                "prio": _validate_ha_priority(
                    member.get("priority", 128), f"priority of HA member {name!r}"
                ),
                "role": "slave",
                "idx": idx,
            }
        )
    return table


# ---------------------------------------------------------------------------
# Inline device blueprint (the GUI "Add Model Device" form with the blueprint
# option unchecked sends the blueprint settings as an object instead of a
# saved blueprint name). Attributes per the 8.0 fmg/device/blueprint schema.
# ---------------------------------------------------------------------------

_BLUEPRINT_OPTION_FIELDS = frozenset(
    {
        "autolink-retrieve",
        "enforce-device-config",
        "ha-config",
        "linked-to-model",
        "sdwan-management",
        "split-switch-port",
        "vm-log-disk",
    }
)
_BLUEPRINT_STRING_FIELDS = frozenset(
    {
        "description",
        "firmware-template",
        "folder",
        "ha-hbdev",
        "pkg",
        "platform",
        "prefer-img-ver",
        "template-group",
    }
)
#: Single-reference datasources. The schema types them as arrays; the GUI
#: sends a plain string, and so do we.
_BLUEPRINT_SINGLE_REF_FIELDS = frozenset({"auth-template", "cert-template", "prerun-cliprof"})
_BLUEPRINT_LIST_FIELDS = frozenset(
    {
        "cliprofs",
        "cluster-worker",
        "dev-group",
        "ha-monitor",
        "templates",
    }
)
#: dvm/cmd/add/device flags (8.0 dvmcmd ADD_DEV_FLAGS_OPTIONS subset).
_ADD_DEVICE_FLAGS = frozenset({"none", "create_task", "nonblocking", "log_dev"})
_BLUEPRINT_PROV_TYPES = frozenset({"none", "templates", "template-group"})
#: String attributes that name an ADOM object. Each one is looked up by URL
#: before the add (see _check_blueprint_references), so it is held to the
#: object-name rules: a "/" or ".." in it would address another object.
_BLUEPRINT_NAMED_STRINGS = {
    "firmware-template": "firmware template",
    "template-group": "template group",
}
#: Sent by the GUI alongside the schema attributes; accepted and passed on.
_BLUEPRINT_GUI_FIELDS = frozenset({"download_from_fgd"})


def _blueprint_option(key: str, value: Any) -> str:
    if value in (True, 1, "1", "enable"):
        return "enable"
    if value in (False, 0, "0", "disable"):
        return "disable"
    raise ValidationError(f"Blueprint {key!r} must be enable/disable (or true/false)")


def _validate_inline_blueprint(blueprint: dict[str, Any]) -> dict[str, Any]:
    """Validate an inline blueprint object against the fmg/device/blueprint schema."""
    validated: dict[str, Any] = {}
    for key, value in blueprint.items():
        if key == "ha-password":
            raise ValidationError(
                "Blueprint 'ha-password' is not accepted here; set the HA password "
                "in FortiManager so it never travels through tool arguments"
            )
        if key in _BLUEPRINT_OPTION_FIELDS:
            validated[key] = _blueprint_option(key, value)
        elif key in _BLUEPRINT_STRING_FIELDS:
            if not isinstance(value, str):
                raise ValidationError(f"Blueprint {key!r} must be a string")
            if value and key == "pkg":
                value = validate_package_name(value)
            elif value and key in _BLUEPRINT_NAMED_STRINGS:
                value = validate_object_name(value, _BLUEPRINT_NAMED_STRINGS[key])
            if value:
                validated[key] = value
        elif key in _BLUEPRINT_SINGLE_REF_FIELDS:
            refs = [value] if isinstance(value, str) else value
            if not isinstance(refs, list) or not all(isinstance(i, str) for i in refs):
                raise ValidationError(f"Blueprint {key!r} must be a name")
            refs = [validate_object_name(i, f"blueprint {key}") for i in refs if i]
            if len(refs) > 1:
                raise ValidationError(f"Blueprint {key!r} takes a single name")
            if refs:
                validated[key] = refs[0]
        elif key in _BLUEPRINT_LIST_FIELDS:
            items = [value] if isinstance(value, str) else value
            if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
                raise ValidationError(f"Blueprint {key!r} must be a string or list of strings")
            validated[key] = [validate_object_name(i, f"blueprint {key}") for i in items if i]
        elif key == "prov-type":
            if value not in _BLUEPRINT_PROV_TYPES:
                raise ValidationError(
                    f"Blueprint 'prov-type' must be one of {sorted(_BLUEPRINT_PROV_TYPES)}"
                )
            validated[key] = value
        elif key == "port-provisioning":
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError("Blueprint 'port-provisioning' must be a positive integer")
            validated[key] = value
        elif key in _BLUEPRINT_GUI_FIELDS:
            validated[key] = value
        else:
            raise ValidationError(f"Unknown device blueprint attribute {key!r}")

    prov_type = validated.get("prov-type")
    if prov_type == "template-group" and not validated.get("template-group"):
        raise ValidationError("prov-type 'template-group' needs a 'template-group'")
    if prov_type == "templates" and not validated.get("templates"):
        raise ValidationError("prov-type 'templates' needs 'templates'")
    return validated


def _as_list(value: Any) -> list[str]:
    return [value] if isinstance(value, str) else list(value or [])


#: Blueprint attributes that bind the device to a firmware version: an
#: enforced firmware template, or a preferred image FortiManager installs.
_BLUEPRINT_FIRMWARE_FIELDS = ("firmware-template", "prefer-img-ver")


def _binds_firmware(blueprint: Any) -> bool:
    """True if a blueprint (inline, or a saved record) sets a firmware field."""
    if isinstance(blueprint, list):
        blueprint = next((b for b in blueprint if isinstance(b, dict)), {})
    if not isinstance(blueprint, dict):
        return False
    for key in _BLUEPRINT_FIRMWARE_FIELDS:
        value = blueprint.get(key)
        items = value if isinstance(value, list) else [value]
        if any(item is not None and str(item).strip() for item in items):
            return True
    return False


async def _fetch_saved_blueprint(
    client: FortiManagerClient, adom: str, name: str
) -> tuple[bool | None, Any]:
    """(True, record), (False, None) if not found (-3), (None, None) if the
    lookup failed for another reason."""
    try:
        return True, await client.get(f"/pm/config/adom/{adom}/obj/fmg/device/blueprint/{name}")
    except ResourceNotFoundError:
        return False, None
    except Exception:
        return None, None


async def _object_state(client: FortiManagerClient, urls: list[str]) -> bool | None:
    """True if any URL resolves, False if every one is not-found (-3),
    None if a lookup failed for another reason (existence unverified)."""
    unverified = False
    for url in urls:
        try:
            await client.get(url)
            return True
        except ResourceNotFoundError:
            continue
        except Exception:
            unverified = True
    return None if unverified else False


async def _check_blueprint_references(
    client: FortiManagerClient, adom: str, blueprint: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Look up every object an inline blueprint names.

    Returns (missing, unverified) as "kind 'name'" labels.
    """
    obj = f"/pm/config/adom/{adom}/obj"
    lookups: list[tuple[str, str, list[str]]] = []

    def add(kind: str, name: str, urls: list[str]) -> None:
        lookups.append((kind, name, urls))

    if blueprint.get("pkg"):
        add("policy package", blueprint["pkg"], [f"/pm/pkg/adom/{adom}/{blueprint['pkg']}"])
    if blueprint.get("template-group"):
        tg = blueprint["template-group"]
        add("template group", tg, [f"/pm/tmplgrp/adom/{adom}/{tg}"])
    for name in blueprint.get("dev-group", []):
        add("device group", name, [f"/dvmdb/adom/{adom}/group/{name}"])
    for name in _as_list(blueprint.get("auth-template")):
        add(
            "fabric authorization template",
            name,
            [f"{obj}/fmg/fabric/authorization/template/{name}"],
        )
    for name in _as_list(blueprint.get("prerun-cliprof")):
        add("pre-run CLI template", name, [f"{obj}/cli/template/{name}"])
    for name in blueprint.get("cliprofs", []):
        add(
            "CLI template",
            name,
            [f"{obj}/cli/template/{name}", f"{obj}/cli/template-group/{name}"],
        )
    for name in blueprint.get("templates", []):
        add(
            "template",
            name,
            [
                f"/pm/devprof/adom/{adom}/{name}",
                f"/pm/wanprof/adom/{adom}/{name}",
                f"/pm/template/adom/{adom}/{name}",
                f"/pm/crprof/adom/{adom}/{name}",
            ],
        )
    if blueprint.get("firmware-template"):
        fw = blueprint["firmware-template"]
        add("firmware template", fw, [f"/pm/fwmprof/adom/{adom}/{fw}"])

    missing: list[str] = []
    unverified: list[str] = []
    for kind, name, urls in lookups:
        state = await _object_state(client, urls)
        if state is False:
            missing.append(f"{kind} {name!r}")
        elif state is None:
            unverified.append(f"{kind} {name!r}")
    return missing, unverified


# Status code mappings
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


def _os_version_filters(version: str) -> list[list[Any]]:
    """Exact-match dvmdb filters for a "major[.minor[.patch]]" OS version.

    dvmdb stores the version split across three integer fields, ``os_ver``
    (7), ``mr`` (4) and ``patch`` (12), so no single field holds "7.4". The
    previous ``["os_ver", "contain", "7.4"]`` could never match; measured on
    FortiManager 7.6.7, neither ``contain`` nor ``like`` matches an integer
    field at all, while ``os_ver == 7`` with ``mr == 4`` returns the 7.4
    fleet.

    ``str.isdigit`` alone is not enough: it is true for a superscript two,
    which ``int()`` then rejects, and for Arabic-Indic digits, which it reads
    as Western ones, so a part must be ASCII as well.
    """
    parts = version.strip().lower().removeprefix("v").split(".")
    if not 1 <= len(parts) <= 3 or not all(p.isascii() and p.isdigit() for p in parts):
        raise ValidationError(
            f"Invalid os_version_filter '{version}'. Expected major[.minor[.patch]], e.g. '7.4'."
        )
    fields = ("os_ver", "mr", "patch")
    return [[field, "==", int(part)] for field, part in zip(fields, parts, strict=False)]


def _decode_status(device: dict[str, Any]) -> dict[str, Any]:
    """Decode numeric status values to human-readable strings."""
    result = dict(device)
    if "conn_status" in result:
        result["conn_status_str"] = CONN_STATUS.get(result["conn_status"], "unknown")
    if "conf_status" in result:
        result["conf_status_str"] = CONF_STATUS.get(result["conf_status"], "unknown")
    if "db_status" in result:
        result["db_status_str"] = DB_STATUS.get(result["db_status"], "unknown")
    if "dev_status" in result:
        result["dev_status_str"] = DEV_STATUS.get(result["dev_status"], "unknown")
    return result


# =============================================================================
# Device Query Operations
# =============================================================================


@mcp.tool()
async def list_device_vdoms(
    device: str,
    adom: str | None = None,
) -> dict[str, Any]:
    """List VDOMs for a specific device.

    Virtual Domains (VDOMs) are independent virtual instances
    within a FortiGate device, each with its own configuration.

    Args:
        device: Device name
        adom: ADOM name (default: from DEFAULT_ADOM env var, or "root")

    Returns:
        dict: VDOM list with keys:
            - status: "success" or "error"
            - count: Number of VDOMs
            - vdoms: List of VDOM objects with name, status, etc.
            - message: Error message if failed

    Example:
        >>> result = await list_device_vdoms("FGT-HQ", "root")
        >>> for vdom in result['vdoms']:
        ...     print(f"VDOM: {vdom['name']}")
    """
    adom = adom or get_default_adom()
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        client = _get_client()
        vdoms = await client.list_device_vdoms(device, adom)

        return {
            "status": "success",
            "count": len(vdoms),
            # Same record class get_device(include_details=True) returns as a
            # subobject, where it is stripped. Left raw here, the same VDOM
            # record would be safe by one route and not the other.
            "vdoms": strip_device_credentials(vdoms),
        }
    except Exception as e:
        logger.error(f"Failed to list VDOMs for device {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def get_device_status(
    adom: str | None = None,
    device: str | None = None,
) -> dict[str, Any]:
    """Get device status including connection and config sync status.

    Returns status information for all devices or a specific device:
    - Connection status (up/down)
    - Config sync status (in_sync/out_of_sync)
    - DB status (modified/no_changes)
    - Device status (installed/checkedin/etc.)

    Args:
        adom: ADOM name (default: from DEFAULT_ADOM env var, or "root")
        device: Specific device name (optional, returns all if not specified)

    Returns:
        dict: Device status with keys:
            - status: "success" or "error"
            - count: Number of devices
            - devices: List of device status objects
            - message: Error message if failed

    Example:
        >>> # Get all device status
        >>> result = await get_device_status("root")
        >>> for dev in result['devices']:
        ...     print(f"{dev['name']}: {dev['conn_status_str']}")

        >>> # Get specific device status
        >>> result = await get_device_status("root", "FGT-HQ")
    """
    adom = adom or get_default_adom()
    try:
        adom = validate_adom(adom)
        if device is not None:
            device = validate_device_name(device)
        client = _get_client()
        devices = await client.get_device_status(adom, device)

        # Decode status values
        decoded_devices = [_decode_status(d) for d in devices]

        return {
            "status": "success",
            "count": len(decoded_devices),
            "devices": strip_device_credentials(decoded_devices),
        }
    except Exception as e:
        logger.error(f"Failed to get device status: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def search_devices(
    adom: str | None = None,
    name_filter: str | None = None,
    platform_filter: str | None = None,
    os_version_filter: str | None = None,
    connection_status: str | None = None,
) -> dict[str, Any]:
    """Search for devices with filters.

    Args:
        adom: ADOM name (default: from DEFAULT_ADOM env var, or "root")
        name_filter: Filter by device name (partial match)
        platform_filter: Filter by platform type (e.g., "FortiGate-VM")
        os_version_filter: Filter by OS version as major[.minor[.patch]]
            (e.g., "7", "7.4" or "7.4.12"; a leading "v" is accepted)
        connection_status: Filter by status ("up" or "down")

    Returns:
        dict: Search results with keys:
            - status: "success" or "error"
            - count: Number of matching devices
            - devices: List of matching device objects
            - message: Error message if failed

    Example:
        >>> # Find all FortiGate VMs
        >>> result = await search_devices(platform_filter="FortiGate-VM")

        >>> # Find offline devices
        >>> result = await search_devices(connection_status="down")

        >>> # Find devices by name pattern
        >>> result = await search_devices(name_filter="Branch")
    """
    adom = adom or get_default_adom()
    try:
        adom = validate_adom(adom)
        client = _get_client()

        # Build filter list (heterogeneous: values can be str or int)
        filters: list[list[Any]] = []
        if name_filter:
            filters.append(substring_filter("name", name_filter))
        if platform_filter:
            filters.append(substring_filter("platform_str", platform_filter))
        if os_version_filter:
            filters.extend(_os_version_filters(os_version_filter))
        if connection_status:
            # Reject typos/unexpected values instead of silently treating any
            # non-"up" string as "down".
            if connection_status.lower() not in ("up", "down"):
                raise ValidationError(
                    f"Invalid connection_status '{connection_status}'. Must be 'up' or 'down'."
                )
            status_val = 1 if connection_status.lower() == "up" else 2
            filters.append(["conn_status", "==", status_val])

        devices = await client.list_devices(
            adom=adom,
            filter=and_filters(filters),
        )
        # Decode status values
        decoded_devices = [_decode_status(d) for d in devices]

        return {
            "status": "success",
            "count": len(decoded_devices),
            "devices": strip_device_credentials(decoded_devices),
        }
    except Exception as e:
        logger.error(f"Failed to search devices: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


# =============================================================================
# Device Management Operations
# =============================================================================


@mcp.tool()
async def add_device(
    adom: str,
    name: str,
    ip: str | None = None,
    serial_number: str | None = None,
    admin_user: str | None = None,
    admin_pass: str | None = None,
    description: str | None = None,
    platform: str = "FortiGate-VM64",
    mgmt_mode: str = "fmg",
    flags: list[str] | None = None,
) -> dict[str, Any]:
    """Add a new device to FortiManager.

    Registers a device with FortiManager for central management.
    Can add either a real device (with IP) or a model device (with serial number).

    Args:
        adom: ADOM name where device will be added
        name: Device display name
        ip: Device IP address (for real device connection)
        serial_number: Device serial number (for model device or validation)
        admin_user: Admin username for device connection
        admin_pass: Admin password for device connection
        description: Device description
        platform: Platform type (default: "FortiGate-VM64")
        mgmt_mode: Management mode - "fmg" (FortiManager only), or "fmgfaz" (both)
        flags: Additional flags like ["create_task"]

    Returns:
        dict: Add result with keys:
            - status: "success" or "error"
            - device: Added device information
            - task_id: Task ID if run as background task
            - message: Error message if failed

    Example:
        >>> # Add a FortiGate with IP
        >>> result = await add_device(
        ...     adom="root",
        ...     name="FGT-Branch1",
        ...     ip="192.168.1.1",
        ...     admin_user="admin",
        ...     admin_pass="password123"
        ... )

        >>> # Add a model device (offline provisioning)
        >>> result = await add_device(
        ...     adom="root",
        ...     name="FGT-Lab",
        ...     serial_number="FGVM020000123456"
        ... )
    """
    try:
        adom = validate_adom(adom)
        name = validate_device_name(name)
        client = _get_client()

        # Build device configuration
        device_config: dict[str, Any] = {
            "name": name,
            "mgmt_mode": mgmt_mode,
        }

        # Real device with IP
        if ip:
            device_config["ip"] = ip
            if admin_user:
                device_config["adm_usr"] = admin_user
            if admin_pass:
                device_config["adm_pass"] = admin_pass

        # Model device with serial number
        if serial_number:
            device_config["sn"] = serial_number
            if not ip:
                device_config["device action"] = "add_model"

        # Optional fields
        if description:
            device_config["desc"] = description
        if platform:
            device_config["platform_str"] = platform

        result = await client.add_device(
            adom=adom,
            device=device_config,
            flags=flags,
        )

        # Sanitize: strip credentials before returning. FMG may echo the
        # submitted device object back (including plaintext credentials), so
        # sanitize that dict too rather than trusting it.
        echoed = result.get("device")
        device_safe = {
            k: v
            for k, v in (echoed if isinstance(echoed, dict) else device_config).items()
            if k not in DEVICE_CREDENTIAL_KEYS
        }

        return {
            "status": "success",
            "device": device_safe,
            "task_id": result.get("taskid"),
            "message": f"Device {name} added successfully",
        }
    except Exception as e:
        logger.error(f"Failed to add device {name}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


_TASK_RUNNING = frozenset({"pending", "running", "cancelling", "aborting"})
_ADD_TASK_TIMEOUT = 180.0
_ADD_TASK_POLL = 2.0
#: Most failed task steps returned; a blueprint has a handful of steps, so
#: more than this is a loop or a dump, not information.
_MAX_TASK_ERRORS = 20


async def _wait_add_task(client: FortiManagerClient, task_id: int) -> tuple[str, list[str]]:
    """Poll an add-device task; return its final state and the failed steps.

    Each failed step is the history ``detail`` of an entry in error state,
    timestamp removed (e.g. "Pre-run CLI template [x] error: ..."). The
    detail is FortiManager's and the device's text, so it is passed through
    safe_device_message (secret redaction, one bounded line), and at most
    _MAX_TASK_ERRORS of them are returned.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _ADD_TASK_TIMEOUT
    while True:
        task = await client.get_task(task_id)
        state = task_state(task)
        if state not in _TASK_RUNNING:
            break
        if loop.time() >= deadline:
            return "timeout", []
        await asyncio.sleep(_ADD_TASK_POLL)

    errors: list[str] = []
    for line in task.get("line") or []:
        for entry in line.get("history") or []:
            detail = str(entry.get("detail", "")).strip()
            if entry.get("state") != 5 or not detail or detail.endswith("devadderror"):
                continue
            # "2026-10-12 23:59:44:Pre-run CLI template ..." -> drop the stamp
            stamp = re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}:", detail)
            errors.append(safe_device_message(detail[stamp.end() :] if stamp else detail))
            if len(errors) >= _MAX_TASK_ERRORS:
                return state, errors
    return state, errors


async def _lookup_device(
    client: FortiManagerClient, adom: str, name: str
) -> tuple[bool | None, dict[str, Any]]:
    """(True, record) if the device exists, (False, {}) if FortiManager says
    it does not (-3), (None, {}) if that could not be established."""
    try:
        record = await client.get_device(name, adom=adom)
    except ResourceNotFoundError:
        return False, {}
    except Exception:
        return None, {}
    if isinstance(record, list):
        record = next((r for r in record if isinstance(r, dict)), {})
    return (True, record) if isinstance(record, dict) and record else (None, {})


async def _serial_users(client: FortiManagerClient, adom: str, serial: str) -> list[str] | None:
    """Names of the ADOM's devices with this serial, None if the lookup failed.

    The serial is compared here as well, so a FortiManager that ignored the
    filter cannot make every device look like a match.
    """
    try:
        rows = await client.list_devices(
            adom=adom, fields=["name", "sn"], filter=["sn", "==", serial]
        )
    except Exception:
        return None
    return [
        str(r.get("name"))
        for r in rows
        if isinstance(r, dict) and str(r.get("sn") or "").upper() == serial
    ]


async def _created_by_this_call(
    client: FortiManagerClient, adom: str, name: str, serial: str, absent_before: bool
) -> bool | None:
    """After a failed add: did this call leave a device behind?

    True only if the name was absent before the add and a device with this
    name and serial is there now. None if a device with this name is there
    but that cannot be shown (it may have existed already, or carry another
    serial); False if none is there.
    """
    state, record = await _lookup_device(client, adom, name)
    if state is not True:
        return False
    if absent_before and str(record.get("sn") or "").upper() == serial:
        return True
    return None


async def _secret_variable_names(client: FortiManagerClient, adom: str) -> set[str] | None:
    """Names of the ADOM's password-type metadata variables; None if unknown."""
    try:
        raw = await client.get_metadata_variables(adom)
    except Exception:
        return None
    records = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
    return {
        str(r.get("name"))
        for r in records
        if isinstance(r, dict) and r.get("type") in _SECRET_VARIABLE_TYPES
    }


def _mask_meta_echo(value: Any, secret: set[str] | None) -> Any:
    """Mask password-type values in an echoed ``meta variables``; every value
    when the variable types are unknown (``secret`` is None)."""
    if isinstance(value, dict):
        return {k: MASK_VALUE if secret is None or k in secret else v for k, v in value.items()}
    if isinstance(value, list):
        return [
            {**e, "value": MASK_VALUE}
            if isinstance(e, dict) and (secret is None or e.get("name") in secret)
            else e
            for e in value
        ]
    return MASK_VALUE


@mcp.tool()
async def add_model_device(
    adom: str,
    name: str,
    serial_number: str,
    platform: str = "FortiGate-VM64",
    os_version: str = "7.0",
    description: str | None = None,
    device_blueprint: str | dict[str, Any] | None = None,
    meta_variables: dict[str, MetaValue] | None = None,
    groups: list[str] | None = None,
    ha_mode: str | None = None,
    ha_group_name: str | None = None,
    ha_priority: int = 128,
    ha_members: list[dict[str, Any]] | None = None,
    flags: list[str] | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    """Add a model device for offline provisioning.

    Model devices allow pre-configuring policies and settings
    before the actual device connects to FortiManager.
    Useful for zero-touch provisioning workflows.

    With ``device_blueprint`` the new device inherits what the blueprint
    defines (template group, policy package, groups, enforced firmware...),
    and ``meta_variables`` supplies the per-device values its templates
    reference as ``$(name)`` -- the same fields the GUI "Add Model Device"
    dialog sends. Nothing is pushed to a real FortiGate: a model device is
    a placeholder until a FortiGate with this serial registers.

    API coverage: ``device blueprint``, ``patch`` and the HA attributes
    (``ha_mode``, ``ha_group_name``, ``ha_slave``) are in the bundled dvmcmd
    schema (7.2 to 8.0), the HA ones flagged internal; a model HA cluster
    was verified on FortiManager 8.0.2. The ``meta variables`` key is not in
    the bundled API reference: it is what the 8.0 GUI sends, verified on
    FortiManager 8.0.2, where each entry becomes a "global" per-device
    mapping and a name the ADOM does not have yet is created as a new
    metadata variable with an empty default (so a misspelt name leaves a
    stray variable behind; check names with list_metadata_variables).

    The add is refused if the ADOM already has a device with this name or
    serial number. Safety: a blueprint that sets a firmware template or
    ``prefer-img-ver`` binds the device to a firmware version FortiManager
    can install on the FortiGate when it registers (a reboot), so under
    FMG_FIRMWARE_SAFETY=strict (default) it needs confirm=True, as
    upgrade_device_firmware does. So does a saved blueprint that cannot be
    read to check.

    Args:
        adom: ADOM name where device will be added
        name: Device display name
        serial_number: Device serial number (e.g., "FGVM020000123456");
            checked against the FortiGate/Fortinet serial format
        platform: Platform type (default: "FortiGate-VM64")
        os_version: FortiOS version, "7.4" or with patch "7.4.12"
            (default: "7.0")
        description: Device description
        device_blueprint: Name of a saved device blueprint, or an inline
            blueprint object (what the GUI sends with the blueprint option
            unchecked), e.g. {"pkg": "branch_pkg",
            "prov-type": "template-group", "template-group": "branch_templates",
            "dev-group": ["emea_spokes"], "prerun-cliprof": "bootstrap"}.
            Attributes follow fmg/device/blueprint; every object it names
            (package, template group, device groups, templates, CLI and
            authorization templates, firmware template) is looked up first
            and the add is refused if one does not exist. A saved blueprint
            name is checked the same way.
        meta_variables: Per-device meta-variable values, e.g.
            {"hostname": "b1", "branch_id": "1", "port3": "192.0.2.1/24"}.
            Values are strings or numbers; a number is read as JSON parsing
            leaves it, so send a value whose digits matter (7.10) as a
            string. At most 255 characters, with no
            newlines or other control characters and none of ``"``, ``\\``,
            ``#``, ``{{``, ``{%``, ``{#`` or ``$(`` (templates paste them into
            CLI as is). Password-type values are masked in the result
        groups: Device group names to add the device to (root VDOM)
        ha_mode: Declare a model HA cluster: "AP" (active-passive) or "AA".
            ``name``/``serial_number`` are then the primary member and the
            cluster's device name in FMG.
        ha_group_name: HA cluster group name (required with ha_mode, max 36
            characters)
        ha_priority: HA priority of the primary member (default 128)
        ha_members: Secondary members, each
            {"name": "branch3-1", "serial_number": "FGVM...", "priority": 100}
        flags: dvm/cmd/add/device flags, e.g. ["create_task"] (the GUI sends
            ["create_task", "nonblocking"]); the task ID is returned
        confirm: Must be True to add from a blueprint that enforces a
            firmware version, under FMG_FIRMWARE_SAFETY=strict (default).
            Ignored when FMG_FIRMWARE_SAFETY=disabled.

    Returns:
        dict: Add result with keys:
            - status: "success" or "error"
            - device: Added device information
            - message: Status or error message

    Example:
        >>> result = await add_model_device(
        ...     adom="root",
        ...     name="FGT-NewBranch",
        ...     serial_number="FGVM02TM12345678",
        ...     platform="FortiGate-60F",
        ...     os_version="7.4"
        ... )

        >>> # From a blueprint, with the variables its templates use
        >>> result = await add_model_device(
        ...     adom="demo",
        ...     name="branch1",
        ...     serial_number="FGVM020000123456",
        ...     platform="FortiGate-VM64-KVM",
        ...     os_version="7.4.12",
        ...     device_blueprint="branch_standalone_blueprint",
        ...     meta_variables={"hostname": "branch1", "branch_id": "1"},
        ... )

        >>> # A two-member active-passive model cluster
        >>> result = await add_model_device(
        ...     adom="demo",
        ...     name="branch3",
        ...     serial_number="FGVM020000123457",
        ...     platform="FortiGate-VM64-KVM",
        ...     os_version="7.4.12",
        ...     device_blueprint="branch_cluster_blueprint",
        ...     ha_mode="AP",
        ...     ha_group_name="branch3_cluster",
        ...     ha_priority=200,
        ...     ha_members=[{"name": "branch3-1",
        ...                  "serial_number": "FGVM020000123458", "priority": 100}],
        ... )
    """
    # Set once the add has been sent; only then can a failure have left a
    # device behind, and only a device absent before can be this call's.
    add_attempted = False
    absent_before = False
    try:
        adom = validate_adom(adom)
        name = validate_device_name(name)
        serial_number = validate_device_serial(serial_number)
        inline_blueprint: dict[str, Any] | None = None
        if isinstance(device_blueprint, dict):
            inline_blueprint = _validate_inline_blueprint(device_blueprint)
        elif device_blueprint is not None:
            device_blueprint = validate_object_name(device_blueprint, "device blueprint")
        validated_meta = (
            _validate_meta_variables(meta_variables) if meta_variables is not None else None
        )
        group_names = [validate_object_name(g, "device group") for g in groups or []]
        bad_flags = set(flags or []) - _ADD_DEVICE_FLAGS
        if bad_flags:
            raise ValidationError(
                f"Unsupported flags {sorted(bad_flags)}; use {sorted(_ADD_DEVICE_FLAGS)}"
            )
        ha_slave: list[dict[str, Any]] | None = None
        if ha_mode is not None:
            if ha_mode not in _MODEL_HA_MODES:
                raise ValidationError(f"ha_mode must be one of {sorted(_MODEL_HA_MODES)}")
            if not ha_group_name:
                raise ValidationError("ha_group_name is required with ha_mode")
            ha_group_name = validate_object_name(ha_group_name, "HA group name")
            if len(ha_group_name) > _HA_GROUP_NAME_MAX:
                raise ValidationError(
                    f"ha_group_name is longer than {_HA_GROUP_NAME_MAX} characters"
                )
            ha_slave = _build_ha_slave(name, serial_number, ha_priority, ha_members)
        elif ha_members or ha_group_name:
            raise ValidationError("ha_members and ha_group_name need ha_mode")

        firmware_gate = get_settings().FMG_FIRMWARE_SAFETY == "strict" and not confirm
        if firmware_gate and inline_blueprint is not None and _binds_firmware(inline_blueprint):
            return _firmware_blueprint_refusal(name, "The device blueprint enforces")
        client = _get_client()

        # Refuse a blueprint that names something absent rather than leave a
        # half-provisioned model device behind.
        saved_state: bool | None = None
        saved_blueprint: Any = None
        if inline_blueprint is not None:
            missing, unverified = await _check_blueprint_references(client, adom, inline_blueprint)
        elif isinstance(device_blueprint, str):
            saved_state, saved_blueprint = await _fetch_saved_blueprint(
                client, adom, device_blueprint
            )
            missing = [f"device blueprint {device_blueprint!r}"] if saved_state is False else []
            unverified = [f"device blueprint {device_blueprint!r}"] if saved_state is None else []
        else:
            missing, unverified = [], []
        if missing:
            return {
                "status": "error",
                "message": "Device blueprint references objects that do not exist in ADOM "
                f"{adom}: {', '.join(missing)}",
                "error_code": "blueprint_reference_missing",
                "missing": missing,
            }
        if firmware_gate and isinstance(device_blueprint, str):
            if saved_state is None:
                return _firmware_blueprint_refusal(
                    name,
                    f"Device blueprint {device_blueprint!r} could not be read to check "
                    "whether it enforces",
                )
            if _binds_firmware(saved_blueprint):
                return _firmware_blueprint_refusal(
                    name, f"Device blueprint {device_blueprint!r} enforces"
                )

        # A name or serial already in use is someone else's device: refuse
        # rather than let a failed add later look like this call's leftover.
        existed, _ = await _lookup_device(client, adom, name)
        if existed:
            return {
                "status": "error",
                "error_code": "device_exists",
                "message": f"A device named {name} already exists in ADOM {adom}; nothing "
                "was added. Choose another name, or keep working with the existing device.",
            }
        users = await _serial_users(client, adom, serial_number)
        if users:
            return {
                "status": "error",
                "error_code": "device_exists",
                "message": f"Serial number {serial_number} is already used by device "
                f"{users[0]!r} in ADOM {adom}; nothing was added.",
            }
        absent_before = existed is False

        # FMG expects the major version in os_ver ("7.0") and the minor in a
        # separate mr field; passing "7.6" as os_ver fails with "Unsupported
        # device/ADOM version" (verified live against FMG 7.6.7). Split a
        # caller-friendly "7.6" into os_ver="7.0" + mr=6, and a "7.4.12"
        # into the same plus patch=12 (the 8.0 dvmcmd schema's ``patch``).
        major, _, rest = os_version.partition(".")
        minor, _, patch = rest.partition(".")
        device_config: dict[str, Any] = {
            "name": name,
            "sn": serial_number,
            "platform_str": platform,
            "os_ver": f"{major}.0" if major.isdigit() else os_version,
            "mr": int(minor) if minor.isdigit() else 0,
            "mgmt_mode": "fmg",
            "device action": "add_model",
        }
        if patch.isdigit():
            device_config["patch"] = int(patch)

        if description:
            device_config["desc"] = description
        if inline_blueprint is not None:
            device_config["device blueprint"] = inline_blueprint
        elif device_blueprint:
            device_config["device blueprint"] = device_blueprint
        if validated_meta:
            # "meta variables" is the key the FMG GUI sends for per-device
            # blueprint variables; the dvmcmd schema's "meta fields" is the
            # older device meta-field table and is not what templates read.
            device_config["meta variables"] = validated_meta
        if ha_slave is not None:
            # ha_mode / ha_group_name / ha_slave are add-model-only attributes
            # of the 8.0 dvmcmd ADD_DEV_ATTRS (flagged internal in the spec).
            device_config["ha_mode"] = ha_mode
            device_config["ha_group_name"] = ha_group_name
            device_config["ha_slave"] = ha_slave

        # A blueprint runs follow-up steps (pre-run CLI template, fabric
        # authorization, groups) after the device record is written. Run
        # inline, a failing step comes back only as -1 "Internal error"; run
        # as a task, its history says which step failed and why (verified
        # live on 8.0). So a blueprint add runs as a task unless the caller
        # chose flags.
        as_task = flags is None and (inline_blueprint is not None or bool(device_blueprint))
        sent_flags = ["create_task", "nonblocking"] if as_task else flags or None
        add_attempted = True
        result = await client.add_device(
            adom=adom,
            device=device_config,
            flags=sent_flags,
            groups=[{"name": g, "vdom": "root"} for g in group_names] or None,
        )

        task_id = result.get("taskid") if isinstance(result, dict) else None
        if as_task and task_id:
            task_state, task_errors = await _wait_add_task(client, int(task_id))
            if task_errors or task_state not in ("done", "warning"):
                created = await _created_by_this_call(
                    client, adom, name, serial_number, absent_before
                )
                failed: dict[str, Any] = {
                    "status": "error",
                    "error_code": "model_device_task_failed",
                    "task_id": task_id,
                    "task_state": task_state,
                    "task_errors": task_errors,
                    "partially_created": created is True,
                    "message": f"Adding model device {name} did not complete cleanly"
                    + (
                        "; FortiManager created the device -- fix the cause and "
                        "delete it before retrying, or keep it as is"
                        if created
                        else ""
                    ),
                }
                if created is None:
                    failed["device_present"] = True
                    failed["message"] += _UNCONFIRMED_DEVICE_NOTE.format(name=name)
                return failed

        # Stripped for the same reason the read paths are: the echo carries
        # whatever the record holds, not only what was submitted, and a
        # model-device record can come back with blanked or default-populated
        # psk and private_key fields.
        echoed = strip_device_credentials(
            result.get("device", device_config) if isinstance(result, dict) else device_config
        )
        if isinstance(echoed, dict) and "meta variables" in echoed:
            # Password-type variable values are masked as the read paths
            # (list_metadata_variables) do; all of them if the types are
            # unknown.
            secret = await _secret_variable_names(client, adom)
            echoed["meta variables"] = _mask_meta_echo(echoed["meta variables"], secret)
        # An add sent as a task is done when its task is. This call follows
        # the task it chose itself (above), not one the caller asked for.
        sent_as_task = not {"create_task", "nonblocking"}.isdisjoint(sent_flags or [])
        steps = " and the blueprint's steps ran" if "device blueprint" in device_config else ""
        message = f"Model device {name} added successfully"
        if sent_as_task and not task_id:
            message = (
                f"FortiManager accepted the add of model device {name}, but its answer "
                f"named no task to follow, so whether the device was created{steps} is "
                "not known. Check with get_device before retrying"
            )
        elif sent_as_task and not as_task:
            message = (
                f"FortiManager accepted the add of model device {name} as task {task_id}, "
                f"which this call did not follow, so whether the device was created{steps} "
                "is not known yet. Follow it with wait_for_task"
            )
        if not isinstance(result, dict):
            message += (
                ". FortiManager's answer to the add held no object, so 'device' is the "
                "configuration that was sent, not FortiManager's record."
            )
        return {
            "status": "success",
            "device": echoed,
            "message": message,
            **({"task_id": task_id} if task_id else {}),
            **({"unverified_references": unverified} if unverified else {}),
        }
    except Exception as e:
        logger.error(f"Failed to add model device {name}: {e}")
        msg, code = client_safe_error(e)
        error: dict[str, Any] = {"status": "error", "message": msg, "error_code": code}
        # FMG can fail a blueprint step after the device record is written
        # (seen live: -1 "Internal error", device present). Say so, or the
        # retry fails with "Serial number already in use" -- but only for a
        # device this call can be shown to have created.
        if add_attempted and not isinstance(e, ValidationError):
            created = await _created_by_this_call(
                _get_client(), adom, name, serial_number, absent_before
            )
            if created:
                error["partially_created"] = True
                error["message"] = (
                    f"{msg}; FortiManager nevertheless created model device {name} -- check "
                    "what the blueprint applied, or delete it before retrying"
                )
            elif created is None:
                error["device_present"] = True
                error["message"] = msg + _UNCONFIRMED_DEVICE_NOTE.format(name=name)
        return error


_UNCONFIRMED_DEVICE_NOTE = (
    "; a device named {name} is in FortiManager, but this call cannot show it "
    "created it (its serial differs, or whether it existed before is unknown) -- "
    "check it before changing anything"
)


def _firmware_blueprint_refusal(name: str, subject: str) -> dict[str, Any]:
    logger.warning(f"Model device {name} blocked: firmware blueprint without confirm=True")
    return {
        "status": "error",
        "message": f"{subject} a firmware version (firmware template or prefer-img-ver): "
        "FortiManager can install it on the FortiGate when it registers, which reboots "
        "it. Pass confirm=True to proceed, or set FMG_FIRMWARE_SAFETY=disabled to "
        "remove this gate.",
        "error_code": "confirmation_required",
    }


#: fmg/variable ``type`` values whose content must not be echoed back.
_SECRET_VARIABLE_TYPES = frozenset({1, "1", "password"})


def _summarize_metadata_variable(raw: dict[str, Any]) -> dict[str, Any]:
    """Flatten one fmg/variable record; redact password-type values."""
    secret = raw.get("type") in _SECRET_VARIABLE_TYPES
    mappings = []
    for entry in raw.get("dynamic_mapping") or []:
        if not isinstance(entry, dict):
            continue
        for scope in entry.get("_scope") or []:
            if isinstance(scope, dict) and scope.get("name"):
                mappings.append(
                    {
                        "device": scope["name"],
                        "vdom": scope.get("vdom"),
                        "value": MASK_VALUE if secret else entry.get("value"),
                    }
                )
    default = raw.get("value")
    return {
        "name": raw.get("name"),
        "type": "password" if secret else raw.get("type"),
        "description": raw.get("description") or None,
        "default": MASK_VALUE if secret and default else default,
        "mappings": mappings,
    }


def _device_variable_values(
    variables: list[dict[str, Any]], device: str
) -> dict[str, dict[str, Any]]:
    """Value of every variable for ``device``: its own mappings when it has
    any, else the ADOM default.

    A device can hold one mapping per scope ("global" and a VDOM such as
    "root"). All of them are listed in ``scopes``; ``value`` is their common
    value, or None when they differ, since which scope a template reads is
    not documented."""
    values: dict[str, dict[str, Any]] = {}
    for var in variables:
        own = [m for m in var["mappings"] if m["device"] == device]
        if own:
            distinct = {m["value"] for m in own}
            values[var["name"]] = {
                "value": own[0]["value"] if len(distinct) == 1 else None,
                "source": "device",
                "scopes": [{"vdom": m["vdom"], "value": m["value"]} for m in own],
            }
        else:
            values[var["name"]] = {"value": var["default"], "source": "default"}
    return values


async def _load_metadata_variables(adom: str) -> list[dict[str, Any]]:
    raw = await _get_client().get_metadata_variables(adom)
    records = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
    return [_summarize_metadata_variable(r) for r in records if isinstance(r, dict)]


@mcp.tool()
async def list_metadata_variables(
    adom: str,
    device: str | None = None,
) -> dict[str, Any]:
    """List an ADOM's metadata variables and their per-device values.

    Metadata variables are what templates reference as ``$(name)``; a model
    device import (``add_model_device`` with ``meta_variables``) stores its
    values as per-device mappings. Password-type values are redacted.

    Args:
        adom: ADOM name
        device: Optional device name; when given, ``device_values`` holds
            every variable's value for that device and where it comes from
            ("device" mapping or ADOM "default"). A device mapping lists each
            of its scopes in ``scopes``; ``value`` is None when they differ.

    Returns:
        dict: status, count, variables (name, type, description, default,
        mappings[{device, vdom, value}]) and, with ``device``, device_values
    """
    try:
        adom = validate_adom(adom)
        if device is not None:
            device = validate_device_name(device)
        variables = await _load_metadata_variables(adom)
        result: dict[str, Any] = {
            "status": "success",
            "count": len(variables),
            "variables": variables,
        }
        if device is not None:
            result["device"] = device
            result["device_values"] = _device_variable_values(variables, device)
        return result
    except Exception as e:
        logger.error(f"Failed to list metadata variables in {adom}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def set_metadata_variable(
    adom: str,
    name: str,
    device: str,
    value: str,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Set a device's value for an existing metadata variable.

    A device can hold one mapping per scope, for example "global" and "root",
    and templates can read either, so a value changed in one scope alone can
    leave the other behind. Without ``vdom`` every mapping the device has is
    changed; a device without any gets a "global" mapping.

    Only FortiManager changes here. Templates use the new value at the next
    install: run preview_install(package=None) first, because a variable such
    as ``branch_id`` can move LAN addresses and BGP identities.

    Args:
        adom: ADOM name
        name: Variable name (it must already exist)
        device: Managed device name
        value: New value: one line, at most 255 characters, no newlines or
            other control characters and none of ``"``, ``\\``, ``#``,
            ``{{``, ``{%``, ``{#`` or ``$(`` (templates paste it into CLI as is)
        vdom: Only this scope (optional, e.g. "global" or "root")

    Returns:
        dict: status, variable, device, changes[{vdom, old, new}] (password
        variables redacted), or message on failure. A failure after some
        scopes were written also carries changes, for those scopes only
    """
    changes: list[dict[str, Any]] = []
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        text = _validate_meta_variables({name: value})[name]
        if vdom is not None:
            vdom = validate_adom(vdom)
        client = _get_client()

        raw = await client.get_metadata_variables(adom)
        records = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
        variable = next((v for v in records if isinstance(v, dict) and v.get("name") == name), None)
        if variable is None:
            return {
                "status": "error",
                "message": f"Metadata variable '{name}' does not exist in ADOM '{adom}'",
                "error_code": "not_found",
            }

        current = {
            scope["vdom"]: entry.get("value")
            for entry in variable.get("dynamic_mapping") or []
            if isinstance(entry, dict)
            for scope in entry.get("_scope") or []
            if isinstance(scope, dict)
            and scope.get("name") == device
            and isinstance(scope.get("vdom"), str)
        }
        scopes = [vdom] if vdom else sorted(current) or ["global"]
        for scope in scopes:
            if scope in current:
                await client.update_metadata_mapping(adom, name, device, scope, text)
            else:
                await client.add_metadata_mapping(adom, name, device, scope, text)
            secret = variable.get("type") in _SECRET_VARIABLE_TYPES
            changes.append(
                {
                    "vdom": scope,
                    "old": MASK_VALUE if secret else current.get(scope),
                    "new": MASK_VALUE if secret else text,
                }
            )
        return {
            "status": "success",
            "variable": name,
            "device": device,
            "changes": changes,
            "message": "Saved in FortiManager. Run preview_install before installing.",
        }
    except Exception as e:
        logger.error(f"Failed to set metadata variable {name} for {device}: {e}")
        msg, code = client_safe_error(e)
        error: dict[str, Any] = {"status": "error", "message": msg, "error_code": code}
        if changes:
            # Scopes written before the failing one stay written; without
            # them the caller would take the variable for untouched.
            done = ", ".join(c["vdom"] for c in changes)
            error["changes"] = changes
            error["message"] = (
                f"{msg.rstrip('.')}. The value was already saved before this failure, "
                f"so the scopes of the device can now differ, in: {done}"
            )
        return error


@mcp.tool()
async def check_device_variables(
    adom: str,
    device: str,
    expected: dict[str, MetaValue],
) -> dict[str, Any]:
    """Check a device's metadata variable values against what was imported.

    Use after ``add_model_device`` to confirm every ``meta_variables`` entry
    landed as a per-device mapping. A device can hold one mapping per scope
    ("global" and a VDOM such as "root"). A variable is reported as:
      - match: every mapping the device has holds the expected value
      - mismatch: a device mapping holds another value; one entry per
        differing scope, named in ``vdom``
      - not_mapped: no device mapping, so templates get the ADOM default
      - undefined: no such variable exists in the ADOM

    Args:
        adom: ADOM name
        device: Device name (e.g. "branch1")
        expected: Variable name -> expected value, e.g. the CSV row
            {"branch_id": "1", "hostname": "branch1"}. A number is read as
            JSON parsing leaves it: send a value whose digits matter as a
            string.

    Returns:
        dict: status, ok (all match), match / mismatch[{name, expected,
        actual, vdom}] / not_mapped / undefined lists
    """
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        wanted = _validate_meta_variables(expected)
        variables = await _load_metadata_variables(adom)
        # A device can hold one mapping per scope (see set_metadata_variable),
        # so every scope has to hold the value for it to have landed.
        values = _device_variable_values(variables, device)

        match: list[str] = []
        mismatch: list[dict[str, Any]] = []
        not_mapped: list[dict[str, Any]] = []
        undefined: list[str] = []
        for name, want in wanted.items():
            if name not in values:
                undefined.append(name)
                continue
            got = values[name]
            differing = [m for m in got.get("scopes", []) if m["value"] != want]
            if got["source"] != "device":
                not_mapped.append({"name": name, "expected": want, "default": got["value"]})
            elif not differing:
                match.append(name)
            else:
                mismatch.extend(
                    {"name": name, "expected": want, "actual": m["value"], "vdom": m["vdom"]}
                    for m in differing
                )

        return {
            "status": "success",
            "device": device,
            "ok": not (mismatch or not_mapped or undefined),
            "match": match,
            "mismatch": mismatch,
            "not_mapped": not_mapped,
            "undefined": undefined,
        }
    except Exception as e:
        logger.error(f"Failed to check metadata variables of {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def delete_device(
    adom: str,
    device: str,
    flags: list[str] | None = None,
) -> dict[str, Any]:
    """Delete a device from FortiManager.

    Removes a device registration. Does not affect the actual device
    or its configuration - only removes it from FortiManager management.

    WARNING: This operation cannot be undone.

    Args:
        adom: ADOM name where device is located
        device: Device name to delete
        flags: Additional flags like ["create_task"]

    Returns:
        dict: Delete result with keys:
            - status: "success" or "error"
            - task_id: Task ID if run as background task
            - message: Status or error message

    Example:
        >>> result = await delete_device("root", "FGT-OldBranch")
        >>> if result['status'] == 'success':
        ...     print("Device removed from FortiManager")
    """
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        client = _get_client()

        result = await client.delete_device(
            adom=adom,
            device=device,
            flags=flags,
        )

        return {
            "status": "success",
            "task_id": result.get("taskid"),
            "message": f"Device {device} deleted successfully",
        }
    except Exception as e:
        logger.error(f"Failed to delete device {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def add_devices_bulk(
    adom: str,
    devices: list[dict[str, Any]],
    flags: list[str] | None = None,
) -> dict[str, Any]:
    """Add multiple devices to FortiManager in bulk.

    Registers multiple devices at once for efficiency.

    Args:
        adom: ADOM name where devices will be added
        devices: List of device configurations. Each device dict can contain:
            - name: Device display name (required)
            - ip: Device IP address
            - sn: Serial number
            - adm_usr: Admin username
            - adm_pass: Admin password
            - desc: Description
            - platform_str: Platform type
            - os_ver: OS version
        flags: Additional flags like ["create_task"]

    Returns:
        dict: Bulk add result with keys:
            - status: "success" or "error"
            - requested_count: Number of devices in the request. NOT a
              count of devices actually added: the add runs as a task,
              so per-device results only exist once it completes.
            - task_id: Task ID if run as background task
            - message: Error message if failed

    Example:
        >>> devices = [
        ...     {"name": "FGT-Site1", "ip": "192.0.2.1", "adm_usr": "admin", "adm_pass": "pass1"},
        ...     {"name": "FGT-Site2", "ip": "192.0.2.2", "adm_usr": "admin", "adm_pass": "pass2"},
        ... ]
        >>> result = await add_devices_bulk("root", devices)
    """
    try:
        # Shape first: a dict or a str is truthy, so the emptiness check
        # below cannot see either of them (#86).
        devices = validate_device_dict_list(devices)
        if not devices:
            return {"status": "error", "message": "No devices provided"}

        adom = validate_adom(adom)

        # Validate each caller-supplied device name before building the payload
        # (parity with single-device add_device and delete_devices_bulk).
        devices = [
            {**device, "name": validate_device_name(device.get("name") or "")} for device in devices
        ]

        client = _get_client()

        result = await client.add_device_list(
            adom=adom,
            devices=devices,
            flags=flags,
        )

        # Sanitize: strip credentials from device dicts before returning
        devices_safe = [
            {k: v for k, v in d.items() if k not in DEVICE_CREDENTIAL_KEYS} for d in devices
        ]

        # The add is a TASK: its per-device results do not exist yet at
        # this point, so len() is the request size and nothing more.
        # Reporting it as "added" claimed an outcome the appliance had
        # not reached (#78 on the group tools, same class). task_id is
        # the channel that carries the real answer.
        task_id = result.get("taskid")
        return {
            "status": "success",
            "requested_count": len(devices_safe),
            "devices": devices_safe,
            "task_id": task_id,
            "message": (
                f"Submitted {len(devices_safe)} device(s) for add as task {task_id}. "
                "Poll the task for per-device results."
            ),
        }
    except Exception as e:
        logger.error(f"Failed to add devices in bulk: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def delete_devices_bulk(
    adom: str,
    devices: list[str],
    flags: list[str] | None = None,
) -> dict[str, Any]:
    """Delete multiple devices from FortiManager in bulk.

    Removes multiple device registrations at once.

    WARNING: This operation cannot be undone.

    Args:
        adom: ADOM name where devices are located
        devices: List of device names to delete
        flags: Additional flags like ["create_task"]

    Returns:
        dict: Bulk delete result with keys:
            - status: "success" or "error"
            - requested_count: Number of devices in the request. NOT a
              count of devices actually deleted: the delete runs as a
              task, so per-device results only exist once it completes.
            - task_id: Task ID if run as background task
            - message: Error message if failed

    Example:
        >>> result = await delete_devices_bulk("root", ["FGT-Old1", "FGT-Old2"])
    """
    try:
        if not devices:
            return {"status": "error", "message": "No devices provided"}

        adom = validate_adom(adom)
        devices = [validate_device_name(d) for d in coerce_device_name_list(devices)]
        client = _get_client()

        # Convert device names to the expected format
        device_list = [{"name": name} for name in devices]

        result = await client.delete_device_list(
            adom=adom,
            devices=device_list,
            flags=flags,
        )

        # Same as add_devices_bulk above: this is a task submission, not
        # a completed delete, so the only honest number is how many were
        # asked for.
        task_id = result.get("taskid")
        return {
            "status": "success",
            "requested_count": len(devices),
            "task_id": task_id,
            "message": (
                f"Submitted {len(devices)} device(s) for deletion as task {task_id}. "
                "Poll the task for per-device results."
            ),
        }
    except Exception as e:
        logger.error(f"Failed to delete devices in bulk: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def update_device(
    adom: str,
    device: str,
    description: str | None = None,
    latitude: float | None = None,
    longitude: float | None = None,
) -> dict[str, Any]:
    """Update device properties.

    Modify device metadata like description and location.

    Args:
        adom: ADOM name
        device: Device name
        description: New device description
        latitude: GPS latitude for device location
        longitude: GPS longitude for device location

    Returns:
        dict: Update result with keys:
            - status: "success" or "error"
            - message: Status or error message

    Example:
        >>> result = await update_device(
        ...     adom="root",
        ...     device="FGT-HQ",
        ...     description="Main headquarters firewall",
        ...     latitude=37.7749,
        ...     longitude=-122.4194
        ... )
    """
    try:
        adom = validate_adom(adom)
        device = validate_device_name(device)
        client = _get_client()

        data: dict[str, Any] = {}
        if description is not None:
            data["desc"] = description
        if latitude is not None:
            data["latitude"] = latitude
        if longitude is not None:
            data["longitude"] = longitude

        if not data:
            return {"status": "error", "message": "No update parameters provided"}

        await client.update_device(adom, device, data)

        return {
            "status": "success",
            "message": f"Device {device} updated successfully",
        }
    except Exception as e:
        logger.error(f"Failed to update device {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def reload_device_list(
    adom: str | None = None,
) -> dict[str, Any]:
    """Reload the device list from FortiManager database.

    Forces FortiManager to refresh its device cache. Useful after
    direct database changes or if device list appears stale.

    Args:
        adom: ADOM name (default: from DEFAULT_ADOM env var, or "root")

    Returns:
        dict: Reload result with keys:
            - status: "success" or "error"
            - message: Status or error message
    """
    adom = adom or get_default_adom()
    try:
        adom = validate_adom(adom)
        client = _get_client()
        await client.reload_device_list(adom)

        return {
            "status": "success",
            "message": f"Device list reloaded for ADOM {adom}",
        }
    except Exception as e:
        logger.error(f"Failed to reload device list: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


# =============================================================================
# Device Proxy Operations
# =============================================================================


@mcp.tool()
async def get_device_realtime_status(
    adom: str,
    device: str,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Get real-time status from a managed device.

    Queries the actual device through FortiManager proxy to get
    current system status including CPU, memory, and uptime.

    Args:
        adom: ADOM name
        device: Device name
        vdom: VDOM to read (optional). Without it the request names no VDOM
            and the device answers for one of its own choice, as with
            ``query_device_api``

    Returns:
        dict: Real-time status with keys:
            - status: "success" or "error"
            - data: Device status from FortiGate API
            - message: Error message if failed

    Example:
        >>> result = await get_device_realtime_status("root", "FGT-HQ")
        >>> print(f"Uptime: {result['data'].get('uptime')}")
    """
    try:
        adom = validate_adom(adom)
        device = validate_proxy_device_name(device)
        vdom = validate_vdom_name(vdom) if vdom else None
        client = _get_client()

        result = await client.proxy_call(
            action="get",
            resource=_in_vdom("/api/v2/monitor/system/status", vdom),
            target=[f"/adom/{adom}/device/{device}"],
        )

        # The JSON-RPC call succeeds for a device that did not answer.
        error = _proxy_error(result)
        if error:
            return {"status": "error", "message": error, "error_code": "device_proxy_error"}

        return {
            "status": "success",
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to get realtime status for {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


@mcp.tool()
async def get_device_interfaces(
    adom: str,
    device: str,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Get interface information from a managed device.

    Queries the actual device through FortiManager proxy to get
    current interface configuration and status.

    Args:
        adom: ADOM name
        device: Device name
        vdom: VDOM to read (optional). Without it the request names no VDOM
            and the device answers for one of its own choice, as with
            ``query_device_api``

    Returns:
        dict: Interface information with keys:
            - status: "success" or "error"
            - data: Interface list from FortiGate API
            - message: Error message if failed

    Example:
        >>> result = await get_device_interfaces("root", "FGT-HQ")
        >>> for iface in result['data']:
        ...     print(f"{iface['name']}: {iface.get('ip')}")
    """
    try:
        adom = validate_adom(adom)
        device = validate_proxy_device_name(device)
        vdom = validate_vdom_name(vdom) if vdom else None
        client = _get_client()

        # Without include_vlan the monitor leaves VLAN interfaces out, so a LAN
        # on a VLAN interface reads as missing.
        result = await client.proxy_call(
            action="get",
            resource=_in_vdom("/api/v2/monitor/system/interface?include_vlan=true", vdom),
            target=[f"/adom/{adom}/device/{device}"],
        )

        # The JSON-RPC call succeeds for a device that did not answer.
        error = _proxy_error(result)
        if error:
            return {"status": "error", "message": error, "error_code": "device_proxy_error"}

        return {
            "status": "success",
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to get interfaces for {device}: {e}")
        msg, code = client_safe_error(e)
        return {"status": "error", "message": msg, "error_code": code}


def _summarize_interfaces(data: Any) -> list[dict[str, Any]]:
    """Condense raw device-DB interface config objects into a compact list.

    The device DB returns either a list of interface objects or a dict wrapping
    a ``data`` list (shapes vary by FortiOS/FMG version), so both are handled.
    Defensive by design: every field is optional and off-shape values are
    tolerated. The goal is to let a caller map a queried IP/client to its
    VLAN / interface / physical port.
    """
    if isinstance(data, dict):
        # Either a wrapper ({"data": [...]}) or a single bare interface object.
        inner = data.get("data")
        items = inner if inner is not None else data
    else:
        items = data
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        return []

    summary: list[dict[str, Any]] = []
    for iface in items:
        if not isinstance(iface, dict):
            continue
        summary.append(
            {
                "name": iface.get("name"),
                "alias": iface.get("alias"),
                "vlanid": iface.get("vlanid"),
                "ip": iface.get("ip"),
                "type": iface.get("type"),
                # physical/aggregate members (e.g. VLAN parent, LAG members)
                "interface": iface.get("interface"),
                "vdom": iface.get("vdom"),
                "status": iface.get("status"),
                "role": iface.get("role"),
                "description": iface.get("description"),
            }
        )
    return summary


#: Fields FMG stores as ``format=password`` on ``system interface``, taken
#: from the bundled cdb-device swagger for 7.0 through 8.0 (the set is the
#: same in each, minus ``eap-password`` on 7.0 and ``wifi-private-key-password``
#: before 7.4). ``password`` (PPPoE), ``eap-password`` (802.1X supplicant),
#: ``pptp-password`` and ``wifi-key``/``wifi-passphrase`` sit at the top
#: level; ``password`` also appears inside ``l2tp-client-settings``, and
#: ``wifi-key``/``wifi-passphrase``/``wifi-private-key-password`` inside each
#: ``wifi-networks`` entry, which is why the strip has to recurse. These are
#: not limited to interfaces actually using PPPoE/PPTP/802.1X: a live 7.6.7
#: read of the 35 interfaces on FGT-MCP-TEST-01 returned ``password``,
#: ``eap-password`` and ``pptp-password`` with 71 ``ENC``-prefixed values
#: between them, on ordinary ports.
_INTERFACE_SECRET_FIELDS = frozenset(
    {
        "password",
        "eap-password",
        "pptp-password",
        "wifi-key",
        "wifi-passphrase",
        "wifi-private-key-password",
    }
)


@mcp.tool()
async def get_device_interface_config(
    device: str | None = None,
    vlanids: list[int] | None = None,
    name: str | None = None,
) -> dict[str, Any]:
    """Read a device's interface CONFIG objects from FortiManager's device DB.

    Unlike ``get_device_interfaces`` (which proxies the live FortiGate monitor
    API and cannot filter by VLAN), this reads the interface configuration
    FortiManager keeps in its device database and supports server-side
    filtering by VLAN id and/or exact interface name. Use it to map a queried
    IP / client to the VLAN, interface and physical port it belongs to.

    Args:
        device: Managed device name (e.g. "FGT-HQ"). Defaults to DEFAULT_DEVICE
            when omitted; required if that is not configured.
        vlanids: Optional list of VLAN ids to filter on (matches ``vlanid in``)
        name: Optional exact interface name to filter on (e.g. "port1")

    Returns:
        dict with keys:
            - device
            - interfaces: raw device-DB interface config (list or dict),
              credential fields stripped -- see _INTERFACE_SECRET_FIELDS
            - summary: condensed per-interface list (name/alias/vlanid/ip/...)
            - interface_count: number of summarized interfaces
            - error / error_code: on failure
    """
    client = get_fmg_client()
    if not client:
        return {"error": "FortiManager client not connected"}

    device = device or get_default_device()
    if not device:
        return {
            "error": "device is required (pass it, or configure DEFAULT_DEVICE)",
            "error_code": "device_required",
        }

    try:
        device = validate_device_name(device)
        if name is not None:
            name = validate_object_name(name, "interface")
        interfaces = strip_secret_fields(
            await client.get_device_interface_config(
                device=device,
                vlanids=vlanids,
                name=name,
            ),
            _INTERFACE_SECRET_FIELDS,
        )
        summary = _summarize_interfaces(interfaces)
        return {
            "device": device,
            "interfaces": interfaces,
            "summary": summary,
            "interface_count": len(summary),
        }
    except Exception as e:
        logger.error(f"Device interface-config read failed for {device}: {e}")
        msg, code = client_safe_error(e)
        return {"error": msg, "error_code": code}


def _summarize_detected_client(rec: dict[str, Any]) -> dict[str, Any]:
    """Condense a detected-device record to the 'where is it connected' fields."""
    return {
        "hostname": rec.get("hostname"),
        "ip": rec.get("ipv4_address"),
        "mac": rec.get("mac"),
        "vendor": rec.get("hardware_vendor"),
        "os": rec.get("os_name"),
        "hardware_type": rec.get("hardware_type"),
        "is_online": rec.get("is_online"),
        "detected_interface": rec.get("detected_interface"),
        "fortiap_id": rec.get("fortiap_id"),
        "fortiap_ssid": rec.get("fortiap_ssid"),
        "fortiap_name": rec.get("fortiap_name"),
        "fortiswitch_id": rec.get("fortiswitch_id"),
        "fortiswitch_serial": rec.get("fortiswitch_serial"),
        "fortiswitch_port": rec.get("fortiswitch_port_name"),
        "vlan_id": rec.get("fortiswitch_vlan_id"),
        "dhcp_lease_status": rec.get("dhcp_lease_status"),
        "total_vuln_count": rec.get("total_vuln_count"),
        "last_seen": rec.get("last_seen"),
    }


def _client_matches(
    rec: dict[str, Any], ip: str | None, mac: str | None, hostname: str | None
) -> bool:
    """True if the record satisfies every provided (non-empty) filter."""
    if ip and rec.get("ipv4_address") != ip.strip():
        return False
    if mac and str(rec.get("mac", "")).lower() != mac.strip().lower():
        return False
    if hostname and hostname.strip().lower() not in str(rec.get("hostname", "")).lower():
        return False
    return True


@mcp.tool()
async def get_device_client_location(
    adom: str | None = None,
    device: str | None = None,
    ip: str | None = None,
    mac: str | None = None,
    hostname: str | None = None,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Locate a client on a device (Asset Identity Center): which FortiAP / FortiSwitch + VLAN it is connected through.

    Proxies the device's detected-device inventory
    (``/api/v2/monitor/user/device/query``) -- the data behind the FortiManager
    "Asset Identity Center" view -- and answers "where is this client connected".
    Each match resolves to the access point / switch + port and VLAN the client
    is on, plus hostname, vendor/OS, online state, DHCP lease and vuln count.

    Filter to one client by ``ip``, ``mac`` or ``hostname`` (each provided filter
    narrows; a hostname match is case-insensitive substring). With no filter, the
    full detected-client inventory is returned (summarized).

    Args:
        adom: ADOM name (defaults to DEFAULT_ADOM / "root" when omitted)
        device: Managed device name (e.g. "FGT-HQ"). Defaults to DEFAULT_DEVICE
            when omitted; required if that is not configured.
        ip: Client IPv4 address to locate (exact match)
        mac: Client MAC address to locate (case-insensitive)
        hostname: Client hostname to locate (case-insensitive substring)
        vdom: VDOM to read (optional). Without it the request names no VDOM
            and the device answers for one of its own choice, as with
            ``query_device_api``

    Returns:
        dict with keys:
            - adom, device
            - query: the filter used (or None for full inventory)
            - match_count
            - clients: summarized detected-client records (ap/switch/port/vlan/...)
            - error / error_code: on failure
    """
    client = get_fmg_client()
    if not client:
        return {"error": "FortiManager client not connected"}

    adom = adom or get_default_adom()
    device = device or get_default_device()
    if not device:
        return {
            "error": "device is required (pass it, or configure DEFAULT_DEVICE)",
            "error_code": "device_required",
        }

    try:
        adom = validate_adom(adom)
        device = validate_proxy_device_name(device)
        vdom = validate_vdom_name(vdom) if vdom else None
        raw = await client.proxy_call(
            action="get",
            resource=_in_vdom("/api/v2/monitor/user/device/query", vdom),
            target=[f"/adom/{adom}/device/{device}"],
        )
        # The JSON-RPC call succeeds for a device that did not answer, and
        # an inventory that was never read is not "no such client".
        error = _proxy_error(raw)
        if error:
            return {"error": error, "error_code": "device_proxy_error"}
        results = _proxy_results(raw)
        records = [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []

        has_filter = bool(ip or mac or hostname)
        matched = [r for r in records if not has_filter or _client_matches(r, ip, mac, hostname)]
        return {
            "adom": adom,
            "device": device,
            "query": {"ip": ip, "mac": mac, "hostname": hostname} if has_filter else None,
            "match_count": len(matched),
            "clients": [_summarize_detected_client(r) for r in matched],
        }
    except Exception as e:
        logger.error(f"Client-location lookup failed for {device}: {e}")
        msg, code = client_safe_error(e)
        return {"error": msg, "error_code": code}
