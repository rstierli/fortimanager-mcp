"""Input validation and log sanitization utilities.

Security utilities for:
- Sanitizing sensitive data from log output
- Validating ADOM, device, policy, and object input parameters
- Path validation for file operations
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Annotated, Any, cast

from pydantic import BeforeValidator

from fortimanager_mcp.utils.config import get_settings

logger = logging.getLogger(__name__)

# =============================================================================
# Log Sanitization
# =============================================================================

# Sensitive fields that should be masked in logs
SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "pass",
    "adm_pass",
    "adm_passwd",
    "api_token",
    "apikey",
    "token",
    "session",
    "sid",
    "authorization",
    "auth",
    "secret",
    "key",
    "credential",
}

# Mask pattern for sensitive values
MASK_VALUE = "***REDACTED***"


def sanitize_for_logging(data: Any, depth: int = 0) -> Any:
    """Sanitize sensitive data from objects before logging.

    Recursively traverses dictionaries and lists to mask sensitive fields.

    Args:
        data: Data to sanitize (dict, list, or primitive)
        depth: Current recursion depth (prevents infinite recursion)

    Returns:
        Sanitized copy of the data with sensitive values masked

    Example:
        >>> params = {"user": "admin", "password": "secret123"}
        >>> sanitize_for_logging(params)
        {'user': 'admin', 'password': '***REDACTED***'}
    """
    if depth > 10:
        # Prevent infinite recursion
        return "<MAX_DEPTH>"

    if isinstance(data, dict):
        result = {}
        for key, value in data.items():
            key_lower = key.lower().replace("-", "_").replace(" ", "_")
            if any(sensitive in key_lower for sensitive in SENSITIVE_FIELDS):
                result[key] = MASK_VALUE
            else:
                result[key] = sanitize_for_logging(value, depth + 1)
        return result

    elif isinstance(data, list):
        return [sanitize_for_logging(item, depth + 1) for item in data]

    elif isinstance(data, str):
        # Check if string looks like a session ID or token (hex string > 20 chars)
        if len(data) > 20 and re.match(r"^[a-fA-F0-9]+$", data):
            return MASK_VALUE
        return data

    return data


def sanitize_json_for_logging(data: Any, indent: int | None = None) -> str:
    """Sanitize and convert data to JSON string for logging.

    Args:
        data: Data to sanitize and serialize
        indent: JSON indent level (None for compact)

    Returns:
        JSON string with sensitive values masked
    """
    sanitized = sanitize_for_logging(data)
    return json.dumps(sanitized, indent=indent, default=str)


# FortiOS CLI directives whose value is a secret (config export text is a
# flat "set <directive> <value>" line format -- SENSITIVE_FIELDS/
# sanitize_for_logging above only handle structured dict fields, which can't
# see inside this kind of multi-line text blob). Exact-name match only
# (anchored by the trailing whitespace in the pattern below), not substring,
# so e.g. "passwd-time" is never mistaken for "passwd".
#
# Cross-checked 2026-08-15 against every OTHER secret-field list already in
# this codebase (_VAP_SECRET_FIELDS, _WTP_SECRET_FIELDS, _PHASE1_SECRET_FIELDS)
# rather than derived independently -- a PR review (upstream #65 review
# comment) found sae-password/login-passwd/authpasswd missing here despite
# being declared secret in those sibling lists, plus priv-pwd (SNMP,
# sibling to auth-pwd/auth-pwd-alt) and two more confirmed against the
# FNDN 7.6.6/8.0.0 CLI references. tacacs+-secret was removed: the
# documented tacacs+ secret directives are key/secondary-key/tertiary-key
# (type "password" in the FNDN schema, confirmed against
# devobj80-161-objects.htm), not a "secret" field, so the old entry never
# matched anything real.
#
# "key" is context-dependent -- type "password" for TACACS+/NTP-auth/WEP,
# but type "string" (non-secret) for a few unrelated tables (HTTP-header
# key, multipart form-data key, FortiView filter key). This matcher has no
# notion of which "config" block a line belongs to, so it cannot
# distinguish them and redacts all of them. Deliberate: over-redacting an
# occasional non-secret "key" line is a minor readability cost; under-
# redacting a real TACACS+/NTP/WEP key is the failure this function exists
# to prevent, so it favors over-redaction when a directive name is
# ambiguous like this.
CONFIG_TEXT_SECRET_DIRECTIVES = {
    "password",
    "passwd",
    "psksecret",
    "psksecret-remote",
    "private-key",
    "ppk-secret",
    "auth-pwd",
    "auth-pwd-alt",
    "priv-pwd",
    "community",
    "passphrase",
    "secret",
    "secondary-secret",
    "tertiary-secret",
    "radius-secret",
    "key",
    "secondary-key",
    "tertiary-key",
    "authkey",
    "enckey",
    "certificate-password",
    "preshared-key",
    "sae-password",
    "login-passwd",
    "authpasswd",
    "group-authentication-secret",
    # PR #65 review (Christian, 08-18): 8 more format=password directives
    # confirmed against the bundled 8.0.0 swagger, reachable via device DB
    # config-text export (sdn-connector, api-user, user fsso, user radius,
    # router key-chain/ospf) but missing from this set.
    "secret-key",
    "client-secret",
    "api-key",
    "password2",
    "password3",
    "password4",
    "password5",
    "rsso-secret",
    "key-string",
    "logon-password",
    "sso-password",
    # Every remaining format=password leaf name in the bundled cdb-device
    # swagger for FortiGate 7.0 through 8.0. The set above was built from
    # reported leaks and covered 31 of the 123; get_device_revision on a
    # live 7.6 FortiGate still returned old-password (system admin),
    # key-passwd (system sdn-connector) and fixed-key (system csf) in
    # clear. Taken from the schema wholesale rather than added as found, so
    # the set no longer depends on which features a test device happens to
    # use. Two of these are not secret everywhere: sim1-pin/sim2-pin are
    # plain strings under extender-controller (the PIN there is
    # sim1-pin-code), and are over-redacted on the same terms as "key"
    # above. bmr-hostname and history0..history19 look odd but are typed
    # password in the schema, so they are included as typed.
    "access-token",
    "acme-eab-key-hmac",
    "alicloud-access-key-secret",
    "apcfg-auto-cert-est-http-password",
    "apcfg-auto-cert-scep-password",
    "apcfg-mesh-passwd",
    "auth-key",
    "auth-password",
    "auth-password-l1",
    "auth-password-l2",
    "auth-string",
    "authentication-key",
    "aws-api-key",
    "azure-api-key",
    "bmr-hostname",
    "captive-portal-macauth-radius-secret",
    "captive-portal-radius-secret",
    "cloud-authentication-access-key",
    "cups-api-key",
    "ddns-key",
    "ddns-password",
    "dp-secret",
    "eab-key-hmac",
    "eap-password",
    "enc-key",
    "est-http-password",
    "est-srp-password",
    "fixed-key",
    "fortipresence-secret",
    "group-password",
    "history0",
    "history1",
    "history10",
    "history11",
    "history12",
    "history13",
    "history14",
    "history15",
    "history16",
    "history17",
    "history18",
    "history19",
    "history2",
    "history3",
    "history4",
    "history5",
    "history6",
    "history7",
    "history8",
    "history9",
    "http-password",
    "inter-controller-key",
    "key-passwd",
    "keyid-password",
    "ldap-password",
    "login-password",
    "md5-key",
    "mfa-password",
    "n-mhae-key",
    "old-password",
    "openai-api-key",
    "openai-api-key-part2",
    "passwd-value",
    "passwd1",
    "passwd2",
    "passwd3",
    "pmk",
    "pptp-password",
    "private-data-encryption-key",
    "proxy-password",
    "psk",
    "rest-password",
    "sam-cwp-password",
    "sam-password",
    "sam-private-key-password",
    "scep-password",
    "server-key",
    "sim-pin",
    "sim1-pin",
    "sim1-pin-code",
    "sim2-pin",
    "sim2-pin-code",
    "ssh-hostkey-password",
    "ssh-hsk-password",
    "store-passphrase",
    "tc-api-key",
    "uploadpass",
    "vcenter-password",
    "wan-port-auth-password",
    "wifi-key",
    "wifi-passphrase",
    "wifi-private-key-password",
}

# Case-insensitive, and "-" and "_" match each other: the redactors are run
# over text that is not always FortiOS's own export (a task message, a
# preview envelope), and over-matching costs a masked value at most.
_CONFIG_TEXT_SECRET_LINE = re.compile(
    r"^(?P<prefix>\s*(?i:set)\s+(?i:"
    + "|".join(
        "".join("[-_]" if c in "-_" else re.escape(c) for c in d)
        for d in sorted(CONFIG_TEXT_SECRET_DIRECTIVES, key=len, reverse=True)
    )
    + r")\s+)(?P<rest>.*)$"
)

# Any directive whose value FortiOS wrote out as an ENC blob, whatever it is
# called. ENC is how FortiOS writes a stored secret (reversibly, under a
# fixed key unless private-data-encryption is set -- Fortinet FG-IR-19-007),
# and on the live 7.6 export that motivated this all 214 ENC values sat on
# password-typed fields. This catches a field a future FortiOS adds before
# the name list above learns it. Not a substitute for the list: a secret
# that is not ENC-encoded (a "set key" typed into a CLI script, a PEM
# private key) is only recognised by name.
_CONFIG_TEXT_ENC_LINE = re.compile(r'^(?P<prefix>\s*(?i:set)\s+\S+\s+)(?P<rest>"?ENC\s.*)$')


def _has_unescaped_quote(text: str) -> bool:
    """True if text contains a double quote that is not backslash-escaped.

    ``'"' in text`` closed a quoted span on the first quote it saw,
    including an escaped one, so a value containing ``\\"`` ended its span
    early and everything after it leaked past the redactor (upstream #71).
    Measured before fixing: a PEM whose second line was ``body \\" still
    secret`` left the remaining body and the END line in clear.

    Tracks the escape state character by character rather than using a
    lookbehind, so ``\\\\"`` (an escaped backslash followed by a real
    closing quote) still closes the span.
    """
    escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            return True
    return False


# An SNMP community's ``name`` is the community string itself, so under
# ``config system snmp community`` (and the switch and wireless controllers'
# ``config snmp-community`` / ``config community``) ``set name`` is a secret
# though the directive is not one anywhere else.
_CONFIG_BLOCK_LINE = re.compile(r"^\s*config\s+(?P<path>.+?)\s*$", re.I)
_CONFIG_END_LINE = re.compile(r"^\s*end\s*$", re.I)
_CONFIG_TEXT_NAME_LINE = re.compile(r"^(?P<prefix>\s*set\s+name\s+)(?P<rest>.*)$", re.I)


def is_snmp_community_block(path: str) -> bool:
    """Whether a ``config <path>`` line opens an SNMP community table.

    Any path naming "community" counts, quoted or followed by a ``#``
    comment: an over-masked ``set name`` costs less than a community string
    left in clear because its table was spelled in a way a list missed.
    """
    return "community" in path.split("#", 1)[0].lower()


def redact_config_text_secrets(text: str) -> str:
    """Mask secret-bearing directive values in raw FortiOS CLI config text.

    Device DB revision content (get_device_revision, diff_device_revision)
    is a multi-line CLI config export, not a structured dict -- the
    dict-key-driven sanitize_for_logging above cannot see inside it.
    Replaces the value portion of each matching "set <directive> ..." line
    with MASK_VALUE, keeping the directive name visible so it's still clear
    what was masked and where. A line matches if its directive is in
    CONFIG_TEXT_SECRET_DIRECTIVES or its value is an ENC blob.

    Line-scoped, not a single MULTILINE regex: a quoted value (e.g.
    ``set private-key "-----BEGIN ... KEY-----``) can legitimately span
    many lines before its closing quote -- a per-line pattern only ever
    caught the first one, leaking the PEM body and END line raw (a PR
    review, upstream #65, live-reproduced this against a real multi-line
    private-key export). When a matched line opens a quote that does not
    close on the same line, every line up to and including the one that
    closes it is dropped rather than partially kept -- those lines carry
    only secret content, nothing a reader needs.
    """
    # A lone CR or a Unicode line separator ends a line too (FortiOS reads a
    # bare CR as one); CRLF stays as it is.
    lines = re.sub(r"\r(?!\n)|[\u2028\u2029]", "\n", text).split("\n")
    out: list[str] = []
    # Open config blocks (True for a community table) and how many of those
    # are community tables: a counter, not a scan of the stack per line.
    blocks: list[bool] = []
    communities = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        block = _CONFIG_BLOCK_LINE.match(line)
        if block:
            blocks.append(is_snmp_community_block(block.group("path")))
            communities += blocks[-1]
        elif _CONFIG_END_LINE.match(line) and blocks:
            communities -= blocks.pop()
        match = _CONFIG_TEXT_SECRET_LINE.match(line) or _CONFIG_TEXT_ENC_LINE.match(line)
        if not match and communities:
            match = _CONFIG_TEXT_NAME_LINE.match(line)
        if not match:
            out.append(line)
            i += 1
            continue

        out.append(match.group("prefix") + MASK_VALUE)
        rest = match.group("rest")
        i += 1
        if rest.startswith('"') and not _has_unescaped_quote(rest[1:]):
            # Unterminated quote: consume continuation lines until the one
            # that closes it (or end of text, if the export was truncated --
            # safer to over-redact than to guess a close that isn't there).
            while i < len(lines) and not _has_unescaped_quote(lines[i]):
                i += 1
            if i < len(lines):
                i += 1  # also drop the closing line itself
    return "\n".join(out)


# =============================================================================
# Validation Patterns
# =============================================================================

# Every pattern below ends in ``\Z``, not ``$``: ``$`` also matches just
# before a trailing newline, so ``ADOM_PATTERN.match("root\n")`` passed. The
# constants are imported and used with ``.match`` elsewhere, so the anchor
# has to hold there too; this module uses fullmatch on top of it.

# ADOM name pattern: alphanumeric, underscore, hyphen, 1-64 chars
ADOM_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z")
#: A FortiOS VDOM name: the ADOM characters, at most 31 (see validate_vdom_name).
VDOM_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,31}\Z")

# Device name pattern: alphanumeric, underscore, hyphen, dot, 1-64 chars
DEVICE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,64}\Z")

# A device name with an optional ``[vdom]`` suffix, matched as one shape.
# Splitting on the first ``[`` and checking the halves let a second bracket
# through: ``dev[root[/../../group/All_FortiGate`` passed both halves.
DEVICE_WITH_VDOM_PATTERN = re.compile(r"^([a-zA-Z0-9_.-]{1,64})(?:\[([a-zA-Z0-9_-]{1,64})\])?\Z")

# Device serial number pattern: starts with device type prefix, alphanumeric.
#
# The prefix set is an allowlist, so a product line missing from it is
# refused rather than passed through, and the message does not explain
# why: it says the serial needs a device-type prefix, which it has.
#
# ``PU`` and ``PS`` are the FortiAP-U and FortiAP-S series, which do not
# use the ``FP`` of the mainline FortiAP models. Adding a product line
# here is the fix whenever one turns up; the alternative, relaxing the
# prefix to two arbitrary letters, would drop the check to a length test.
DEVICE_SERIAL_PATTERN = re.compile(r"^(FG|FM|FW|FA|FS|FD|FP|FC|FV|PU|PS)[A-Z0-9]{10,20}\Z")

# Object name pattern: alphanumeric, underscore, hyphen, dot, space, parens,
# colon; 1-79 chars. FortiManager object names allow parentheses (e.g. cloned
# "addr (1)") and colons; path/injection chars (/ \ ; quotes) stay blocked.
OBJECT_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.:() -]{1,79}\Z")

# Package name pattern: one or more path segments, 1-35 chars each.
# FortiManager addresses a policy package nested in a folder by its full
# folder path (e.g. "Corporate/Branch Policy"), so "/" is allowed as a
# segment separator up to 10 levels deep. FortiManager package/folder names
# routinely contain spaces, so each segment may use alphanumeric, underscore,
# hyphen, or interior spaces and dots ("Branch Policy - 7.6.8") -- but must
# start and end with neither, so a lone/leading/trailing space can't create
# an ambiguous segment, and no segment can be "." or "..". "//" and
# leading/trailing slashes are rejected.
_PACKAGE_SEGMENT = r"[a-zA-Z0-9_-](?:[a-zA-Z0-9_. -]{0,33}[a-zA-Z0-9_-])?"
PACKAGE_NAME_PATTERN = re.compile(rf"^{_PACKAGE_SEGMENT}(?:/{_PACKAGE_SEGMENT}){{0,9}}\Z")

# Policy name pattern: alphanumeric, underscore, hyphen, dot, space, parens,
# colon; 1-35 chars. Path/injection chars (/ \ ; quotes) stay blocked.
POLICY_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.:() -]{1,35}\Z")

# Interface name pattern: alphanumeric, underscore, hyphen, 1-35 chars
INTERFACE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,35}\Z")

# FQDN pattern: valid domain name format. A label other than the last may
# hold an underscore, which DNS allows, and start with one
# (host_1.example.com, _sip._tcp.example.com). Every label ends with a
# letter or digit, so one of underscores and hyphens alone is refused. The
# last label is letters only, or a punycode label (example.xn--p1ai), which
# validate_fqdn also decodes.
_FQDN_LABEL = r"(?:[a-zA-Z0-9]|[a-zA-Z0-9_][a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])"
FQDN_PATTERN = re.compile(
    rf"^(?:{_FQDN_LABEL}\.)+"
    r"(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,57}[a-zA-Z0-9])?)\Z"
)

# IPv4 address pattern
IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\Z"
)

# IPv4 CIDR pattern
IPV4_CIDR_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:[0-9]|[1-2][0-9]|3[0-2])\Z"
)

# Port range pattern: single port, port range, or space-separated ports.
# ASCII, because ``\d`` alone also matches other scripts' digits, which
# int() then reads as numbers.
PORT_RANGE_PATTERN = re.compile(r"^(\d{1,5}(-\d{1,5})?(\s+\d{1,5}(-\d{1,5})?)*)\Z", re.ASCII)

# =============================================================================
# Valid Values
# =============================================================================

# Valid policy actions
VALID_POLICY_ACTIONS = {"accept", "deny", "ipsec", "ssl-vpn"}

# Valid log traffic modes
VALID_LOG_TRAFFIC_MODES = {"all", "utm", "disable"}

# Valid policy statuses
VALID_POLICY_STATUSES = {"enable", "disable"}

# Valid NGFW modes
VALID_NGFW_MODES = {"profile-based", "policy-based"}

# Valid address types
VALID_ADDRESS_TYPES = {"ipmask", "fqdn", "iprange", "wildcard", "geography", "mac"}

# Valid service protocols
VALID_SERVICE_PROTOCOLS = {"TCP/UDP/SCTP", "ICMP", "ICMP6", "IP", "ALL"}

# Valid move positions
VALID_MOVE_POSITIONS = {"before", "after"}


# =============================================================================
# Validation Error
# =============================================================================


class ValidationError(ValueError):
    """Raised when input validation fails."""

    pass


# =============================================================================
# Input Validation Functions
# =============================================================================


def validate_adom(adom: str) -> str:
    """Validate ADOM name format.

    Args:
        adom: ADOM name to validate

    Returns:
        Validated ADOM name (stripped)

    Raises:
        ValidationError: If ADOM name is invalid
    """
    if not adom:
        raise ValidationError("ADOM name cannot be empty")

    adom = adom.strip()

    if not ADOM_PATTERN.fullmatch(adom):
        raise ValidationError(
            f"Invalid ADOM name '{adom}'. "
            "Must be 1-64 characters, alphanumeric, underscore, or hyphen only."
        )

    return adom


def validate_device_name(device: str) -> str:
    """Validate device name format.

    Args:
        device: Device name to validate

    Returns:
        Validated device name (stripped)

    Raises:
        ValidationError: If device name is invalid
    """
    if not device:
        raise ValidationError("Device name cannot be empty")

    device = device.strip()
    _reject_traversal_segment(device, "device name")

    # One match for the whole value, VDOM suffix ("device[vdom]") included,
    # so nothing after the closing bracket goes unchecked.
    match = DEVICE_WITH_VDOM_PATTERN.fullmatch(device)
    if not match:
        if "[" in device:
            raise ValidationError(
                f"Invalid device name '{device}'. A VDOM suffix must be exactly "
                "'name[vdom]', the VDOM alphanumeric, underscore or hyphen."
            )
        raise ValidationError(
            f"Invalid device name '{device}'. "
            "Must be 1-64 characters, alphanumeric, underscore, hyphen, or dot."
        )
    _reject_traversal_segment(match.group(1), "device name")

    return device


def validate_proxy_device_name(device: str, vdom_argument: str = "vdom") -> str:
    """Validate a device name that becomes a ``/sys/proxy/json`` target.

    As validate_device_name, without the ``[vdom]`` suffix. A proxy target
    names a device or a group only: ``name[root]`` selects no VDOM, and
    FortiManager 8.0.2 answered it with -11 "No permission for the resource"
    (measured by the maintainer on #142). The VDOM goes into the proxied
    resource as ``?vdom=``, which every proxy tool sends from its ``vdom``.
    ``vdom_argument`` names the tool argument the refusal points at.
    """
    if isinstance(device, str) and "[" in device:
        raise ValidationError(
            f"Invalid device name '{device.strip()}' for a read through the device "
            f"proxy: name the device alone and pass the VDOM as {vdom_argument}."
        )
    return validate_device_name(device)


def validate_vdom_name(vdom: str) -> str:
    """Validate a VDOM name: 1-31 letters, digits, ``_`` or ``-``.

    FortiOS caps a VDOM name at 31 characters (11 without
    ``long-vdom-name``; FortiOS 7.6.4 CLI reference, ``config system
    vdom``). The FortiManager schemas give no limit. The characters are the
    ADOM name rule this module already applies to a VDOM name in the
    install scopes and in the ``name[vdom]`` suffix. validate_object_name,
    used for ``vdom`` elsewhere, also lets dots, colons, parentheses and
    spaces through, and up to 79 characters (#142 review).
    """
    if not vdom or not vdom.strip():
        raise ValidationError("VDOM name cannot be empty")
    vdom = vdom.strip()
    if not VDOM_PATTERN.fullmatch(vdom):
        raise ValidationError(
            f"Invalid VDOM name '{vdom}'. "
            "Must be 1-31 characters, alphanumeric, underscore, or hyphen only."
        )
    return vdom


def validate_device_dict_list(devices: Any) -> list[dict[str, Any]]:
    """Check a bulk device-ADD argument really is a list of dicts.

    The sibling bulk tools take a list of NAMES and got
    coerce_device_name_list in upstream #71. This one takes a list of
    device dicts, so it could not share that helper and ended up with no
    check at all (upstream #86).

    ``if not devices`` catches neither wrong shape: a dict is truthy and
    iterates its KEYS, a string is truthy and iterates its CHARACTERS.
    Both then reach ``{**device, ...}`` and raise a TypeError the generic
    handler reports as an internal error, which tells the caller nothing
    about what they got wrong.

    Refused rather than coerced, unlike the name-list helper: a bare name
    has one unambiguous reading as a one-element list, but a device dict
    needs at least a name and there is nothing to infer the rest from.
    """
    if isinstance(devices, dict | str) or not isinstance(devices, list):
        raise ValidationError(
            f"devices must be a list of device dicts, not {type(devices).__name__}"
        )
    for index, device in enumerate(devices):
        if not isinstance(device, dict):
            raise ValidationError(
                f"devices[{index}] must be a device dict, not {type(device).__name__}"
            )
    return cast(list[dict[str, Any]], devices)


def validate_install_scope(devices: Any) -> list[dict[str, str]]:
    """Check an install/preview scope: a non-empty list of {"name", "vdom"} dicts.

    The bulk template assignments send the same shape as their scope member
    and use it too (#139).

    An empty scope is refused rather than sent: the preview staging call
    accepts it and spawns a task that has nothing to stage.
    """
    devices = validate_device_dict_list(devices)
    if not devices:
        raise ValidationError("devices must name at least one target device")
    out: list[dict[str, str]] = []
    for index, device in enumerate(devices):
        if not isinstance(device.get("name"), str):
            raise ValidationError(f"devices[{index}] needs a 'name'")
        # Refused, as validate_install_on does: any other key would reach
        # FortiManager as part of the scope without being part of what the
        # preview gate compares.
        extra = set(device) - {"name", "vdom"}
        if extra:
            raise ValidationError(f"devices[{index}] has unknown keys {sorted(extra, key=str)}")
        # A new dict with the validated (stripped) values: what was checked
        # is what is sent.
        entry = {"name": validate_device_name(device["name"])}
        # validate_device_name takes "name[vdom]". In a scope entry the VDOM
        # goes in "vdom": with both, one entry named two VDOMs.
        if "[" in entry["name"]:
            raise ValidationError(
                f"devices[{index}] name '{entry['name']}' carries a [vdom] suffix. "
                "Pass the device name alone and the VDOM as 'vdom'."
            )
        if "vdom" in device:
            vdom = device["vdom"]
            if isinstance(vdom, str):
                vdom = vdom.strip()
            if not isinstance(vdom, str) or not ADOM_PATTERN.fullmatch(vdom):
                raise ValidationError(f"devices[{index}] has an invalid vdom {vdom!r}")
            entry["vdom"] = vdom
        out.append(entry)
    return out


def validate_install_on(targets: Any) -> list[dict[str, str]]:
    """Check a policy's install-on targets, as FMG stores them in ``scope member``.

    Each entry is a device, ``{"name": "branch1", "vdom": "root"}``, or a
    device group, ``{"name": "emea_spokes"}`` (no vdom). An empty list is
    valid: it clears the targets, so the policy installs on every device
    the package is installed to.
    """
    if isinstance(targets, dict | str) or not isinstance(targets, list):
        raise ValidationError(
            "install_on must be a list of {'name', 'vdom'} devices or {'name'} groups, "
            f"not {type(targets).__name__}"
        )
    out: list[dict[str, str]] = []
    for index, target in enumerate(targets):
        if not isinstance(target, dict) or not isinstance(target.get("name"), str):
            raise ValidationError(f"install_on[{index}] must be a dict with a 'name'")
        extra = set(target) - {"name", "vdom"}
        if extra:
            raise ValidationError(f"install_on[{index}] has unknown keys {sorted(extra)}")
        if "vdom" in target:
            vdom = target["vdom"]
            if not isinstance(vdom, str) or not ADOM_PATTERN.fullmatch(vdom):
                raise ValidationError(f"install_on[{index}] has an invalid vdom {vdom!r}")
            out.append({"name": validate_device_name(target["name"]), "vdom": vdom})
        else:
            out.append({"name": validate_object_name(target["name"], "device group")})
    return out


def obj_base(adom: str) -> str:
    """The object-database path segment for an ADOM, Global included.

    The Global ADOM is not addressed as an ADOM named "global": it has its
    own branch of the tree. Live-verified against a lab FortiManager --
    ``/pm/config/global/obj/firewall/address`` returns objects, while
    ``/pm/config/adom/global/obj/firewall/address`` is refused with
    "Invalid url".

    Shared rather than reimplemented: object_usage_tools had this branch,
    security_profile_tools hardcoded ``adom/{adom}`` and so could never
    reach Global on any of its twenty call sites (upstream #82). A second
    private copy of this rule is how the first one stayed unnoticed.
    """
    return "global" if adom.lower() == "global" else f"adom/{adom}"


def substring_filter(field: str, term: str) -> list[Any]:
    """A case-insensitive "field contains term" filter for a scalar string field.

    Substring matching is ``like`` with ``%`` wildcards. The ``contain``
    spelling is accepted by FortiManager 7.6.7 but compares a scalar string
    field whole, so ``["name", "contain", "Veeam"]`` matches only an object
    named exactly ``Veeam`` and returns nothing for ``Veeam Ports``. Measured
    live on 7.6.7: ``contain`` returned 0 service groups for "Veeam", 0
    address groups for "RAS-VPN" and only ``HTTP`` for "HTTP", where ``like``
    returned 10, 3 and 5. ``like`` also ignores case.

    Inside ``like``, ``%`` and ``_`` are wildcards and a backslash escapes
    them (live: ``%TCP_8%`` also matched ``TCP-892``, ``%TCP\\_8%`` did not),
    so all three are escaped and the term is matched literally.

    Not for multi-value fields such as a policy's ``srcaddr``: there
    ``contain`` is list membership, which is a different question.
    """
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return [field, "like", f"%{escaped}%"]


def and_filters(conditions: list[list[Any]]) -> list[Any] | None:
    """Join filter conditions so that a row must match all of them.

    A bare list of conditions is an OR, not an AND. Measured live on
    FortiManager 7.6.7: ``[["name", "like", "%oob%"], ["type", "==", "fqdn"]]``
    returned all 482 FQDN addresses plus the name matches, and
    ``[["os_ver", "==", 7], ["mr", "==", 6]]`` returned a 7.4 fleet. The
    compound form ``[c1, "&&", c2]`` (already used by the client's
    ``get_device_interface_config``) returns the intersection.

    Returns None for no conditions, so the result can go straight into an
    optional ``filter`` argument.
    """
    if not conditions:
        return None
    joined: list[Any] = [conditions[0]]
    for condition in conditions[1:]:
        joined.extend(["&&", condition])
    return joined


def coerce_device_name_list(devices: list[str] | str) -> list[str]:
    """Coerce a devices argument to a list before it is iterated.

    A bare string was iterated character by character, so devices="FGT-01"
    became six single-character device names -- each of which passes the
    device-name pattern, so nothing downstream noticed and six bogus
    members were sent to FortiManager (upstream #71). Full mode has the
    list annotation; dynamic mode passes ``parameters`` as
    ``dict[str, Any]``, which nothing enforces against it.

    Tolerated rather than refused, matching how check_policy_permissiveness
    already treats a scalar where it documents a list: the caller's intent
    is unambiguous, and an argument that decides what gets written should
    not be foolable by the "wrong" shape.

    Shared by every bulk-device tool rather than reimplemented per module
    -- a second independent copy of this coercion is exactly how the
    original bug (device_group_tools.py) stayed unfixed in dvm_tools.py
    and script_tools.py after the first fix.

    Rejects a dict explicitly rather than falling through to ``list()``:
    ``list({"devices": [...]})`` returns the dict's *keys*, not its
    values, so a caller nesting the argument one level too deep (e.g.
    ``{"devices": {"devices": [...]}}`` via the dynamic dispatcher, which
    enforces no nested shape) would silently add/remove a single bogus
    device literally named "devices" with a success response, dropping
    every intended device without an error.
    """
    if isinstance(devices, str):
        return [devices]
    if isinstance(devices, dict):
        raise ValidationError(
            "devices must be a list of device names or a single device name "
            f"string, not a dict ({devices!r})"
        )
    return list(devices)


def validate_device_serial(serial: str) -> str:
    """Validate device serial number format.

    Args:
        serial: Serial number to validate

    Returns:
        Validated serial number (uppercase, stripped)

    Raises:
        ValidationError: If serial number is invalid
    """
    if not serial:
        raise ValidationError("Serial number cannot be empty")

    serial = serial.strip().upper()

    if not DEVICE_SERIAL_PATTERN.fullmatch(serial):
        raise ValidationError(
            f"Invalid serial number '{serial}'. "
            "Must start with device type prefix (FG, FM, etc.) "
            "followed by 10-20 alphanumeric characters."
        )

    return serial


def validate_package_name(name: str) -> str:
    """Validate policy package name format.

    Accepts folder-qualified names (e.g. "Corporate/Branch Policy") for
    packages nested inside a policy package folder. Spaces and dots are
    allowed within a segment (FortiManager package/folder names commonly
    contain them) but not at the start/end of a segment.

    Args:
        name: Package name to validate

    Returns:
        Validated package name (stripped)

    Raises:
        ValidationError: If package name is invalid
    """
    if not name:
        raise ValidationError("Package name cannot be empty")

    name = name.strip()

    if not PACKAGE_NAME_PATTERN.fullmatch(name):
        raise ValidationError(
            f"Invalid package name '{name}'. "
            "Must be 1-35 characters per segment: alphanumeric, underscore, "
            "hyphen, or spaces and dots (not at the start/end of a segment). "
            "Folder-nested packages may use '/' to separate up to 10 path "
            "segments (e.g. 'Corporate/Branch Policy')."
        )

    return name


def validate_policy_name(name: str) -> str:
    """Validate firewall policy name format.

    Args:
        name: Policy name to validate

    Returns:
        Validated policy name (stripped)

    Raises:
        ValidationError: If policy name is invalid
    """
    if not name:
        raise ValidationError("Policy name cannot be empty")

    name = name.strip()

    if not POLICY_NAME_PATTERN.fullmatch(name):
        raise ValidationError(
            f"Invalid policy name '{name}'. "
            "Must be 1-35 characters, alphanumeric, underscore, hyphen, dot, or space."
        )

    return name


#: Path segments that mean "this directory" and "the parent directory".
#: Both match the name patterns below (dots are legal in device and object
#: names), and both end up as the last segment of a URL template, so a name
#: of ".." walks the caller one level up the API tree instead of addressing
#: an object. No real FortiManager object is named "." or ".." (upstream
#: #71). Only the exact segments are refused -- a dot anywhere else in a
#: name is legitimate and stays allowed.
_TRAVERSAL_SEGMENTS = frozenset({".", ".."})


def _reject_traversal_segment(value: str, label: str) -> None:
    """Refuse a name that is only dots, before it reaches a URL template."""
    if value in _TRAVERSAL_SEGMENTS:
        raise ValidationError(
            f"Invalid {label} '{value}': a name of '.' or '..' is a path segment, not a name."
        )


def validate_object_name(name: str, object_type: str = "object") -> str:
    """Validate firewall object name format.

    Args:
        name: Object name to validate
        object_type: Type of object for error messages (e.g., "address", "service")

    Returns:
        Validated object name (stripped)

    Raises:
        ValidationError: If object name is invalid
    """
    if not name:
        raise ValidationError(f"{object_type.capitalize()} name cannot be empty")

    name = name.strip()
    _reject_traversal_segment(name, f"{object_type} name")

    if not OBJECT_NAME_PATTERN.fullmatch(name):
        raise ValidationError(
            f"Invalid {object_type} name '{name}'. "
            "Must be 1-79 characters, alphanumeric, underscore, hyphen, dot, or space."
        )

    return name


def validate_interface_name(name: str) -> str:
    """Validate interface name format.

    Args:
        name: Interface name to validate

    Returns:
        Validated interface name (stripped)

    Raises:
        ValidationError: If interface name is invalid
    """
    if not name:
        raise ValidationError("Interface name cannot be empty")

    name = name.strip()

    if not INTERFACE_NAME_PATTERN.fullmatch(name):
        raise ValidationError(
            f"Invalid interface name '{name}'. "
            "Must be 1-35 characters, alphanumeric, underscore, or hyphen."
        )

    return name


def validate_ipv4_address(ip: str) -> str:
    """Validate IPv4 address format.

    Args:
        ip: IPv4 address to validate

    Returns:
        Validated IPv4 address (stripped)

    Raises:
        ValidationError: If IPv4 address is invalid
    """
    if not ip:
        raise ValidationError("IP address cannot be empty")

    ip = ip.strip()

    if not IPV4_PATTERN.fullmatch(ip):
        raise ValidationError(f"Invalid IPv4 address '{ip}'")

    return ip


def validate_ipv4_subnet(subnet: str) -> str:
    """Validate IPv4 subnet format (CIDR notation).

    Args:
        subnet: Subnet in CIDR notation (e.g., "10.0.0.0/24")

    Returns:
        Validated subnet (stripped)

    Raises:
        ValidationError: If subnet is invalid
    """
    if not subnet:
        raise ValidationError("Subnet cannot be empty")

    subnet = subnet.strip()

    # Allow space-separated format (IP netmask)
    if " " in subnet:
        parts = subnet.split()
        if len(parts) != 2:
            raise ValidationError(f"Invalid subnet format '{subnet}'")
        if not IPV4_PATTERN.fullmatch(parts[0]) or not IPV4_PATTERN.fullmatch(parts[1]):
            raise ValidationError(f"Invalid subnet '{subnet}'")
        return subnet

    # Check CIDR format
    if not IPV4_CIDR_PATTERN.fullmatch(subnet):
        raise ValidationError(
            f"Invalid subnet '{subnet}'. "
            "Use CIDR format (e.g., '10.0.0.0/24') or 'IP netmask' format."
        )

    return subnet


def validate_fqdn(fqdn: str) -> str:
    """Validate FQDN format.

    Args:
        fqdn: Fully qualified domain name to validate

    Returns:
        Validated FQDN (lowercase, stripped)

    Raises:
        ValidationError: If FQDN is invalid
    """
    if not fqdn:
        raise ValidationError("FQDN cannot be empty")

    fqdn = fqdn.strip().lower()

    if not FQDN_PATTERN.fullmatch(fqdn):
        raise ValidationError(f"Invalid FQDN '{fqdn}'")
    # The pattern checks the form of a punycode label, not that it decodes.
    last = fqdn.rsplit(".", 1)[1]
    if last.startswith("xn--"):
        try:
            last.encode("ascii").decode("idna")
        except UnicodeError:
            raise ValidationError(f"Invalid FQDN '{fqdn}'") from None

    return fqdn


def validate_port_range(port_range: str) -> str:
    """Validate port range format.

    Args:
        port_range: Port range (e.g., "80", "8080-8090", "80 443 8080")

    Returns:
        Validated port range (stripped)

    Raises:
        ValidationError: If port range is invalid
    """
    if not port_range:
        raise ValidationError("Port range cannot be empty")

    port_range = port_range.strip()

    if not PORT_RANGE_PATTERN.fullmatch(port_range):
        raise ValidationError(
            f"Invalid port range '{port_range}'. "
            "Use formats like '80', '8080-8090', or '80 443 8080'."
        )

    # Validate individual port values (1-65535)
    for part in port_range.split():
        if "-" in part:
            start, end = part.split("-")
            if not (1 <= int(start) <= 65535) or not (1 <= int(end) <= 65535):
                raise ValidationError("Port values must be between 1 and 65535")
            if int(start) > int(end):
                raise ValidationError("Start port must be less than end port")
        else:
            if not (1 <= int(part) <= 65535):
                raise ValidationError("Port value must be between 1 and 65535")

    return port_range


def validate_policy_action(action: str) -> str:
    """Validate policy action.

    Args:
        action: Policy action to validate

    Returns:
        Validated action (lowercase)

    Raises:
        ValidationError: If action is invalid
    """
    if not action:
        raise ValidationError("Policy action cannot be empty")

    action = action.strip().lower()

    if action not in VALID_POLICY_ACTIONS:
        raise ValidationError(
            f"Invalid policy action '{action}'. "
            f"Valid actions: {', '.join(sorted(VALID_POLICY_ACTIONS))}"
        )

    return action


def validate_log_traffic_mode(mode: str) -> str:
    """Validate log traffic mode.

    Args:
        mode: Log traffic mode to validate

    Returns:
        Validated mode (lowercase)

    Raises:
        ValidationError: If mode is invalid
    """
    if not mode:
        raise ValidationError("Log traffic mode cannot be empty")

    mode = mode.strip().lower()

    if mode not in VALID_LOG_TRAFFIC_MODES:
        raise ValidationError(
            f"Invalid log traffic mode '{mode}'. "
            f"Valid modes: {', '.join(sorted(VALID_LOG_TRAFFIC_MODES))}"
        )

    return mode


def validate_status(status: str) -> str:
    """Validate enable/disable status.

    Args:
        status: Status to validate

    Returns:
        Validated status (lowercase)

    Raises:
        ValidationError: If status is invalid
    """
    if not status:
        raise ValidationError("Status cannot be empty")

    status = status.strip().lower()

    if status not in VALID_POLICY_STATUSES:
        raise ValidationError(
            f"Invalid status '{status}'. Valid values: {', '.join(sorted(VALID_POLICY_STATUSES))}"
        )

    return status


def validate_ngfw_mode(mode: str) -> str:
    """Validate NGFW mode.

    Args:
        mode: NGFW mode to validate

    Returns:
        Validated mode (lowercase with hyphen)

    Raises:
        ValidationError: If mode is invalid
    """
    if not mode:
        raise ValidationError("NGFW mode cannot be empty")

    mode = mode.strip().lower()

    if mode not in VALID_NGFW_MODES:
        raise ValidationError(
            f"Invalid NGFW mode '{mode}'. Valid modes: {', '.join(sorted(VALID_NGFW_MODES))}"
        )

    return mode


def validate_address_type(addr_type: str) -> str:
    """Validate address object type.

    Args:
        addr_type: Address type to validate

    Returns:
        Validated type (lowercase)

    Raises:
        ValidationError: If type is invalid
    """
    if not addr_type:
        raise ValidationError("Address type cannot be empty")

    addr_type = addr_type.strip().lower()

    if addr_type not in VALID_ADDRESS_TYPES:
        raise ValidationError(
            f"Invalid address type '{addr_type}'. "
            f"Valid types: {', '.join(sorted(VALID_ADDRESS_TYPES))}"
        )

    return addr_type


def validate_move_position(position: str) -> str:
    """Validate policy move position.

    Args:
        position: Move position to validate

    Returns:
        Validated position (lowercase)

    Raises:
        ValidationError: If position is invalid
    """
    if not position:
        raise ValidationError("Move position cannot be empty")

    position = position.strip().lower()

    if position not in VALID_MOVE_POSITIONS:
        raise ValidationError(
            f"Invalid move position '{position}'. "
            f"Valid positions: {', '.join(sorted(VALID_MOVE_POSITIONS))}"
        )

    return position


def _refuse_bool(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("must be an integer, not a boolean")
    return value


#: An integer that selects an object by number (policy, task, revision...).
#: Both MCP routes validate tool arguments with pydantic in lax mode, which
#: turns JSON ``true`` into ``1`` before the tool runs, so a tool's own bool
#: check never sees it and ``delete_firewall_policy(policyid=true)`` would
#: delete policy 1. This refuses the boolean in the argument model and keeps
#: the rest of lax mode (``"7"`` is still 7). The JSON schema stays integer.
Id = Annotated[int, BeforeValidator(_refuse_bool)]


def validate_policy_id(policyid: int) -> int:
    """Validate policy ID.

    Args:
        policyid: Policy ID to validate

    Returns:
        Validated policy ID

    Raises:
        ValidationError: If policy ID is invalid
    """
    if policyid is None:
        raise ValidationError("Policy ID cannot be None")

    # bool is refused explicitly: it is a subclass of int, so True would
    # otherwise sail through and address policy 1 (same gap validate_task_id
    # closes below, missing here).
    if isinstance(policyid, bool) or not isinstance(policyid, int):
        raise ValidationError("Policy ID must be an integer")

    if policyid < 0:
        raise ValidationError("Policy ID must be non-negative")

    return policyid


def _validate_int_id(value: Any, label: str) -> int:
    """Shared non-negative-integer guard for the appliance's numeric ids.

    ``bool`` is refused explicitly: it is a subclass of int, so ``True``
    would otherwise sail through and address id 1. That gap has now been
    found three separate times, in validate_task_id, validate_policy_id
    and _validate_revision, each in a different module, which is why the
    rule lives in one place rather than being written a fourth time
    (upstream #83).
    """
    if value is None:
        raise ValidationError(f"{label} cannot be None")

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer, got {type(value).__name__}")

    if value < 0:
        raise ValidationError(f"{label} must be non-negative")

    # An annotated local rather than cast() or a bare return: mypy 1.x does
    # not narrow a bare Any parameter for the return type (no-any-return),
    # and mypy 2.x narrows it well enough that cast() trips
    # warn_redundant_casts. The annotation satisfies both.
    checked: int = value
    return checked


def validate_capture_id(capture_id: int) -> int:
    """Validate a packet-capture definition id.

    The three capture tools interpolated this straight into the payload
    with no validation at all, weaker than any sibling id, and reachable
    the same way: dynamic mode passes ``parameters`` as ``dict[str, Any]``
    so the ``int`` annotation enforces nothing (upstream #83).
    """
    return _validate_int_id(capture_id, "Capture ID")


def validate_dhcp_server_id(dhcp_server_id: int) -> int:
    """Validate a device-DB DHCP server id.

    The update and delete tools put it into the URL. Both MCP routes refuse
    a non-integer, but a call made as a function did not: a string went
    into the path as given (#139).
    """
    return _validate_int_id(dhcp_server_id, "DHCP server ID")


def validate_task_id(task_id: int) -> int:
    """Validate a FortiManager task ID.

    Every tool taking one interpolates it straight into /task/task/{id}.
    The type annotation carries that in full mode, but dynamic mode passes
    ``parameters`` as ``dict[str, Any]`` and nothing enforces the shape
    there -- which is the mode the newer modules are wired into
    (upstream #71).

    ``bool`` is refused explicitly: it is a subclass of int, so True would
    otherwise sail through and address task 1.
    """
    if task_id is None:
        raise ValidationError("Task ID cannot be None")

    if isinstance(task_id, bool) or not isinstance(task_id, int):
        raise ValidationError(f"Task ID must be an integer, got {type(task_id).__name__}")

    if task_id < 0:
        raise ValidationError("Task ID must be non-negative")

    return task_id


def validate_limit(limit: int) -> int:
    """Validate the ``limit`` of a list tool that cuts its result itself.

    Those tools slice with ``[:limit]``, which does not fail below 1: 0
    answers an empty list that reads as "nothing there", and -1 drops the
    last item. Anything but an integer is refused too, for a caller that
    does not type-check the argument first (see validate_task_id).
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit must be an integer of at least 1")

    return limit


# =============================================================================
# Security Profile Validation
# =============================================================================

# Individual security-profile fields on a firewall policy that FortiOS also
# exposes bundled into a single `firewall profile-group` object. Verified
# against the FNDN 7.6.7 `firewall/profile-group` schema
# (adomobj76-3500-objects.htm, cross-checked adomobj76-3693-objects.htm): the
# group object's attribute list carries av-profile, ips-sensor,
# webfilter-profile, dnsfilter-profile, application-list, file-filter-profile,
# ssl-ssh-profile, AND profile-protocol-options as members, so FortiOS rejects
# a policy that sets both `profile-group` and any of these eight fields.
_GROUPED_SECURITY_PROFILE_FIELDS = (
    ("av-profile", "av_profile"),
    ("ips-sensor", "ips_sensor"),
    ("webfilter-profile", "webfilter_profile"),
    ("dnsfilter-profile", "dnsfilter_profile"),
    ("application-list", "application_list"),
    ("file-filter-profile", "file_filter_profile"),
    ("ssl-ssh-profile", "ssl_ssh_profile"),
    ("profile-protocol-options", "profile_protocol_options"),
)


def validate_security_profiles(
    utm_status: bool | None,
    profile_group: str | None,
    av_profile: str | None,
    ips_sensor: str | None,
    webfilter_profile: str | None,
    dnsfilter_profile: str | None,
    application_list: str | None,
    file_filter_profile: str | None,
    ssl_ssh_profile: str | None,
    profile_protocol_options: str | None,
) -> None:
    """Validate security-profile field combinations on a firewall policy.

    FortiOS rejects a policy that sets both `profile-group` and any
    individual security-profile field the group bundles (see
    `_GROUPED_SECURITY_PROFILE_FIELDS`). This checks that combination at the
    tool boundary with a clear message instead of letting FortiManager
    reject it with an opaque error code.

    Also rejects setting any of these fields (individual or profile-group)
    while `utm_status` is explicitly False in the same call: FortiOS ignores
    security profiles when utm-status is disabled, so the combination is
    almost certainly a caller mistake rather than an intentional no-op.

    Args:
        utm_status: The utm_status value passed to this call (None means
            utm_status is not being set in this call).
        profile_group: profile_group value passed to this call.
        av_profile: av_profile value passed to this call.
        ips_sensor: ips_sensor value passed to this call.
        webfilter_profile: webfilter_profile value passed to this call.
        dnsfilter_profile: dnsfilter_profile value passed to this call.
        application_list: application_list value passed to this call.
        file_filter_profile: file_filter_profile value passed to this call.
        ssl_ssh_profile: ssl_ssh_profile value passed to this call.
        profile_protocol_options: profile_protocol_options value passed to
            this call.

    Raises:
        ValidationError: If profile_group is combined with an individual
            security-profile field, or any security-profile field is set
            together with utm_status=False.
    """
    individual_values = {
        "av_profile": av_profile,
        "ips_sensor": ips_sensor,
        "webfilter_profile": webfilter_profile,
        "dnsfilter_profile": dnsfilter_profile,
        "application_list": application_list,
        "file_filter_profile": file_filter_profile,
        "ssl_ssh_profile": ssl_ssh_profile,
        "profile_protocol_options": profile_protocol_options,
    }
    individual_set = sorted(
        field_name
        for field_name, arg_name in _GROUPED_SECURITY_PROFILE_FIELDS
        if individual_values[arg_name] is not None
    )

    if profile_group is not None and individual_set:
        raise ValidationError(
            "profile_group is mutually exclusive with individual security profile "
            f"fields. Remove profile_group or remove: {', '.join(individual_set)}."
        )

    if utm_status is False:
        active = sorted(individual_set + (["profile-group"] if profile_group is not None else []))
        if active:
            raise ValidationError(
                f"Security profile field(s) {', '.join(active)} were set together "
                "with utm_status=False. FortiOS ignores security profiles when "
                "utm-status is disabled -- set utm_status=True (or omit it) to "
                "apply them."
            )


# =============================================================================
# Path Validation
# =============================================================================


def get_allowed_output_dirs() -> list[Path]:
    """Get list of allowed output directories.

    Returns directories from FMG_ALLOWED_OUTPUT_DIRS env var.
    No default directories are permitted — file output must be
    explicitly configured via the environment variable.

    This follows the principle of secure-by-default: tools that
    only query data work without any output directory configuration.
    File output requires explicit opt-in.

    Set FMG_ALLOWED_OUTPUT_DIRS to a comma-separated list of directories:
        FMG_ALLOWED_OUTPUT_DIRS=~/Downloads,~/Reports

    Returns:
        List of allowed Path objects

    Raises:
        ValidationError: If no output directories are configured
    """
    env_dirs = os.environ.get("FMG_ALLOWED_OUTPUT_DIRS", "")

    if env_dirs:
        # Parse comma-separated list from environment
        dirs = []
        for d in env_dirs.split(","):
            d = d.strip()
            if d:
                path = Path(d).expanduser().resolve()
                if path.exists() and path.is_dir():
                    dirs.append(path)
        if dirs:
            return dirs

    # Secure by default: no output directories allowed without explicit config
    raise ValidationError(
        "No output directories configured. File output is disabled by default. "
        "Set FMG_ALLOWED_OUTPUT_DIRS environment variable to enable file output. "
        "Example: FMG_ALLOWED_OUTPUT_DIRS=~/Downloads"
    )


def validate_output_path(output_dir: str) -> Path:
    """Validate and resolve output directory path.

    Ensures the path is within allowed directories to prevent
    directory traversal attacks.

    Args:
        output_dir: Output directory path (can include ~)

    Returns:
        Resolved Path object

    Raises:
        ValidationError: If path is not within allowed directories
    """
    if not output_dir:
        raise ValidationError("Output directory cannot be empty")

    # Expand ~ and resolve to absolute path
    path = Path(output_dir).expanduser().resolve()

    # Get allowed directories
    allowed_dirs = get_allowed_output_dirs()

    # Check if path is within any allowed directory
    for allowed in allowed_dirs:
        try:
            path.relative_to(allowed)
            return path
        except ValueError:
            continue

    # Path not in allowed directories
    allowed_str = ", ".join(str(d) for d in allowed_dirs)
    raise ValidationError(
        f"Output directory '{path}' is not within allowed directories. "
        f"Allowed: {allowed_str}. "
        "Set FMG_ALLOWED_OUTPUT_DIRS environment variable to customize."
    )


def validate_filename(filename: str) -> str:
    """Validate filename for safe filesystem operations.

    Args:
        filename: Filename to validate

    Returns:
        Sanitized filename

    Raises:
        ValidationError: If filename is invalid or dangerous
    """
    if not filename:
        raise ValidationError("Filename cannot be empty")

    # Remove path separators and dangerous characters
    basename = os.path.basename(filename)

    # Check for hidden files or special names
    if basename.startswith("."):
        raise ValidationError(f"Hidden files not allowed: {basename}")

    # Check for dangerous patterns
    dangerous = [".", "..", "~", "*", "?", "|", "<", ">", ":", '"', "\\", "/"]
    for char in dangerous:
        if char in basename and char != ".":  # Allow single dot for extension
            raise ValidationError(f"Invalid character '{char}' in filename")

    # Validate with pattern: alphanumeric, underscore, hyphen, dot, space.
    # fullmatch (not match with $) so a trailing newline cannot slip through.
    if not re.fullmatch(r"[\w\-. ]+", basename):
        raise ValidationError(f"Invalid filename: {basename}")

    return basename


# =============================================================================
# Script Content Safety
# =============================================================================

# Dangerous FortiOS CLI commands and high-impact config changes that must be
# blocked. FortiOS accepts any unambiguous command-prefix abbreviation, so a
# bare "exec"/"execute" pattern is bypassable via "ex"/"exe", and "config
# system"/"config router" via "conf sys"/"conf rout". The keyword fragments
# below match every valid shortening of each token. Matching is
# case-insensitive and runs against whitespace-normalized content so attackers
# can't bypass via odd spacing/case either.
#
# Each fragment expands to the keyword and all of its accepted abbreviations:
#   _EXEC   -> ex, exe, exec, execu, execut, execute
#   _CONFIG -> conf, confi, config
#   _SYSTEM -> sys, syst, syste, system
#   _ROUTER -> rout, route, router
_EXEC = r"ex(?:e(?:c(?:u(?:te?)?)?)?)?"
_CONFIG = r"conf(?:i(?:g)?)?"
_SYSTEM = r"sys(?:t(?:e(?:m)?)?)?"
_ROUTER = r"rout(?:e(?:r)?)?"

DANGEROUS_SCRIPT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # --- Destructive / availability-impacting exec commands ---
    # Factory reset (with and without hyphen)
    (re.compile(rf"\b{_EXEC}\s+factory-?reset\b", re.IGNORECASE), "factory-reset"),
    (re.compile(rf"\b{_EXEC}\s+factoryreset\b", re.IGNORECASE), "factoryreset"),
    # Reboot
    (re.compile(rf"\b{_EXEC}\s+reboot\b", re.IGNORECASE), "reboot"),
    # Shutdown
    (re.compile(rf"\b{_EXEC}\s+shutdown\b", re.IGNORECASE), "shutdown"),
    # Format disk
    (re.compile(rf"\b{_EXEC}\s+format\b", re.IGNORECASE), "format"),
    # Erase disk (with and without hyphen)
    (re.compile(rf"\b{_EXEC}\s+erase-?disk\b", re.IGNORECASE), "erase-disk"),
    # --- High-impact config changes an attacker would use ---
    # Adding/modifying admin accounts (backdoor admin)
    (re.compile(rf"\b{_CONFIG}\s+{_SYSTEM}\s+admin\b", re.IGNORECASE), "config-system-admin"),
    # Permissive firewall rule (action accept on any policy)
    (re.compile(r"\bset\s+action\s+accept\b", re.IGNORECASE), "set-action-accept"),
    # Disabling logging (under any log config block)
    (re.compile(r"\bset\s+status\s+disable\b", re.IGNORECASE), "set-status-disable"),
    # Changing DNS resolver configuration
    (re.compile(rf"\b{_CONFIG}\s+{_SYSTEM}\s+dns\b", re.IGNORECASE), "config-system-dns"),
    # Changing static/router config (routes)
    (re.compile(rf"\b{_CONFIG}\s+{_ROUTER}\s+static\b", re.IGNORECASE), "config-router-static"),
]


def validate_script_content(content: str) -> list[str]:
    """Check script content for dangerous CLI commands and config changes.

    Scans for destructive FortiOS commands that could cause device outages or
    data loss (factory-reset, reboot, shutdown, format, erase-disk) as well as
    high-impact configuration changes an attacker would use (adding admin
    users, permissive firewall actions, disabling logging, DNS/route changes).

    Input is normalized (collapsing all runs of whitespace to a single space)
    before matching so the check cannot be trivially bypassed by extra
    spacing, tabs, or newlines between tokens.

    Args:
        content: Script content (CLI commands) to validate

    Returns:
        List of matched dangerous command names (empty if safe)
    """
    # Normalize whitespace so "config   system\tadmin" matches the same as
    # "config system admin". Patterns already use \s+ but this guards against
    # multi-line splits and unusual whitespace between tokens.
    normalized = re.sub(r"\s+", " ", content)
    matches = []
    for pattern, name in DANGEROUS_SCRIPT_PATTERNS:
        if pattern.search(normalized):
            matches.append(name)
    return matches


# =============================================================================
# Policy Permissiveness Safety
# =============================================================================


#: Sentinel for a value the gate cannot interpret. Distinct from None,
#: which is a legitimate "field not supplied".
_UNREADABLE = object()


def _normalize_policy_action(value: Any) -> Any:
    """Reduce a policy ``action`` from any shape a caller sends to a string.

    FMG stores this enum as an int in change-log snapshots (1=accept,
    0=deny, live-verified against fmg-prod-01), and a snapshot that has
    been round-tripped through JSON as a string carries the digit as
    ``"1"``. Both reach this gate: revert_firewall_policy feeds it
    snapshot data directly.

    Normalizing here rather than in the callers is deliberate --
    check_policy_safety's docstring requires exactly one copy of the gate,
    and a per-caller normalizer is a second copy of it that only some
    write paths get. An int handled in one caller was exactly how ``"1"``
    stayed a bypass (upstream #69).

    Returns the normalized string, None when no action was supplied, or
    _UNREADABLE for a shape with no defensible reading.
    """
    if value is None:
        return None
    # bool before int: True is not an action, and would otherwise read as 1.
    if isinstance(value, bool):
        return _UNREADABLE
    if isinstance(value, int):
        return "accept" if value == 1 else "deny"
    if isinstance(value, str):
        text = value.strip().lower()
        if not text:
            # Supplied but empty is NOT the same as absent. None means the
            # caller omitted the field and FMG's default applies, which
            # stays ungated by contract. An empty string means the caller
            # named the field and gave it nothing readable, which is the
            # same position as object() or True below. Before this, "" fell
            # through to the `action_name != "accept"` branch and read as a
            # non-accept action, so a fully open policy was not gated at
            # all. Reachable from the tool surface without FortiManager
            # producing it, since action is a caller parameter on every
            # create and update path.
            return _UNREADABLE
        if text.isdigit():
            # str.isdigit() is True for characters int() will not take:
            # superscripts and enclosed forms ("\u00b9", "\u2460") are
            # Numeric_Type=Digit but not decimal. Letting int() raise here
            # would defeat the point of this function, since the six
            # policy_tools call sites run the gate before their own try and
            # an exception escapes the tool uncaught. Refuse instead.
            try:
                return "accept" if int(text) == 1 else "deny"
            except ValueError:
                return _UNREADABLE
        return text
    return _UNREADABLE


def _normalize_policy_members(value: Any) -> Any:
    """Reduce an address/service field to a flat list of names.

    Tolerates the three shapes that reach this gate in practice: a list of
    names, a bare scalar name (treated as a one-element list -- a safety
    check must not be foolable by a caller passing the "wrong" shape), and
    a list of ``{"name": ...}`` dicts, which is what FMG returns from some
    reads.

    Returns the list of names, or _UNREADABLE for anything else. It does
    not fall back to "no match": a member the gate cannot read is the case
    where it has no idea how broad the policy is, and silently answering
    "not broad" there is the bypass this is meant to close.
    """
    if value is None:
        return []
    if isinstance(value, str | dict):
        value = [value]
    if not isinstance(value, list | tuple):
        return _UNREADABLE
    names: list[str] = []
    for member in value:
        if isinstance(member, str):
            names.append(member)
        elif isinstance(member, dict) and isinstance(member.get("name"), str):
            names.append(member["name"])
        else:
            return _UNREADABLE
    return names


def _unreadable_message(fields: list[str]) -> str:
    """The gate's refusal for a shape it has no defensible reading of."""
    return (
        f"Policy safety gate cannot read {', '.join(fields)}: refusing rather "
        "than guessing how broad this policy is. Supply each field as a name, "
        'a list of names, or a list of {"name": ...} entries, and action as '
        "one of the policy action strings or FMG's 0/1 encoding."
    )


def check_policy_permissiveness(
    srcaddr: list[str] | str | None,
    dstaddr: list[str] | str | None,
    service: list[str] | str | None,
    action: str | None,
    srcaddr_negate: bool = False,
    dstaddr_negate: bool = False,
    service_negate: bool = False,
) -> str | None:
    """Check if a firewall policy is overly permissive.

    Detects policies where srcaddr=all AND dstaddr=all AND action=accept,
    which allows unrestricted traffic. Distinguishes between "fully open"
    (service=ALL) and "overly permissive" (specific services but any-to-any).

    Negation inverts a field's match set, so it changes what "broad" means:
    a negated specific list matches its complement (effectively almost
    everything), while a negated "all" matches nothing at all.

    Args:
        srcaddr: Source address list (e.g., ["all"])
        dstaddr: Destination address list (e.g., ["all"])
        service: Service list (e.g., ["ALL"])
        action: Policy action (e.g., "accept")
        srcaddr_negate: srcaddr-negate is enabled on the policy
        dstaddr_negate: dstaddr-negate is enabled on the policy
        service_negate: service-negate is enabled on the policy

    Returns:
        Warning message string if overly permissive, None if acceptable
    """
    # Action is settled first, before any address is looked at: a policy
    # that does not accept cannot be overly permissive, so a deny policy
    # carrying an odd address shape must not be refused over it.
    action_name = _normalize_policy_action(action)
    if action_name is _UNREADABLE:
        return _unreadable_message(["action"])
    if action_name != "accept":
        return None

    # Padding, case, scalars, FMG's int enums and {"name": ...} members are
    # all handled by the normalizers above, so the comparisons below stay
    # exact. A shape with no defensible reading refuses through this
    # function's normal return channel rather than raising: the six
    # policy_tools call sites invoke this gate *outside* their own try
    # block, so an exception here leaves the tool uncaught rather than
    # returning an error envelope (measured, upstream #69).
    members = {
        "srcaddr": _normalize_policy_members(srcaddr),
        "dstaddr": _normalize_policy_members(dstaddr),
        "service": _normalize_policy_members(service),
    }
    unreadable = [field for field, value in members.items() if value is _UNREADABLE]
    if unreadable:
        return _unreadable_message(unreadable)

    src_names: list[str] = members["srcaddr"]
    dst_names: list[str] = members["dstaddr"]
    svc_names: list[str] = members["service"]

    def _is_all(names: list[str]) -> bool:
        # A padded or differently-cased value ("all ", "ALL") survived the
        # exact comparison before PR #65's review caught it.
        return any(name.strip().lower() == "all" for name in names)

    src_all = _is_all(src_names)
    dst_all = _is_all(dst_names)
    svc_all = _is_all(svc_names)

    # Negating "all" produces an empty match set — the policy matches no
    # traffic. Almost always a mistake, and FortiOS may reject it at install.
    negated_all = [
        field
        for field, negated, is_all in (
            ("srcaddr", srcaddr_negate, src_all),
            ("dstaddr", dstaddr_negate, dst_all),
            ("service", service_negate, svc_all),
        )
        if negated and is_all
    ]
    if negated_all:
        fields = ", ".join(negated_all)
        return (
            f"Policy negates 'all'/'ALL' on {fields}: negation inverts the "
            "field, so this policy matches no traffic at all."
        )

    # A negated specific list matches its complement, which is effectively
    # as broad as "all" for permissiveness purposes.
    src_broad = src_all or (srcaddr_negate and bool(src_names))
    dst_broad = dst_all or (dstaddr_negate and bool(dst_names))
    if not (src_broad and dst_broad):
        return None

    negate_note = ""
    if srcaddr_negate or dstaddr_negate or service_negate:
        negated = [
            f
            for f, n in (
                ("srcaddr", srcaddr_negate),
                ("dstaddr", dstaddr_negate),
                ("service", service_negate),
            )
            if n
        ]
        negate_note = (
            f" Note: negation on {', '.join(negated)} makes the policy match "
            "the complement of the listed values, which is effectively full scope."
        )

    if svc_all or (service_negate and bool(svc_names)):
        return (
            "Policy is fully open: srcaddr='all', dstaddr='all', service='ALL', "
            "action='accept'. This allows all traffic from any source to any "
            "destination on all ports." + negate_note
        )

    return (
        "Policy is overly permissive: srcaddr='all', dstaddr='all', "
        "action='accept'. This allows traffic from any source to any destination." + negate_note
    )


def collect_scope_values(source: dict[str, Any], *keys: str) -> list[Any]:
    """Collect every scope value ``source`` carries for one gate argument.

    Shared by every caller that feeds the gate a policy read from
    somewhere other than its own explicit arguments (a revert snapshot, a
    partial-update merge): the gate used to be fed a narrow key
    projection while the actual write forwarded the whole object, so scope
    expressed in any other key was written unscreened (upstream #69).
    ``srcaddr6``/``dstaddr6`` are the case that reaches a real FMG policy:
    this repo's create/update tools never write them directly, but a
    stored policy or a revert snapshot comes from FMG rather than from
    this repo.

    Values are concatenated rather than merged per key -- the gate only
    asks whether anything in the field is "all", so a v6 any-to-any is as
    broad as a v4 one and should read the same.

    If NONE of ``keys`` appear in ``source`` at all, returns ``["all"]``
    rather than ``[]``. A caller reaches for this helper specifically
    because it cannot fully trust that absence means "not set" -- a
    revert's write is a partial merge (FMG's ``update``, confirmed live:
    fields absent from the payload leave the live object's existing value
    untouched, not cleared), so a key missing from a hand-built or
    truncated snapshot means the live policy's current, unknown value
    survives. Reading that as "narrow" is exactly the silent-bypass shape
    this function exists to close.
    """
    if not any(key in source for key in keys):
        return ["all"]
    collected: list[Any] = []
    for key in keys:
        value = source.get(key)
        if value is None:
            continue
        collected.extend(value if isinstance(value, list | tuple) else [value])
    return collected


def resolve_negate_for_safety_check(source: dict[str, Any], *keys: str) -> bool:
    """Resolve one gate negate argument from every ``*-negate`` key
    ``source`` might carry it under.

    A real FMG policy's negate fields are internal 0/1 integers (confirmed
    via ``srcaddr-negate`` on a test policy created with
    ``srcaddr_negate=True``), not the "enable"/"disable" string a caller
    sends when writing a new policy. An int compared with ``== "enable"``
    is always False -- negation on a read or reverted policy was invisible
    to the gate regardless of its real value.

    Takes every negate key the same way :func:`collect_scope_values` takes
    every scope key: a v4/v6 pair (e.g. "srcaddr-negate",
    "srcaddr6-negate") ORed together, not just the v4 one. Feeding the
    gate merged srcaddr+srcaddr6 members while only ever reading
    srcaddr-negate meant a v6-only negated scope -- effectively
    any-source -- reached the gate as unnegated and narrow.
    """

    def _one(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value == 1
        if isinstance(value, str):
            return value == "enable"
        return False

    return any(_one(source.get(key)) for key in keys)


def check_policy_safety(
    srcaddr: list[str] | str | None,
    dstaddr: list[str] | str | None,
    service: list[str] | str | None,
    action: str | None,
    srcaddr_negate: bool = False,
    dstaddr_negate: bool = False,
    service_negate: bool = False,
) -> dict[str, Any] | None:
    """Check policy permissiveness based on the FMG_POLICY_SAFETY setting.

    Returns error dict (strict), warning dict (warn), or None (OK/disabled).
    Shared by every tool that writes a firewall-policy-shaped payload
    (create/update/revert) -- there must be exactly one copy of this gate,
    not one per tool, or a future change to the gate risks only updating
    some of the write paths.

    Enabling negation never blocks on its own (it is a legitimate feature),
    but it always attaches a warning in strict/warn mode: negation inverts a
    field's meaning, so it should be noisy rather than silent.
    """
    settings = get_settings()
    if settings.FMG_POLICY_SAFETY == "disabled":
        return None

    warning = check_policy_permissiveness(
        srcaddr,
        dstaddr,
        service,
        action,
        srcaddr_negate=srcaddr_negate,
        dstaddr_negate=dstaddr_negate,
        service_negate=service_negate,
    )
    if warning:
        if settings.FMG_POLICY_SAFETY == "strict":
            logger.warning(f"Policy blocked — {warning}")
            return {
                "status": "error",
                "message": f"Policy blocked: {warning} "
                "Set FMG_POLICY_SAFETY=warn or FMG_POLICY_SAFETY=disabled to override.",
            }

        # warn mode — return marker for caller to attach warning to success response
        logger.warning(f"Policy warning — {warning}")
        return {"_safety_warning": warning}

    negated = [
        field
        for field, flag in (
            ("srcaddr", srcaddr_negate),
            ("dstaddr", dstaddr_negate),
            ("service", service_negate),
        )
        if flag
    ]
    if negated:
        note = (
            f"Negation enabled on {', '.join(negated)}: the policy matches the "
            "complement of the listed value(s), not the value(s) themselves."
        )
        logger.warning(f"Policy warning — {note}")
        return {"_safety_warning": note}

    return None
