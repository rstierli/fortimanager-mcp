"""Shared response helpers for FortiManager MCP tools.

Provides a single structured error envelope and a free-text redactor that keeps
secrets out of error messages and logs. Ported from the FortiAnalyzer MCP's
``utils/responses.py`` (added in
https://github.com/rstierli/fortianalyzer-mcp/pull/17), adapted for FortiManager's
fields (``task_id``, ``package``, ``device``) instead of FAZ's (``tid``,
``logtype``).

Use ``error_response()`` from every tool error path so every error looks the
same to a caller. Use ``redact()`` when logging a free-text exception or filter
expression so a token / session-id / password in the upstream error doesn't
land in a log line or response.
"""

import re
from typing import Any

from fortimanager_mcp.utils.validation import (
    CONFIG_TEXT_SECRET_DIRECTIVES,
    MASK_VALUE,
    SENSITIVE_FIELDS,
)

# Max length of a (redacted) human error message echoed back to the caller.
_MAX_MESSAGE_LEN = 500

# Secret-ish keys to scrub from free text as `key=value`, `key: value` or
# `"key": "value"`. The union of SENSITIVE_FIELDS (the log sanitizer's names)
# and CONFIG_TEXT_SECRET_DIRECTIVES (the FortiOS field names the CLI-text
# redactors mask), so this redactor and those agree on what a secret is: it
# used to miss psksecret, private-key, passphrase and the rest of the FortiOS
# names. "-" and "_" match each other, since FortiOS spells a field one way
# and a JSON or Python key often the other. The most generic words ("key",
# "auth", "pass") are left out so ordinary text is not mangled; the
# long-token rule below still masks real session ids/tokens.
_REDACT_KEYS = sorted(
    (SENSITIVE_FIELDS | CONFIG_TEXT_SECRET_DIRECTIVES) - {"key", "auth", "pass"},
    key=len,
    reverse=True,
)
_KEY_ALTERNATION = "|".join(
    "".join("[-_]" if c in "-_" else re.escape(c) for c in k) for k in _REDACT_KEYS
)
# The separator may sit inside a JSON string that was itself escaped
# (``{\"password\": \"...\"}``), be ``=>`` or a full-width colon; a quoted
# value runs to its closing quote past backslash escapes (``"ab\"cd"``),
# optionally behind a Python bytes/str prefix (``b'...'``).
#
# The key may be compounded: ``admin_password``, ``AdminPassword`` (a
# lower-case run before a capital, matched case-sensitively), ``session_id``,
# ``sessionid``/``sessionkey``. A bare run glued in front (``inside``) is
# not, and nor is a longer word after the key (``password-expire``).
_KEY_PREFIX = r"(?:[A-Za-z0-9]+[-_]|(?-i:[A-Za-z0-9]*[a-z0-9](?=[A-Z])))?"
_KEY_SUFFIX = r"(?:[-_]?(?:id|key))?"
_KV_PATTERN = re.compile(
    r"(?i)\b(?P<key>"
    + _KEY_PREFIX
    + r"(?:"
    + _KEY_ALTERNATION
    + r")"
    + _KEY_SUFFIX
    + r")\b(?P<sep>\\?[\"']?\s*(?:=>|[=:\uff1a])\s*\\?)"
    + r"(?P<value>[bru]?\"(?:\\.|[^\"\\])*\"?|[bru]?'(?:\\.|[^'\\])*'?|[^\s\"'&,;]+)",
    re.DOTALL,
)
#: A secret key followed by an ENC blob without a separator (``psksecret ENC x``).
_KV_ENC_PATTERN = re.compile(r"(?i)\b(?P<key>" + _KEY_ALTERNATION + r")\b(?P<sep>\s+)ENC\s+\S+")
#: A CLI ``set <secret> <value>`` anywhere in a line, as a device error quotes
#: the command it failed on. The line-anchored CLI-text redactors do not see
#: it mid-sentence. A quoted value runs to its closing quote.
_CLI_SET_PATTERN = re.compile(
    r"(?i)\b(?P<head>set\s+(?:" + _KEY_ALTERNATION + r"))(?![\w-])(?P<sep>\s+)"
    r"(?P<value>\"(?:\\.|[^\"\\])*\"?|'(?:\\.|[^'\\])*'?|\S+)"
)
#: An ENC blob anywhere: how FortiOS writes a stored secret, whatever its key.
_ENC_BLOB_PATTERN = re.compile(r"\bENC\s+[A-Za-z0-9+/=]{16,}")
#: An HTTP credential after its scheme word (``Authorization: Bearer x``).
_AUTH_SCHEME_PATTERN = re.compile(
    r"(?i)\b(?P<scheme>Bearer|Basic|Digest|Token)\s+[A-Za-z0-9._~+/=-]{3,}"
)
#: The password in URL userinfo (``https://user:pw@host``).
_URL_USERINFO_PATTERN = re.compile(r"(?i)(?P<head>\b[a-z][a-z0-9+.-]*://[^/\s:@]*:)[^@\s/]+@")
# Opaque token-like run (mirrors sanitize_for_logging's hex>20 heuristic).
_HEX_TOKEN_PATTERN = re.compile(r"\b[a-fA-F0-9]{20,}\b")


#: Secret-bearing keys on a dvmdb device record. ``adm_pass``/``adm_passwd``
#: are the admin password under both spellings FortiManager uses, and the
#: write-path strips in ``dvm_tools`` have always listed both. ``psk`` is the
#: FGFM tunnel pre-shared key and ``private_key`` the device certificate key;
#: on a live 7.6.7 those two came back blanked (``psk`` empty,
#: ``private_key`` as asterisks), so no leak of them was reproduced, but they
#: are secrets by nature and can be populated on other devices.
#:
#: ``private_key_status`` is deliberately NOT here. It reports whether a key
#: is set, which is operational signal rather than the secret itself.
DEVICE_CREDENTIAL_KEYS = frozenset({"adm_pass", "adm_passwd", "psk", "private_key"})

#: Emitted in place of a subtree too deep to walk. See strip_device_credentials.
_TOO_DEEP = "<max-depth>"


def strip_device_credentials(data: Any, depth: int = 0) -> Any:
    """Remove device secrets (see DEVICE_CREDENTIAL_KEYS) from any response.

    ``add_device`` and ``add_devices_bulk`` have always stripped these from
    the object FortiManager echoes back, because FMG returns the submitted
    credentials verbatim. No READ path did, so ``list_devices``,
    ``get_device``, ``search_devices`` and ``get_device_status`` handed the
    stored password to the caller: FortiManager treats ``fields`` as a hint
    rather than a bound, so even asking for a narrow field list does not
    keep it out. Measured on 7.6.7: ``list_adoms(fields=["name"])`` returns
    ``name`` and ``oid``.

    Removes rather than masks, matching what the write paths already do, so
    a caller sees one behaviour for the field everywhere.

    Deliberately narrow. ``sanitize_for_logging`` is the right tool for a
    log line and the wrong one here: it masks any key containing "key",
    "auth", "sid" or "session" and any hex run over 20 characters, which
    would mangle legitimate device fields (``oid``, ``uuid``, ``sn``).
    """
    if depth > 10:
        # Fail closed. Returning the value unchanged here would mean a
        # credential nested deeper than the bound is published by the very
        # function that exists to remove it, and "too deep to check" is not
        # a reason to hand it over. Real dvmdb records are two or three
        # levels deep, so nothing legitimate reaches this.
        return _TOO_DEEP
    if isinstance(data, dict):
        return {
            key: strip_device_credentials(value, depth + 1)
            for key, value in data.items()
            if not (
                isinstance(key, str)
                and key.strip().lower().replace("-", "_").replace(" ", "_")
                in DEVICE_CREDENTIAL_KEYS
            )
        }
    if isinstance(data, list):
        return [strip_device_credentials(item, depth + 1) for item in data]
    return data


def redact(text: str) -> str:
    """Mask secrets in free text before logging or returning it.

    Scrubs ``key=value`` / ``key: value`` pairs whose key looks sensitive and long
    hexadecimal token-like runs. Normal text (e.g. a policy name or device ID) is
    left intact.
    """
    if not text:
        return text

    def mask(m: re.Match[str]) -> str:
        value = m.group("value").lstrip("bruBRU")
        quote = value[0] if value[:1] in ("'", '"') else ""
        return f"{m.group('key')}{m.group('sep')}{quote}{MASK_VALUE}{quote}"

    # The scheme rule first: as a key=value, ``Authorization: Bearer x``
    # would mask the scheme word and leave the credential after it.
    redacted = _AUTH_SCHEME_PATTERN.sub(lambda m: f"{m.group('scheme')} {MASK_VALUE}", text)
    redacted = _KV_PATTERN.sub(mask, redacted)
    redacted = _KV_ENC_PATTERN.sub(
        lambda m: f"{m.group('key')}{m.group('sep')}{MASK_VALUE}", redacted
    )
    redacted = _CLI_SET_PATTERN.sub(
        lambda m: f"{m.group('head')}{m.group('sep')}{MASK_VALUE}", redacted
    )
    redacted = _URL_USERINFO_PATTERN.sub(lambda m: f"{m.group('head')}{MASK_VALUE}@", redacted)
    redacted = _ENC_BLOB_PATTERN.sub(MASK_VALUE, redacted)
    redacted = _HEX_TOKEN_PATTERN.sub(MASK_VALUE, redacted)
    return redacted


# The log formatter's redactor: the FortiAnalyzer MCP's ``redact()``
# (``utils/responses.py``) as it stands there, so both servers mask a log
# record the same way. Its hexadecimal rule is ``_HEX_TOKEN_PATTERN`` above.
#
# Secret-ish keys to scrub from free text as `key=value` / `key: value`. Drawn
# from SENSITIVE_FIELDS but excluding the most generic words ("key", "auth",
# "pass") so ordinary text is not mangled; the long-token rule below still masks
# real session ids/tokens.
_LOG_REDACT_KEYS = sorted(SENSITIVE_FIELDS - {"key", "auth", "pass"}, key=len, reverse=True)
# Matches bare (adm_pass=x, adm_pass: x) and quoted-key JSON/dict forms
# ("adm_pass": "x", 'adm_pass': 'x'): the optional closing quote after the key
# is what lets the separator match on JSON-style payloads.
_LOG_KV_PATTERN = re.compile(
    r"(?i)\b("
    + "|".join(re.escape(k) for k in _LOG_REDACT_KEYS)
    + r")\b[\"']?\s*[=:]\s*[\"']?([^\s\"'&,;]+)"
)


def redact_log_record(text: str) -> str:
    """Mask secrets in a rendered log record before it is written.

    Scrubs ``key=value`` / ``key: value`` pairs whose key looks sensitive and long
    hexadecimal token-like runs. Ordinary text is left intact.
    """
    if not text:
        return text
    redacted = _LOG_KV_PATTERN.sub(lambda m: f"{m.group(1)}={MASK_VALUE}", text)
    redacted = _HEX_TOKEN_PATTERN.sub(MASK_VALUE, redacted)
    return redacted


def error_response(
    *,
    error: str,
    message: object,
    operation: str,
    adom: str | None = None,
    package: str | None = None,
    device: str | None = None,
    task_id: int | None = None,
    retry_count: int = 0,
    **extra: Any,
) -> dict[str, Any]:
    """Build one structured error envelope used by every tool error path.

    ``error`` is a stable machine code (e.g. ``"validation_error"``,
    ``"adom_locked"``, ``"task_failed"``, ``"task_timeout"``, ``"network_error"``,
    ``"fmg_operation_failed"``). ``message`` is redacted and length-bounded human
    text. ``adom``/``package``/``device``/``task_id`` are included only when
    provided. Any additional context (e.g. ``preview_required``,
    ``recommendation``) can be passed via keyword and is merged verbatim.

    Mirrors the contract that
    `fortianalyzer-mcp#17 <https://github.com/rstierli/fortianalyzer-mcp/pull/17>`_
    established for FAZ, so a caller that has learned the FAZ-side shape sees the
    same fields on FMG errors.
    """
    msg = redact(str(message))
    if len(msg) > _MAX_MESSAGE_LEN:
        msg = msg[:_MAX_MESSAGE_LEN] + "... (truncated)"
    resp: dict[str, Any] = {
        "status": "error",
        "error": error,
        "message": msg,
        "operation": operation,
        "retry_count": retry_count,
    }
    if adom is not None:
        resp["adom"] = adom
    if package is not None:
        resp["package"] = package
    if device is not None:
        resp["device"] = device
    if task_id is not None:
        resp["task_id"] = task_id
    resp.update(extra)
    return resp
