"""A login FortiManager rejects is an authentication error, in both auth modes.

With a user name and password, pyfmg drops FortiManager's reply to the login
(-22 "Login fail") and goes on to read the workspace mode. Without a session
that read raises pyfmg's "no valid session" exception, and ``connect()``
wrapped it as a connection error whose text was the path of that read and
pyfmg's parameter dump. With an API token the first request is refused with
-11, which ``connect()`` reported as a connection error as well.
"""

from typing import Any

import pytest

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import script_tools, system_tools
from fortimanager_mcp.utils.errors import AuthenticationError, ConnectionError
from tests.appliance_wire import AUTH, BAD_GATEWAY, Wire, new_client

BOTH = pytest.mark.parametrize("auth", list(AUTH))
#: What pyfmg's exception put into the error text.
PYFMG_DUMP = ("/cli/global/system/global", "valid session", "Paramaters", "workspace-mode")


def reject(wire: Wire, auth: str) -> tuple[int, str]:
    """Make FortiManager reject the credentials of ``auth``; its code and message."""
    if auth == "session":
        wire.login = (-22, "Login fail")
        return wire.login
    wire.answers["/sys/status"] = (-11, "No permission for the resource", None)
    return -11, "No permission for the resource"


def attempts(wire: Wire, auth: str) -> int:
    """Requests that presented the credentials."""
    return wire.logins() if auth == "session" else wire.calls.count(("get", "/sys/status"))


@BOTH
async def test_a_rejected_login_is_an_authentication_error(wire: Wire, auth: str) -> None:
    code, said = reject(wire, auth)
    client = new_client(auth)
    with pytest.raises(AuthenticationError) as refused:
        await client.connect()
    text = str(refused.value)
    assert said in text
    assert refused.value.code == {"session": -22, "token": None}[auth]
    assert not any(part in text for part in PYFMG_DUMP)
    assert not client.is_connected
    assert attempts(wire, auth) == 1


#: What a tool answers per mode. For a code the server has a text for, that
#: text is the message, not FortiManager's words in the exception. The one
#: for -11 offers an expired session, and a token has none, so the token's
#: message is FortiManager's.
TOOL_MESSAGE = {
    "session": "Login failed - invalid credentials",
    "token": "FortiManager token verification failed: No permission for the resource",
}


@BOTH
async def test_a_tool_reports_it_as_one(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reject(wire, auth)
    client = new_client(auth)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "authentication_error",
        "message": TOOL_MESSAGE[auth],
    }


#: What a tool answers per mode for a -11 on a request after the connect.
#: With a token it is the server's text for -11. With a session the client
#: has just found the session alive (it answers GET /sys/status), so that
#: text's expired session is ruled out and the tool quotes FortiManager.
LATER_MINUS_11 = {
    "session": "No permission for the resource",
    "token": "No permission for the resource (or the session expired)",
}


@BOTH
async def test_the_text_of_a_later_minus_11(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = new_client(auth)
    await client.connect()
    wire.answers["/sys/ha/status"] = (-11, "No permission for the resource", None)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_ha_status()
    assert result == {
        "status": "error",
        "error_code": "permission_denied",
        "message": LATER_MINUS_11[auth],
    }


async def test_a_denial_on_a_live_session_does_not_quote_the_appliance(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The message is the text measured on 8.0.2, whatever status text came
    with the -11."""
    client = new_client("session")
    await client.connect()
    status = "No permission for the resource 198.51.100.7 marker-text " + "x" * 500
    wire.answers["/sys/ha/status"] = (-11, status, None)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_ha_status()
    assert result == {
        "status": "error",
        "error_code": "permission_denied",
        "message": "No permission for the resource",
    }


@BOTH
async def test_each_tool_call_still_presents_the_credentials_once(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One attempt per call, as before: a second one inside the same call would
    reach FortiManager's admin lockout twice as fast. A script tool is in the
    list because it asks for the FortiManager version first, which is a
    request of its own."""
    reject(wire, auth)
    client = new_client(auth)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    monkeypatch.setattr(script_tools, "get_fmg_client", lambda: client)
    calls: list[Any] = [
        system_tools.get_system_status,
        lambda: script_tools.list_scripts(adom="root"),
        system_tools.get_system_status,
    ]
    for number, call in enumerate(calls, start=1):
        result = await call()
        assert result["error_code"] == "authentication_error", result
        assert attempts(wire, auth) == number


async def test_another_error_at_login_is_not_an_authentication_error(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only -22 is FortiManager rejecting the credentials. Its internal error
    in answer to a login says nothing about them, and the next call logs in."""
    wire.login = (-1, "Internal error")
    client = new_client("session")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "connection_error",
        "message": "Failed to connect to FortiManager: "
        "FortiManager login failed with code -1: Internal error",
    }
    assert wire.logins() == 1
    assert not client.is_connected

    wire.login = (0, "OK")
    result = await system_tools.get_system_status()
    assert result["status"] == "success", result
    assert wire.logins() == 2
    assert client.is_reachable


#: The codes with which FortiManager refuses a login: its message, and what a
#: tool answers. For a code the server has a text for, that text is the
#: message; the one for -11 offers an expired session, so a tool quotes
#: FortiManager instead.
REFUSED_LOGINS = {
    -22: ("Login fail", "Login failed - invalid credentials"),
    -11: (
        "No permission for the resource",
        "FortiManager login failed: No permission for the resource",
    ),
    -23: ("Reach login limit", "FortiManager login failed: Reach login limit"),
}
REFUSALS = pytest.mark.parametrize("code", list(REFUSED_LOGINS))


@REFUSALS
async def test_a_refusing_code_at_the_login_is_an_authentication_error(
    wire: Wire, code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """-22 is a wrong user name or password. -11 is what FortiManager 8.0.2
    answers an administrator without JSON API access, and -23 a login during
    the lockout after failed ones."""
    said, message = REFUSED_LOGINS[code]
    wire.login = (code, said)
    client = new_client("session")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "authentication_error",
        "message": message,
    }
    assert not client.is_connected


@REFUSALS
async def test_each_later_call_logs_in_again(
    wire: Wire, code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A control, not a fix: an authentication error does not stop the next
    tool call from logging in. ensure_connected shares a failed attempt only
    with the calls that waited for it, and the next call makes its own."""
    wire.login = (code, REFUSED_LOGINS[code][0])
    client = new_client("session")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    for number in range(1, 4):
        await system_tools.get_system_status()
        assert wire.logins() == number


#: A status message as an appliance could send it, and what is quoted of it.
NOISY = "Internal error\r\n\x1b[31m" + "A" * 1000
QUOTED = "Internal error[31m" + "A" * 182 + "..."


@BOTH
async def test_the_status_text_in_a_tool_error_and_the_log_is_bounded(
    wire: Wire, auth: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The text is FortiManager's, or of whatever answered in its place: no
    control characters of it and no more than 200 characters reach the caller
    and the log."""
    if auth == "session":
        wire.login = (-1, NOISY)
        expected = f"FortiManager login failed with code -1: {QUOTED}"
    else:
        wire.answers["/sys/status"] = (-1, NOISY, None)
        expected = f"FortiManager token verification failed: {QUOTED}"
    client = new_client(auth)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result["message"] == f"Failed to connect to FortiManager: {expected}"
    assert "A" * 183 not in caplog.text
    assert "\x1b" not in caplog.text


@BOTH
async def test_a_rejection_quotes_a_bounded_status_text(wire: Wire, auth: str) -> None:
    if auth == "session":
        wire.login = (-22, NOISY)
        expected = f"FortiManager login failed: {QUOTED}"
    else:
        wire.answers["/sys/status"] = (-11, NOISY, None)
        expected = f"FortiManager token verification failed: {QUOTED}"
    with pytest.raises(AuthenticationError) as refused:
        await new_client(auth).connect()
    assert str(refused.value) == expected


@BOTH
async def test_a_proxy_page_at_login_is_not_an_authentication_error(wire: Wire, auth: str) -> None:
    """What answered was not FortiManager, so nothing rejected the credentials."""
    wire.page = BAD_GATEWAY
    client = new_client(auth)
    with pytest.raises(ConnectionError) as refused:
        await client.connect()
    assert not isinstance(refused.value, AuthenticationError)
    assert not any(part in str(refused.value) for part in PYFMG_DUMP)


async def test_a_page_at_login_is_named_for_what_it_is_not(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A proxy serves such a page, and so does FortiManager's own web server
    while its JSON-RPC backend restarts: the text holds for both."""
    wire.page = BAD_GATEWAY
    client = new_client("session")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "connection_error",
        "message": "Failed to connect to FortiManager: the reply to the login was not "
        "FortiManager's JSON-RPC answer (its body is not JSON)",
    }


async def test_a_page_at_the_token_read_is_named_with_its_status(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With an API token the first request is the read of /sys/status. pyfmg
    hands back the HTTP response for a body that is not JSON, and its text
    was "<Response [502]>"."""
    wire.page = BAD_GATEWAY
    client = new_client("token")
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    result = await system_tools.get_system_status()
    assert result == {
        "status": "error",
        "error_code": "connection_error",
        "message": "Failed to connect to FortiManager: FortiManager token verification "
        "failed: the reply was not FortiManager's JSON-RPC answer (HTTP 502, its body is "
        "not JSON)",
    }


async def test_a_login_answered_without_a_session_is_a_connection_error(wire: Wire) -> None:
    """The reply holds no code that refuses the administrator, so nothing
    says the credentials are wrong."""
    wire.session = None
    with pytest.raises(ConnectionError) as refused:
        await new_client("session").connect()
    assert not isinstance(refused.value, AuthenticationError)
    assert str(refused.value) == (
        "Failed to connect to FortiManager: the login was answered without a session"
    )


@BOTH
async def test_a_refused_connection_is_not_an_authentication_error(wire: Wire, auth: str) -> None:
    wire.refuses = True
    with pytest.raises(ConnectionError):
        await new_client(auth).connect()


@BOTH
async def test_an_accepted_login_connects(wire: Wire, auth: str) -> None:
    client: FortiManagerClient = new_client(auth)
    await client.connect()
    assert client.is_connected
    assert attempts(wire, auth) == 1


async def test_a_session_login_is_one_request(wire: Wire) -> None:
    """pyfmg's read of the workspace mode after the login is switched off, as
    it already was with an API token: it serves lock helpers of pyfmg that the
    client does not use, and it is what raised after a rejected login."""
    await new_client("session").connect()
    assert wire.calls == [("exec", "sys/login/user")]
