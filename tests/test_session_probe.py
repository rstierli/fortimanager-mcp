"""A -11 on a request made with a session: is the session still alive?

FortiManager answers -11 "No permission for the resource" both to a request on
a session that has ended and to a request a live session may not make. A live
session's next ``GET /sys/status`` answers 0 and its ADOM lock is still held;
an ended session answers -11 to everything. Logging a session out drops its
ADOM lock and discards its uncommitted changes. All measured on FortiManager
8.0.2 (#139).
"""

import asyncio
import json
import random
import threading
from collections.abc import Iterator
from typing import Any

import pytest
import requests

import fortimanager_mcp.server as server
from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import script_tools, system_tools
from fortimanager_mcp.utils import adom_locks
from tests.appliance_wire import AUTH, HOST, Wire, _response, new_client

DENIED = (-11, "No permission for the resource", None)
#: What a tool answers for a -11 with the server's text for it.
SHARED_TEXT = "No permission for the resource (or the session expired)"


class Sessions(Wire):
    """A Wire with sessions: each login opens a new one, a logout ends it.

    A request on an ended session is answered -11, whatever it asks. A
    (session, url) pair in ``instead`` gets no answer (None), the error it
    maps to, raised where requests raises its own, or the (HTTP status, body)
    it maps to in place of FortiManager's answer. A
    request to a url in ``paused`` sets the first event and is answered once
    the second is set.
    """

    def __init__(self) -> None:
        super().__init__()
        self.opened = 0
        self.ended: set[str] = set()
        self.instead: dict[tuple[str, str], tuple[int, bytes] | Exception | None] = {}
        self.paused: dict[str, tuple[threading.Event, threading.Event]] = {}
        #: (method, url, session) of every request sent, in order.
        self.sent: list[tuple[str, str, str | None]] = []
        #: The timeout each of them was sent with.
        self.timeouts: list[float | None] = []

    def send(
        self, request: requests.PreparedRequest, timeout: float | None = None
    ) -> requests.Response:
        call = json.loads(request.body or b"{}")
        url = call["params"][0]["url"]
        sid = call.get("session")
        self.sent.append((call["method"], url, sid))
        self.timeouts.append(timeout)
        if url in self.paused:
            reached, release = self.paused[url]
            reached.set()
            release.wait(5)
        if url == "sys/login/user":
            self.opened += 1
            self.session = f"session-{self.opened}"
        elif (sid, url) in self.instead:
            page = self.instead[(sid, url)]
            if page is None:
                raise requests.exceptions.ConnectionError("no answer")
            if isinstance(page, Exception):
                raise page
            return _response(request, *page, "text/html")
        elif sid in self.ended:
            code, message, _ = DENIED
            reply = {
                "id": call["id"],
                "result": [{"status": {"code": code, "message": message}, "url": url}],
            }
            return _response(request, 200, json.dumps(reply).encode(), "application/json")
        elif url == "sys/logout":
            self.ended.add(sid)
        return super().send(request)


@pytest.fixture
def fmg(monkeypatch: pytest.MonkeyPatch) -> Sessions:
    answering = Sessions()
    monkeypatch.setattr(
        requests.adapters.HTTPAdapter,
        "send",
        lambda adapter, request, **kwargs: answering.send(request, kwargs.get("timeout")),
    )
    return answering


@pytest.fixture(autouse=True)
def _no_held_locks() -> Iterator[None]:
    adom_locks._reset()
    yield
    adom_locks._reset()


def tool_client(auth: str, monkeypatch: pytest.MonkeyPatch) -> FortiManagerClient:
    client = new_client(auth)
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    return client


def methods_and_urls(sent: list[tuple[str, str, str | None]]) -> list[tuple[str, str]]:
    return [(method, url) for method, url, _ in sent]


async def test_with_a_token_a_minus_11_logs_in_again_once_as_before(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A token has no session to ask about or to log out: the client connects
    again (its check of the token is a GET /sys/status) and retries once."""
    client = tool_client("token", monkeypatch)
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    mark = len(fmg.sent)

    result: dict[str, Any] = await system_tools.get_ha_status()

    assert result == {"status": "error", "error_code": "permission_denied", "message": SHARED_TEXT}
    assert methods_and_urls(fmg.sent[mark:]) == [
        ("get", "/sys/ha/status"),
        ("get", "/sys/status"),
        ("get", "/sys/ha/status"),
    ]


async def test_a_denial_on_a_live_session_keeps_the_session_and_its_lock(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The safety case: the probe answers, so the -11 was a denial. No login
    and no logout follow it, and the ADOM lock the session holds stays."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["status"] == "error"
    assert result["error_code"] == "permission_denied"
    assert fmg.sent[mark:] == [
        ("get", "/sys/ha/status", "session-1"),
        ("get", "/sys/status", "session-1"),
    ]
    assert adom_locks.held_locks() == ["lab"]


@pytest.mark.parametrize("probe", ["error", "unreadable"])
async def test_any_answer_but_minus_11_from_the_probe_is_a_live_session(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, probe: str
) -> None:
    """An ended session answers -11 to everything. Any other answer comes from
    a live session, so nothing is logged out: an error code, or a JSON reply
    pyfmg cannot read."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    if probe == "error":
        fmg.answers["/sys/status"] = (-1, "Internal error", None)
    else:
        fmg.instead[("session-1", "/sys/status")] = (200, b'{"id": 1}')
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "permission_denied"
    assert methods_and_urls(fmg.sent[mark:]) == [("get", "/sys/ha/status"), ("get", "/sys/status")]
    assert adom_locks.held_locks() == ["lab"]


#: The requests of a call whose session has ended: the denied request, the
#: probe, the logout of the ended session, a login, and the retry.
ENDED_AND_RETRIED = [
    ("get", "/sys/ha/status", "session-1"),
    ("get", "/sys/status", "session-1"),
    ("exec", "sys/logout", "session-1"),
    ("exec", "sys/login/user", None),
    ("get", "/sys/ha/status", "session-2"),
]


async def test_an_ended_session_is_logged_out_and_the_call_retried_once(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == ENDED_AND_RETRIED


async def test_the_logout_of_the_ended_session_has_a_short_timeout(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The logout waits at most 3 s, as the one at shutdown. The new session
    runs on the configured timeout."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    await system_tools.get_ha_status()

    timeouts = dict(zip(methods_and_urls(fmg.sent[mark:]), fmg.timeouts[mark:], strict=True))
    assert timeouts[("exec", "sys/logout")] == 3
    assert timeouts[("exec", "sys/login/user")] == 30
    assert fmg.timeouts[-1] == 30


@pytest.mark.parametrize(("configured", "probe"), [(30, 10), (5, 5)])
async def test_the_probe_has_a_short_timeout_of_its_own(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, configured: int, probe: int
) -> None:
    """Probes go out one at a time, so with FortiManager down every denied
    call would wait a full timeout for its own. The probe waits at most 10 s,
    or the configured timeout where that is shorter, and the request after it
    runs on the configured one again."""
    client = FortiManagerClient(
        host=HOST, connect_on_demand=True, timeout=configured, **AUTH["session"]
    )
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    mark = len(fmg.sent)

    await system_tools.get_ha_status()
    await system_tools.get_ha_status()

    assert list(zip(methods_and_urls(fmg.sent[mark:]), fmg.timeouts[mark:], strict=True)) == [
        (("get", "/sys/ha/status"), configured),
        (("get", "/sys/status"), probe),
        (("get", "/sys/ha/status"), configured),
        (("get", "/sys/status"), probe),
    ]


#: A probe FortiManager does not answer: the connection fails, the read times
#: out (pyfmg raises that as a plain FMGBaseException, with the timeout as its
#: context), or something in front of it answers with a page that is not
#: JSON. The caller gets what a tool answers when a request of its own gets
#: no answer.
NO_ANSWER = pytest.mark.parametrize(
    ("answer", "told"),
    [
        (
            None,
            {
                "status": "error",
                "error_code": "internal_error",
                "message": "Connection error: <class 'requests.exceptions.ConnectionError'> "
                "no answer",
            },
        ),
        (
            requests.exceptions.ReadTimeout("Read timed out. (read timeout=30)"),
            {
                "status": "error",
                "error_code": "internal_error",
                "message": "Response parser error: <class 'requests.exceptions.ReadTimeout'> "
                "Read timed out. (read timeout=30)",
            },
        ),
        (
            (502, b"<html><body>502 Bad Gateway</body></html>"),
            {
                "status": "error",
                "error_code": "api_error",
                "message": "The reply was not FortiManager's JSON-RPC answer "
                "(HTTP 502, its body is not JSON)",
            },
        ),
    ],
    ids=["none", "timeout", "page"],
)


@NO_ANSWER
async def test_a_probe_without_an_answer_keeps_the_session(
    fmg: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    answer: tuple[int, bytes] | Exception | None,
    told: dict[str, str],
) -> None:
    """An ended session answers the probe with -11. No answer says only that
    FortiManager cannot be reached now: the session is not logged out, no
    login follows, and the caller gets the error of the probe. The probe is a
    request, so is_reachable (what /health reports) turns False on it. The
    next call that FortiManager answers finds the session ended and logs in
    again."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.instead[("session-1", "/sys/status")] = answer
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result == told
    assert fmg.sent[mark:] == [
        ("get", "/sys/ha/status", "session-1"),
        ("get", "/sys/status", "session-1"),
    ]
    assert client.is_connected is True
    assert client.is_reachable is False

    del fmg.instead[("session-1", "/sys/status")]
    mark = len(fmg.sent)
    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == ENDED_AND_RETRIED
    assert client.is_reachable is True


@pytest.mark.parametrize("ended", [False, True], ids=["live", "ended"])
async def test_one_probe_per_denied_call(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, ended: bool
) -> None:
    """The probe is not a request that is itself probed: its -11 on an ended
    session starts no second probe."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    if ended:
        fmg.ended.add("session-1")
    mark = len(fmg.sent)

    await system_tools.get_ha_status()

    assert methods_and_urls(fmg.sent[mark:]).count(("get", "/sys/status")) == 1


async def test_a_call_during_the_logout_goes_out_on_the_new_session(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client drops the ended session's handle before the logout. A call
    that comes while the logout is on its way waits for the new session; on
    the old handle it would follow the logout, which leaves it no session."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    reached, release = threading.Event(), threading.Event()
    fmg.paused["sys/logout"] = (reached, release)

    first = asyncio.create_task(system_tools.get_ha_status())
    assert await asyncio.to_thread(reached.wait, 5)
    second = asyncio.create_task(system_tools.get_ha_status())
    for _ in range(10):
        await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(first, second)

    assert [r["status"] for r in results] == ["success", "success"], results
    assert fmg.sent[-2:] == [("get", "/sys/ha/status", "session-2")] * 2


async def test_a_call_queued_behind_the_probe_keeps_its_timeout(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A call that took the ended session's handle while the probe was on its
    way goes out after the probe and before the logout, with the configured
    timeout: each short one is set inside the request lock, for the probe or
    the logout alone, and the probe's is taken back there."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    reached, release = threading.Event(), threading.Event()
    fmg.paused["/sys/status"] = (reached, release)
    mark = len(fmg.sent)

    first = asyncio.create_task(system_tools.get_ha_status())
    assert await asyncio.to_thread(reached.wait, 5)
    second = asyncio.create_task(system_tools.get_ha_status())
    for _ in range(10):
        await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(first, second)

    assert [r["status"] for r in results] == ["success", "success"], results
    assert list(zip(fmg.sent[mark:], fmg.timeouts[mark:], strict=True)) == [
        (("get", "/sys/ha/status", "session-1"), 30),
        (("get", "/sys/status", "session-1"), 10),
        (("get", "/sys/ha/status", "session-1"), 30),
        (("exec", "sys/logout", "session-1"), 3),
        (("exec", "sys/login/user", None), 30),
        (("get", "/sys/ha/status", "session-2"), 30),
        (("get", "/sys/ha/status", "session-2"), 30),
    ]


async def test_the_retry_on_the_new_session_is_not_probed_again(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new session is denied too: that -11 goes to the caller, with no
    second probe, logout or login."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "permission_denied"
    assert fmg.sent[mark:] == ENDED_AND_RETRIED


async def test_concurrent_calls_on_an_ended_session_share_one_probe_and_one_login(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    results = await asyncio.gather(*(system_tools.get_ha_status() for _ in range(3)))

    assert [r["status"] for r in results] == ["success"] * 3, results
    sent = methods_and_urls(fmg.sent[mark:])
    assert sent.count(("get", "/sys/status")) == 1
    assert sent.count(("exec", "sys/logout")) == 1
    assert sent.count(("exec", "sys/login/user")) == 1
    assert fmg.sent[mark:].count(("get", "/sys/ha/status", "session-2")) == 3


#: What a tool answers when the ended session held ADOM locks.
LOCKS_LOST = (
    "The FortiManager session ended, and the ADOM locks held through it ended with it: "
    "'branch', 'lab'. Changes in these ADOMs that were not committed are gone. "
    "This request was not sent again."
)


async def test_locks_of_an_ended_session_are_reported_lost_and_not_retried(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The locks went with the session. The caller is told, they leave the
    held-locks list, and the request is not sent again: it may need the lock.
    The new session is logged in, so the next call needs no login."""
    tool_client("session", monkeypatch)
    for adom in ("lab", "branch"):
        assert (await system_tools.lock_adom(adom))["status"] == "success"
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result == {
        "status": "error",
        "error_code": "adom_lock_error",
        "message": LOCKS_LOST + " A new session is logged in. Lock the ADOM again before "
        "changing it.",
    }
    assert adom_locks.held_locks() == []
    assert fmg.sent[mark:] == ENDED_AND_RETRIED[:-1]

    mark = len(fmg.sent)
    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == [("get", "/sys/ha/status", "session-2")]


async def test_lost_locks_stop_only_the_call_that_finds_the_session_ended(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One call finds the session ended and is told of the lost locks. The
    other calls in flight on that session are sent again on the new one,
    which holds no lock."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    results = await asyncio.gather(*(system_tools.get_ha_status() for _ in range(3)))

    assert sorted(r["status"] for r in results) == ["error", "success", "success"], results
    assert [r["error_code"] for r in results if r["status"] == "error"] == ["adom_lock_error"]
    sent = fmg.sent[mark:]
    assert sent.count(("get", "/sys/ha/status", "session-1")) == 3
    assert sent.count(("get", "/sys/ha/status", "session-2")) == 2
    assert methods_and_urls(sent).count(("exec", "sys/login/user")) == 1
    assert adom_locks.held_locks() == []


async def test_lost_locks_are_reported_when_the_new_login_fails(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool_client("session", monkeypatch)
    for adom in ("lab", "branch"):
        assert (await system_tools.lock_adom(adom))["status"] == "success"
    fmg.ended.add("session-1")
    fmg.login = (-22, "Login fail")

    result = await system_tools.get_ha_status()

    assert result == {
        "status": "error",
        "error_code": "adom_lock_error",
        "message": LOCKS_LOST + " Logging in again failed: Login failed - invalid credentials",
    }
    assert adom_locks.held_locks() == []


async def test_a_failed_new_login_is_named_with_the_text_a_tool_shows_for_it(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The status text FortiManager sends with a rejected login is not
    quoted: the lost locks name the failure with the text the same failure
    gets without a lock on record."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")
    fmg.login = (-22, "Login fail for admin from 198.51.100.7 /pm/config/adom/x " + "y" * 400)

    told = await system_tools.get_ha_status()
    alone = await system_tools.get_ha_status()

    assert alone == {
        "status": "error",
        "error_code": "authentication_error",
        "message": "Login failed - invalid credentials",
    }
    assert told["message"].endswith(" Logging in again failed: " + alone["message"]), told
    assert "198.51.100.7" not in told["message"]


async def test_lost_locks_found_by_the_version_read_stop_a_script_call(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A script tool reads the FortiManager version first and falls back to the
    7.0 endpoint when that read fails. When the read is the request that finds
    the session ended, the lost locks go to the caller, and no script request
    goes to a guessed endpoint."""
    client = tool_client("session", monkeypatch)
    monkeypatch.setattr(script_tools, "get_fmg_client", lambda: client)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    result = await script_tools.list_scripts(adom="root")

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["error"]
    assert not [url for _, url, _ in fmg.sent[mark:] if "script" in url]
    assert adom_locks.held_locks() == []


async def test_only_lost_locks_stop_the_version_read(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FortiManager's own lock error, -20055 for a lock another administrator
    holds, is not a lost lock: the version read falls back to the 7.0
    endpoint on it, as on any other error it answers."""
    client = tool_client("session", monkeypatch)
    monkeypatch.setattr(script_tools, "get_fmg_client", lambda: client)
    await client.connect()
    fmg.answers["/sys/status"] = (-20055, "Workspace is locked by another administrator", None)
    mark = len(fmg.sent)

    result = await script_tools.list_scripts(adom="root")

    assert result == {"adom": "root", "count": 0, "total": 0, "scripts": []}
    assert methods_and_urls(fmg.sent[mark:]) == [
        ("get", "/sys/status"),
        ("get", "/dvmdb/adom/root/script"),
    ]


@NO_ANSWER
async def test_a_probe_without_an_answer_keeps_a_live_sessions_lock(
    fmg: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    answer: tuple[int, bytes] | Exception | None,
    told: dict[str, str],
) -> None:
    """The session is alive and the -11 a denial, but the probe gets no
    answer. A logout that reached FortiManager would end the live session
    with its lock, so there is none: the session and the lock on record are
    kept, and the next call goes out on the same session."""
    client = tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    fmg.instead[("session-1", "/sys/status")] = answer
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result == told
    assert adom_locks.held_locks() == ["lab"]
    assert fmg.sent[mark:] == [
        ("get", "/sys/ha/status", "session-1"),
        ("get", "/sys/status", "session-1"),
    ]
    assert "session-1" not in fmg.ended
    assert client.is_connected is True
    assert client.is_reachable is False

    del fmg.answers["/sys/ha/status"]
    mark = len(fmg.sent)
    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == [("get", "/sys/ha/status", "session-1")]
    assert fmg.timeouts[mark:] == [30]
    assert adom_locks.held_locks() == ["lab"]
    assert client.is_reachable is True


async def test_a_denial_from_the_ended_session_is_retried_on_a_newer_one(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The call that found the session ended is cancelled before its logout.
    A second call's request went out on the ended session; while its -11 is
    on the way, a third call opens a new session. The second request was
    never sent on the new session, so it is retried there, not read as a
    denial on it."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    probe_reached, probe_release = threading.Event(), threading.Event()
    fmg.paused["/sys/status"] = (probe_reached, probe_release)
    mark = len(fmg.sent)

    first = asyncio.create_task(system_tools.get_ha_status())
    assert await asyncio.to_thread(probe_reached.wait, 5)
    second = asyncio.create_task(system_tools.get_ha_status())
    for _ in range(10):
        await asyncio.sleep(0)
    request_reached, request_release = threading.Event(), threading.Event()
    del fmg.paused["/sys/status"]
    fmg.paused["/sys/ha/status"] = (request_reached, request_release)
    probe_release.set()
    assert await asyncio.to_thread(request_reached.wait, 5)
    del fmg.paused["/sys/ha/status"]
    third = asyncio.create_task(system_tools.get_ha_status())
    for _ in range(10):
        await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    request_release.set()
    results = await asyncio.gather(second, third)

    assert [r["status"] for r in results] == ["success", "success"], results
    assert ("get", "/sys/status", "session-2") not in fmg.sent[mark:]


#: What a tool answers when the ended session held the lock of 'lab'.
LAB_LOST = {
    "status": "error",
    "error_code": "adom_lock_error",
    "message": "The FortiManager session ended, and the ADOM locks held through it ended with "
    "it: 'lab'. Changes in these ADOMs that were not committed are gone. This request was "
    "not sent again. A new session is logged in. Lock the ADOM again before changing it.",
}
HA_OK = {"status": "success", "data": {}}
COMMIT = ("exec", "/dvmdb/adom/lab/workspace/commit")
#: What commit_adom answers when FortiManager answers the commit OK.
COMMITTED = {"status": "success", "message": "ADOM 'lab' changes committed successfully"}


def lab_locked_client(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, on_demand: bool = True
) -> FortiManagerClient:
    """A client as the server holds it, with 'lab' locked on session-1."""
    client = FortiManagerClient(host=HOST, connect_on_demand=on_demand, **AUTH["session"])
    monkeypatch.setattr(system_tools, "get_fmg_client", lambda: client)
    monkeypatch.setattr(server, "_fmg_client", client)
    return client


ON_DEMAND = pytest.mark.parametrize("on_demand", [True, False], ids=["on-demand", "connected"])


@ON_DEMAND
async def test_without_a_cancel_the_call_that_finds_the_session_ended_is_told(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, on_demand: bool
) -> None:
    """The control for the cancels below. The commit after the notice goes to
    the new session, and the server's stop logs that session out and sends
    no unlock."""
    client = lab_locked_client(fmg, monkeypatch, on_demand)
    await client.connect()
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")

    assert await system_tools.get_ha_status() == LAB_LOST
    assert adom_locks.held_locks() == []

    mark = len(fmg.sent)
    assert await system_tools.commit_adom("lab") == {
        "status": "success",
        "message": "ADOM 'lab' changes committed successfully",
    }
    assert fmg.sent[mark:] == [(*COMMIT, "session-2")]

    mark = len(fmg.sent)
    await server._stop_fmg_client(None)
    assert fmg.sent[mark:] == [("exec", "sys/logout", "session-2")]


#: Where in ENDED_AND_RETRIED the call that finds the session ended is
#: cancelled, the locks on record right after the cancel, what the next call
#: (a commit) answers and sends, and the session the client uses from then
#: on. A login cancelled on its way opens a session the client never uses.
CANCEL_POINTS = pytest.mark.parametrize(
    ("index", "held_after_cancel", "commit", "commit_sends", "session"),
    [
        (
            0,
            ["lab"],
            LAB_LOST,
            [
                (*COMMIT, "session-1"),
                ("get", "/sys/status", "session-1"),
                ("exec", "sys/logout", "session-1"),
                ("exec", "sys/login/user", None),
            ],
            "session-2",
        ),
        (
            1,
            ["lab"],
            LAB_LOST,
            [
                (*COMMIT, "session-1"),
                ("get", "/sys/status", "session-1"),
                ("exec", "sys/logout", "session-1"),
                ("exec", "sys/login/user", None),
            ],
            "session-2",
        ),
        (
            2,
            [],
            COMMITTED,
            [("exec", "sys/login/user", None), (*COMMIT, "session-2")],
            "session-2",
        ),
        (
            3,
            [],
            COMMITTED,
            [("exec", "sys/login/user", None), (*COMMIT, "session-3")],
            "session-3",
        ),
    ],
    ids=["request", "probe", "logout", "login"],
)


@ON_DEMAND
@CANCEL_POINTS
async def test_a_call_cancelled_in_the_relogin_leaves_no_lock_of_the_ended_session(
    fmg: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    on_demand: bool,
    index: int,
    held_after_cancel: list[str],
    commit: dict[str, str],
    commit_sends: list[tuple[str, str, str | None]],
    session: str,
) -> None:
    """The call that finds the session ended is cancelled while one of its
    requests is on the wire. It ends cancelled. In the request or the probe,
    the session is not known to have ended yet: its lock stays on record, and
    the next call, a commit, finds the session ended and is told. In the
    logout or the login, the lock has left the record already and no call is
    told: the commit goes to the new session, where FortiManager answers OK
    and commits nothing. Either way the server's stop sends no unlock for a
    lock the new session never took."""
    client = lab_locked_client(fmg, monkeypatch, on_demand)
    await client.connect()
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")
    url = ENDED_AND_RETRIED[index][1]
    reached, release = threading.Event(), threading.Event()
    fmg.paused[url] = (reached, release)
    mark = len(fmg.sent)

    first = asyncio.create_task(system_tools.get_ha_status())
    assert await asyncio.to_thread(reached.wait, 5)
    del fmg.paused[url]
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    release.set()

    assert fmg.sent[mark:] == ENDED_AND_RETRIED[: index + 1]
    assert adom_locks.held_locks() == held_after_cancel

    mark = len(fmg.sent)
    assert await system_tools.commit_adom("lab") == commit
    assert fmg.sent[mark:] == commit_sends
    assert adom_locks.held_locks() == []

    mark = len(fmg.sent)
    assert await system_tools.get_ha_status() == HA_OK
    assert fmg.sent[mark:] == [("get", "/sys/ha/status", session)]

    mark = len(fmg.sent)
    await server._stop_fmg_client(None)
    assert fmg.sent[mark:] == [("exec", "sys/logout", session)]


class PausedAt(Sessions):
    """Sessions that hold the request with index ``at`` in ``sent``.

    It waits until ``release`` is set, and ``paused`` names it.
    """

    def __init__(self) -> None:
        super().__init__()
        self.at: int | None = None
        self.reached, self.release = threading.Event(), threading.Event()
        self.paused_url: str | None = None

    def send(
        self, request: requests.PreparedRequest, timeout: float | None = None
    ) -> requests.Response:
        if len(self.sent) == self.at:
            self.paused_url = json.loads(request.body or b"{}")["params"][0]["url"]
            self.reached.set()
            self.release.wait(5)
        return super().send(request, timeout)


async def test_random_cancels_in_the_relogin_leave_no_lock_and_send_no_unlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Seeded rounds. One to three calls find the session ended; the wire
    holds one of the requests that follow, a call may arrive while it is
    held, and one of the calls in flight is cancelled. Then a commit and a
    read follow, and the server stops. In every round: nothing hangs, the
    cancelled call ends cancelled, no lock stays on record, and the stop
    logs out the session in use and sends no unlock."""
    rng = random.Random(20261221)
    for round_no in range(200):
        adom_locks._reset()
        fmg = PausedAt()
        monkeypatch.setattr(
            requests.adapters.HTTPAdapter,
            "send",
            lambda adapter, request, fmg=fmg, **kwargs: fmg.send(request, kwargs.get("timeout")),
        )
        client = lab_locked_client(fmg, monkeypatch, rng.random() < 0.5)
        await client.connect()
        assert (await system_tools.lock_adom("lab"))["status"] == "success"
        fmg.ended.add("session-1")
        mark = len(fmg.sent)
        fmg.at = mark + rng.randrange(9)
        calls = [
            asyncio.create_task(system_tools.get_ha_status()) for _ in range(rng.randint(1, 3))
        ]
        cancelled = None
        try:
            for _ in range(5000):
                if fmg.reached.is_set() or all(c.done() for c in calls):
                    break
                await asyncio.sleep(0.001)
            if fmg.reached.is_set():
                if rng.random() < 0.5:
                    calls.append(asyncio.create_task(system_tools.get_ha_status()))
                    for _ in range(10):
                        await asyncio.sleep(0)
                running = [c for c in calls if not c.done()]
                if running:
                    cancelled = rng.choice(running)
                    cancelled.cancel()
        finally:
            fmg.release.set()
        results = await asyncio.wait_for(asyncio.gather(*calls, return_exceptions=True), 5)
        fmg.at = None
        commit = await asyncio.wait_for(system_tools.commit_adom("lab"), 5)
        after = await asyncio.wait_for(system_tools.get_ha_status(), 5)
        stop_mark = len(fmg.sent)
        await asyncio.wait_for(server._stop_fmg_client(None), 5)

        where = f"round {round_no}: held {fmg.paused_url}, results {results}, commit {commit}"
        for call, result in zip(calls, results, strict=True):
            if call is cancelled:
                assert isinstance(result, asyncio.CancelledError), where
            else:
                assert isinstance(result, dict), where
        assert after == HA_OK, where
        assert adom_locks.held_locks() == [], where
        session = f"session-{fmg.opened}"
        assert fmg.sent[stop_mark:] == [("exec", "sys/logout", session)], where
