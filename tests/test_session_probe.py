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
import threading
from collections.abc import Iterator
from typing import Any

import pytest
import requests

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import script_tools, system_tools
from fortimanager_mcp.utils import adom_locks
from tests.appliance_wire import Wire, _response, new_client

DENIED = (-11, "No permission for the resource", None)
#: What a tool answers for a -11 with the server's text for it.
SHARED_TEXT = "No permission for the resource (or the session expired)"


class Sessions(Wire):
    """A Wire with sessions: each login opens a new one, a logout ends it.

    A request on an ended session is answered -11, whatever it asks. A
    (session, url) pair in ``instead`` gets no answer (None), or the
    (HTTP status, body) it maps to in place of FortiManager's answer. A
    request to a url in ``paused`` sets the first event and is answered once
    the second is set.
    """

    def __init__(self) -> None:
        super().__init__()
        self.opened = 0
        self.ended: set[str] = set()
        self.instead: dict[tuple[str, str], tuple[int, bytes] | None] = {}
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


#: A probe FortiManager does not answer: the connection fails, or something
#: in front of it answers with a page that is not JSON.
NO_ANSWER = pytest.mark.parametrize(
    "answer", [None, (502, b"<html><body>502 Bad Gateway</body></html>")], ids=["none", "page"]
)


@NO_ANSWER
async def test_a_probe_without_an_answer_is_an_ended_session(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, answer: tuple[int, bytes] | None
) -> None:
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.instead[("session-1", "/sys/status")] = answer
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == ENDED_AND_RETRIED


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
    way goes out before the logout, with the configured timeout: the short
    one is set inside the request lock, for the logout alone."""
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
        (("get", "/sys/status", "session-1"), 30),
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
        "message": LOCKS_LOST + " Logging in again failed: FortiManager login failed: Login fail",
    }
    assert adom_locks.held_locks() == []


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


async def test_a_probe_without_an_answer_drops_a_live_sessions_lock(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pinned as it is, an open question for the maintainer: no answer to the
    probe counts as an ended session, also when the session was alive and
    the -11 a denial. Here the logout reaches FortiManager and ends the live
    session with its lock; the caller is told the lock is lost."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    fmg.instead[("session-1", "/sys/status")] = None
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert adom_locks.held_locks() == []
    assert fmg.sent[mark:] == ENDED_AND_RETRIED[:-1]
    assert "session-1" in fmg.ended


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


async def test_calls_waiting_on_a_rejected_new_login_share_it(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three calls meet the ended session at once and a fourth comes during
    the new login, which FortiManager rejects. One login goes out and all
    four get its error: a login each would pass FortiManager's default
    lockout threshold of three. A call after the failure logs in itself."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.login = (-22, "Login fail")
    reached, release = threading.Event(), threading.Event()
    fmg.paused["sys/login/user"] = (reached, release)
    mark = len(fmg.sent)

    calls = [asyncio.create_task(system_tools.get_ha_status()) for _ in range(3)]
    assert await asyncio.to_thread(reached.wait, 5)
    calls.append(asyncio.create_task(system_tools.get_ha_status()))
    for _ in range(10):
        await asyncio.sleep(0)
    del fmg.paused["sys/login/user"]
    release.set()
    results = await asyncio.gather(*calls)

    assert [r["error_code"] for r in results] == ["authentication_error"] * 4, results
    assert methods_and_urls(fmg.sent[mark:]).count(("exec", "sys/login/user")) == 1

    fmg.login = (0, "OK")
    mark = len(fmg.sent)
    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result
    assert methods_and_urls(fmg.sent[mark:]) == [
        ("exec", "sys/login/user"),
        ("get", "/sys/ha/status"),
    ]


async def test_calls_retrying_after_a_rejected_new_login_share_it(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two reads went out on the session and got no answer, so they wait to
    be retried. Meanwhile another call finds the session ended, and the new
    login is rejected. The two retries find no session and share that
    login's error: one login in all, not one more per retry."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.instead[("session-1", "/dvmdb/adom")] = None
    fmg.login = (-22, "Login fail")
    mark = len(fmg.sent)

    results = await asyncio.gather(
        system_tools.list_adoms(), system_tools.list_adoms(), system_tools.get_ha_status()
    )

    assert [r["error_code"] for r in results] == ["authentication_error"] * 3, results
    assert methods_and_urls(fmg.sent[mark:]).count(("exec", "sys/login/user")) == 1


async def test_calls_waiting_on_a_failed_reconnect_share_it(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With an API token, two calls are denied at once and each reconnects.
    The second waits while the first one's check of the token is refused:
    it gets that error, and no second check of the token goes out."""
    client = tool_client("token", monkeypatch)
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    fmg.answers["/sys/status"] = DENIED
    mark = len(fmg.sent)

    results = await asyncio.gather(system_tools.get_ha_status(), system_tools.get_ha_status())

    assert [r["error_code"] for r in results] == ["authentication_error"] * 2, results
    assert methods_and_urls(fmg.sent[mark:]) == [
        ("get", "/sys/ha/status"),
        ("get", "/sys/ha/status"),
        ("get", "/sys/status"),
    ]


async def test_a_direct_connect_after_a_failed_new_login_leaves_no_stale_error(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new login after an ended session is rejected. A caller of the
    client then connects with connect() itself (as ``async with`` does),
    which opens a session at the same reconnect generation. A later -11 on
    that live session gets a check of the session and is a denial, not the
    old login error."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.login = (-22, "Login fail")
    assert (await system_tools.get_ha_status())["error_code"] == "authentication_error"
    fmg.login = (0, "OK")
    await client.connect()
    fmg.answers["/sys/ha/status"] = DENIED
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result == {
        "status": "error",
        "error_code": "permission_denied",
        "message": "No permission for the resource",
    }
    assert methods_and_urls(fmg.sent[mark:]) == [("get", "/sys/ha/status"), ("get", "/sys/status")]


async def test_a_failed_new_login_is_not_the_answer_for_a_later_session(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new login after an ended session is rejected; the next call logs
    in. A -11 on that live session later gets a check of the session and is
    a denial, not the old login error."""
    client = tool_client("session", monkeypatch)
    await client.connect()
    fmg.ended.add("session-1")
    fmg.login = (-22, "Login fail")
    assert (await system_tools.get_ha_status())["error_code"] == "authentication_error"
    fmg.login = (0, "OK")
    assert (await system_tools.get_ha_status())["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    mark = len(fmg.sent)

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "permission_denied", result
    assert methods_and_urls(fmg.sent[mark:]) == [("get", "/sys/ha/status"), ("get", "/sys/status")]
