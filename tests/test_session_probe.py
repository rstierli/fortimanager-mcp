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
from fortimanager_mcp.tools import (
    dvm_tools,
    object_tools,
    policy_tools,
    script_tools,
    sdwan_tools,
    system_tools,
)
from fortimanager_mcp.utils import adom_locks, install_gate, install_preview, task_guard
from fortimanager_mcp.utils.errors import ADOMLockError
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
    the second is set. The first request to a url in ``ends_at`` ends its
    session before it is answered.
    """

    def __init__(self) -> None:
        super().__init__()
        self.opened = 0
        self.ended: set[str] = set()
        self.instead: dict[tuple[str, str], tuple[int, bytes] | None] = {}
        self.paused: dict[str, tuple[threading.Event, threading.Event]] = {}
        self.ends_at: set[str] = set()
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
        if url in self.ends_at and sid is not None:
            self.ends_at.discard(url)
            self.ended.add(sid)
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


@pytest.fixture(autouse=True)
def _no_previews_task_slots_or_protocol_codes() -> Iterator[None]:
    def reset() -> None:
        install_gate._reset()
        task_guard._reset()
        object_tools._TCP_UDP_PROTOCOL_CACHE.clear()

    reset()
    yield
    reset()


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
    await lock_then_end(fmg)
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


# -- Lost locks: every caller is told, and nothing goes out until one is ------

DEVICES = [{"name": "fw1", "vdom": "root"}]
PACKAGE = "/pm/pkg/adom/lab/default"
#: The requests up to the new login when the session that held the locks
#: ended under a call whose first request was ``first``.
ENDED_UNDER = [
    ("get", "/sys/status", "session-1"),
    ("exec", "sys/logout", "session-1"),
    ("exec", "sys/login/user", None),
]


def tools_client(monkeypatch: pytest.MonkeyPatch, *modules: Any) -> FortiManagerClient:
    """A session client that system_tools and ``modules`` answer with."""
    client = tool_client("session", monkeypatch)
    for module in modules:
        monkeypatch.setattr(module, "get_fmg_client", lambda: client)
    return client


async def lock_then_end(fmg: Sessions) -> None:
    """lock_adom('lab') through the tool, then FortiManager ends the session."""
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.ended.add("session-1")


async def test_a_preview_whose_fingerprint_read_meets_lost_locks_is_not_recorded(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """preview_install reads the package revision first and goes on without it
    when that read fails. Here that read finds the session ended with a lock
    on record. The preview fails with adom_lock_error and is not recorded,
    so an install after the package changed is refused."""
    tools_client(monkeypatch, policy_tools)
    fmg.answers[PACKAGE] = (0, "OK", {"name": "default", "obj ver": 5})
    fmg.answers["/securityconsole/install/preview"] = (0, "OK", {"task": 77})
    fmg.answers["/task/task/77"] = (0, "OK", {"id": 77, "state": 4, "percent": 100})
    fmg.answers["/securityconsole/install/package"] = (0, "OK", {"task": 78})
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    result = await policy_tools.preview_install(adom="lab", package="default", devices=DEVICES)

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert fmg.sent[mark:] == [("get", PACKAGE, "session-1"), *ENDED_UNDER]

    fmg.answers[PACKAGE] = (0, "OK", {"name": "default", "obj ver": 6})
    mark = len(fmg.sent)
    result = await system_tools.install_package(adom="lab", package="default", devices=DEVICES)

    assert result["error"] == "preview_required", result
    assert ("exec", "/securityconsole/install/package") not in methods_and_urls(fmg.sent[mark:])


async def test_a_service_create_after_its_protocol_probe_met_lost_locks_is_not_sent(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """create_service_tcp_udp reads predefined services first and goes on
    past a failed read. The first read finds the session ended with a lock
    on record: nothing goes out on the new session, the create included."""
    tools_client(monkeypatch, object_tools)
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    result = await object_tools.create_service_tcp_udp(
        adom="lab", name="svc-1", tcp_portrange="8443"
    )

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert fmg.sent[mark:] == [
        ("get", "/pm/config/adom/lab/obj/firewall/service/custom/ALL_TCP", "session-1"),
        *ENDED_UNDER,
    ]
    assert adom_locks.held_locks() == []


async def test_a_model_device_add_after_its_lookup_met_lost_locks_is_not_sent(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """add_model_device looks the name up first and goes on when the lookup
    fails. That lookup finds the session ended with a lock on record: the add
    is not sent, and the caller gets adom_lock_error."""
    tools_client(monkeypatch, dvm_tools)
    fmg.answers["/dvmdb/adom/lab/device/branch9"] = (-3, "Object does not exist", None)
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    result = await dvm_tools.add_model_device(
        adom="lab", name="branch9", serial_number="FGVM00TM00000009", confirm=True
    )

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert ("exec", "/dvm/cmd/add/device") not in methods_and_urls(fmg.sent[mark:])


async def test_every_call_in_flight_is_told_of_the_lost_locks(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three calls meet the ended session at once: a read, a write in the
    locked ADOM and its commit. Each is told, nothing is sent on the new
    session, and the call after them goes out."""
    tools_client(monkeypatch, object_tools)
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    results = await asyncio.gather(
        system_tools.get_ha_status(),
        object_tools.create_address_host(adom="lab", name="host-1", ip="192.0.2.10"),
        system_tools.commit_adom("lab"),
    )

    assert [r.get("error_code") for r in results] == ["adom_lock_error"] * 3, results
    assert all("'lab'" in r["message"] for r in results)
    assert fmg.sent[mark:] == [
        ("get", "/sys/ha/status", "session-1"),
        ("add", "/pm/config/adom/lab/obj/firewall/address", "session-1"),
        ("exec", "/dvmdb/adom/lab/workspace/commit", "session-1"),
        *ENDED_UNDER,
    ]

    mark = len(fmg.sent)
    assert (await system_tools.get_ha_status())["status"] == "success"
    assert fmg.sent[mark:] == [("get", "/sys/ha/status", "session-2")]


async def cancel_in_the_new_login(fmg: Sessions, at: str) -> None:
    """Run get_ha_status, cancel it while the request to ``at`` is on the wire,
    then let that request finish (its thread runs on, see _run_fmg_call)."""
    reached, release = threading.Event(), threading.Event()
    fmg.paused[at] = (reached, release)
    call = asyncio.create_task(system_tools.get_ha_status())
    assert await asyncio.to_thread(reached.wait, 5)
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    del fmg.paused[at]
    release.set()


@pytest.mark.parametrize(
    ("live", "at"),
    [(False, "sys/logout"), (False, "sys/login/user"), (True, "sys/logout")],
    ids=["ended-cancelled-in-logout", "ended-cancelled-in-login", "unanswered-cancelled-in-logout"],
)
async def test_after_a_cancelled_new_login_the_next_call_is_told(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, live: bool, at: str
) -> None:
    """The call that found the session ended is cancelled while it logs out
    or logs in. The locks are off the list from the moment the session was
    found ended, and the next call is told before anything is sent. In the
    third case the session was alive and only the check went unanswered,
    which counts as ended (an open question in this pull request)."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    if live:
        fmg.answers["/sys/ha/status"] = DENIED
        fmg.instead[("session-1", "/sys/status")] = None
    else:
        fmg.ended.add("session-1")

    await cancel_in_the_new_login(fmg, at)

    assert adom_locks.held_locks() == []
    fmg.answers.pop("/sys/ha/status", None)
    mark = len(fmg.sent)
    result = await system_tools.get_ha_status()

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert fmg.sent[mark:] == []

    result = await system_tools.get_ha_status()

    assert result["status"] == "success", result


async def test_lock_adom_is_refused_once_like_any_other_request(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While the lost locks are untold, lock_adom is told too, not sent; the
    next one goes out on a new session."""
    tool_client("session", monkeypatch)
    await lock_then_end(fmg)
    await cancel_in_the_new_login(fmg, "sys/logout")

    result = await system_tools.lock_adom("lab")

    assert result["error_code"] == "adom_lock_error", result
    assert adom_locks.held_locks() == []
    mark = len(fmg.sent)

    result = await system_tools.lock_adom("lab")

    assert result["status"] == "success", result
    assert fmg.sent[mark:] == [
        ("exec", "sys/login/user", None),
        ("exec", "/dvmdb/adom/lab/workspace/lock", "session-2"),
    ]
    assert adom_locks.held_locks() == ["lab"]


async def test_a_read_that_puts_the_notice_into_unverified_has_told_the_caller(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """get_device_bgp_status puts each failed read into ``unverified``. The
    whole notice is in the result, so the caller has been told and the next
    call goes out."""
    tools_client(monkeypatch, sdwan_tools)
    fmg.answers["/sys/proxy/json"] = (
        0,
        "OK",
        [{"response": {"results": []}, "status": {"code": 0, "message": "OK"}}],
    )
    await lock_then_end(fmg)

    result = await sdwan_tools.get_device_bgp_status(adom="lab", device="branch1")

    assert any("'lab'" in line and "ended with it" in line for line in result["unverified"])
    assert (await system_tools.get_ha_status())["status"] == "success"


@pytest.mark.parametrize("cancelled", [False, True], ids=["returned", "cancelled"])
async def test_a_staged_preview_release_does_not_count_as_telling(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, cancelled: bool
) -> None:
    """The release of a staged preview turns its error into a warning that
    may be dropped, or only logs it when its tool call was cancelled. Either
    way the caller may not have been told, so the next call is."""
    client = tool_client("session", monkeypatch)
    await lock_then_end(fmg)
    await cancel_in_the_new_login(fmg, "sys/logout")

    release = asyncio.create_task(
        install_preview.release_staged_preview(client, "lab", 77, DEVICES)
    )
    if cancelled:
        await asyncio.sleep(0)
        release.cancel()
        with pytest.raises(asyncio.CancelledError):
            await release
        for _ in range(5):
            await asyncio.sleep(0)
    else:
        assert "'lab'" in str(await release)

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "adom_lock_error", result


async def test_an_install_whose_preview_check_meets_lost_locks_names_them(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """install_package reads the preview task before it installs and refuses
    as unverified when that read fails, with no request after it. That read
    finds the session ended with a lock on record: the caller gets
    adom_lock_error, and no install goes out."""
    tools_client(monkeypatch, policy_tools)
    fmg.answers[PACKAGE] = (0, "OK", {"name": "default", "obj ver": 5})
    fmg.answers["/securityconsole/install/preview"] = (0, "OK", {"task": 77})
    fmg.answers["/task/task/77"] = (0, "OK", {"id": 77, "state": 4, "percent": 100})
    fmg.answers["/securityconsole/install/package"] = (0, "OK", {"task": 78})
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    previewed = await policy_tools.preview_install(adom="lab", package="default", devices=DEVICES)
    assert previewed["status"] == "success", previewed
    fmg.ended.add("session-1")
    mark = len(fmg.sent)

    result = await system_tools.install_package(adom="lab", package="default", devices=DEVICES)

    assert result["error_code"] == "adom_lock_error", result
    assert "'lab'" in result["message"]
    assert fmg.sent[mark:] == [("get", "/task/task/77", "session-1"), *ENDED_UNDER]


async def test_the_package_fingerprint_passes_lost_locks_on(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fingerprint a preview is recorded with is None when the package
    read fails, and the install gate then has no revision to compare. Lost
    ADOM locks are not such a failure: the read passes them on, so the
    preview does not depend on a later request to fail."""
    client = tool_client("session", monkeypatch)
    fmg.answers[PACKAGE] = (0, "OK", {"name": "default", "obj ver": 5})
    await lock_then_end(fmg)

    with pytest.raises(ADOMLockError, match="'lab'"):
        await install_gate.preview_fingerprint(client, "lab", "default")


async def test_the_service_probe_stops_at_lost_locks(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The protocol probe of create_service_tcp_udp tries the next service
    name after most errors. Lost ADOM locks stop it at the first one, as a
    failed login does: every further read would be refused the same way."""
    client = tools_client(monkeypatch, object_tools)
    reads: list[str] = []
    read = client.get_service

    async def counted(adom: str, name: str) -> Any:
        reads.append(name)
        return await read(adom, name)

    monkeypatch.setattr(client, "get_service", counted)
    await lock_then_end(fmg)

    result = await object_tools.create_service_tcp_udp(
        adom="lab", name="svc-1", tcp_portrange="8443"
    )

    assert result["error_code"] == "adom_lock_error", result
    assert reads == ["ALL_TCP"]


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


#: What the caller is told when FortiManager did not confirm that the
#: session ended: it may still hold the session and its locks.
UNCONFIRMED = (
    "The FortiManager session is counted as ended, and the ADOM locks held through it "
    "left the held-locks list: 'lab'. FortiManager did not confirm that the session ended, "
    "so it may keep the session and these locks until the session times out; until then "
    "lock_adom may answer that another administrator holds the lock. Changes in these "
    "ADOMs that were not committed cannot be committed from a new session. "
    "This request was not sent again. A new session is logged in. Lock the ADOM again "
    "before changing it."
)


@pytest.mark.parametrize(
    ("check", "logout", "confirmed"),
    [
        ("none", "none", False),
        ("none", "page", False),
        ("none", "answered", True),
        ("minus-11", "none", True),
    ],
    ids=["neither-answered", "logout-answered-by-a-page", "logout-answered", "check-minus-11"],
)
async def test_lost_locks_say_whether_fortimanager_confirmed_the_end(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch, check: str, logout: str, confirmed: bool
) -> None:
    """A -11 to the check, or an answered logout, confirms that the session
    and its locks ended. With neither, FortiManager may still hold the
    session and its lock until the session times out (which outcomes count
    as an ended session is unchanged). A page that is not JSON, such as a
    proxy's 502, is not FortiManager's answer to the logout."""
    tool_client("session", monkeypatch)
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    fmg.answers["/sys/ha/status"] = DENIED
    if check == "none":
        fmg.instead[("session-1", "/sys/status")] = None
    else:
        fmg.answers["/sys/status"] = DENIED
    if logout == "none":
        fmg.instead[("session-1", "sys/logout")] = None
    elif logout == "page":
        fmg.instead[("session-1", "sys/logout")] = (502, b"<html><body>502</body></html>")

    result = await system_tools.get_ha_status()

    assert result["error_code"] == "adom_lock_error", result
    if confirmed:
        assert result["message"].startswith(LOCKS_LOST.replace("'branch', 'lab'", "'lab'"))
    else:
        assert result["message"] == UNCONFIRMED
    assert adom_locks.held_locks() == []


async def test_a_retry_of_a_request_sent_on_the_session_that_lost_the_locks_is_refused(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read went out on the ended session and got no answer, so it waits to
    be retried. Meanwhile another call finds the session ended with a lock
    on record, and its result names the lock. The retry is refused too: the
    read's caller has not been told."""
    tool_client("session", monkeypatch)
    await lock_then_end(fmg)
    fmg.instead[("session-1", "/sys/ha/status")] = None
    mark = len(fmg.sent)

    commit, read = await asyncio.gather(
        system_tools.commit_adom("lab"), system_tools.get_ha_status()
    )

    assert commit["error_code"] == "adom_lock_error", commit
    assert read["error_code"] == "adom_lock_error", read
    assert "'lab'" in read["message"]
    assert fmg.sent[mark:] == [
        ("exec", "/dvmdb/adom/lab/workspace/commit", "session-1"),
        ("get", "/sys/ha/status", "session-1"),
        *ENDED_UNDER,
    ]


async def test_a_waiter_that_swallows_the_notice_is_told_again(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read and add_model_device meet the ended session at once. The read
    runs the new login and its result names the lock first. The lookup of
    add_model_device got its -11 on the ended session too, and the tool
    swallows the error of that lookup: its next requests are refused as
    well, so neither its serial lookup nor its add goes out."""
    tools_client(monkeypatch, dvm_tools)
    fmg.answers["/dvmdb/adom/lab/device/branch9"] = (-3, "Object does not exist", None)
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    read, add = await asyncio.gather(
        system_tools.get_ha_status(),
        dvm_tools.add_model_device(
            adom="lab", name="branch9", serial_number="FGVM00TM00000009", confirm=True
        ),
    )

    assert read["error_code"] == "adom_lock_error", read
    assert add["error_code"] == "adom_lock_error", add
    after = methods_and_urls(fmg.sent[mark:])
    assert ("get", "/dvmdb/adom/lab/device") not in after
    assert ("exec", "/dvm/cmd/add/device") not in after
    assert ("get", "/dvmdb/adom/lab/device/branch9", "session-1") in fmg.sent[mark:]


async def test_a_bulk_delete_stops_at_lost_locks(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """delete_firewall_policies_bulk deletes one policy at a time and lists
    the ones that failed. When the first delete meets the ended session with
    a lock on record, no further delete goes out: they would be sent without
    the lock. The call ends with adom_lock_error and lists what was done."""
    tools_client(monkeypatch, policy_tools)
    await lock_then_end(fmg)
    mark = len(fmg.sent)

    result = await policy_tools.delete_firewall_policies_bulk(
        adom="lab", package="default", policyids=[1, 2, 3]
    )

    assert result["status"] == "error", result
    assert result["error_code"] == "adom_lock_error"
    assert "'lab'" in result["message"]
    assert result["deleted"] == []
    assert fmg.sent[mark:] == [
        ("delete", "/pm/config/adom/lab/pkg/default/firewall/policy/1", "session-1"),
        *ENDED_UNDER,
    ]


async def test_the_install_on_restore_of_a_clone_stops_at_lost_locks(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """clone_package copies each policy's install-on targets back into the
    clone, one policy at a time. The session ends at the first of them, with
    a lock on record: no further restore goes out, and the call ends with
    adom_lock_error instead of success."""
    tools_client(monkeypatch, policy_tools)
    fmg.answers["/pm/pkg/adom/lab/clone1"] = (-3, "Object does not exist", None)
    fmg.answers["/pm/config/adom/lab/pkg/default/firewall/policy"] = (
        0,
        "OK",
        [
            {"policyid": 1, "scope member": [{"name": "fw1", "vdom": "root"}]},
            {"policyid": 2, "scope member": [{"name": "fw2", "vdom": "root"}]},
        ],
    )
    fmg.answers["/securityconsole/package/clone"] = (0, "OK", {"task": 90})
    fmg.answers["/task/task/90"] = (0, "OK", {"id": 90, "state": 4, "percent": 100})
    assert (await system_tools.lock_adom("lab"))["status"] == "success"
    first_restore = "/pm/config/adom/lab/pkg/clone1/firewall/policy/1"
    fmg.ends_at.add(first_restore)
    mark = len(fmg.sent)

    result = await policy_tools.clone_package(adom="lab", package="default", new_name="clone1")

    assert result["status"] == "error", result
    assert result["error_code"] == "adom_lock_error"
    assert "'lab'" in result["message"]
    assert result["policy_targets_restored"] == []
    restores = [s for s in fmg.sent[mark:] if s[0] == "update"]
    assert restores == [("update", first_restore, "session-1")]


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


async def test_a_request_refused_before_it_was_sent_says_so(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a call was cancelled during the logout, the next call is told
    before its request goes out: the notice says the request was not sent,
    not that it was not sent again."""
    tool_client("session", monkeypatch)
    await lock_then_end(fmg)
    await cancel_in_the_new_login(fmg, "sys/logout")

    result = await system_tools.get_ha_status()

    assert result["message"] == (
        "The FortiManager session ended, and the ADOM locks held through it ended with it: "
        "'lab'. Changes in these ADOMs that were not committed are gone. "
        "This request was not sent. Lock the ADOM again before changing it."
    )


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


async def test_calls_waiting_on_a_rejected_new_login_with_a_lock_are_told_of_the_lock(
    fmg: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lock is on record, three calls meet the ended session at once, and
    the new login is rejected. Each of the three is told of the lost lock,
    not only of the failed login, and one login goes out."""
    tool_client("session", monkeypatch)
    await lock_then_end(fmg)
    fmg.login = (-22, "Login fail")
    mark = len(fmg.sent)

    results = await asyncio.gather(*(system_tools.get_ha_status() for _ in range(3)))

    assert [r["error_code"] for r in results] == ["adom_lock_error"] * 3, results
    assert all("'lab'" in r["message"] for r in results)
    assert methods_and_urls(fmg.sent[mark:]).count(("exec", "sys/login/user")) == 1
