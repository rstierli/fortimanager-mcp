"""A -11 on a request made with a session: is the session still alive?

FortiManager answers -11 "No permission for the resource" both to a request on
a session that has ended and to a request a live session may not make. A live
session's next ``GET /sys/status`` answers 0 and its ADOM lock is still held;
an ended session answers -11 to everything. Logging a session out drops its
ADOM lock and discards its uncommitted changes. All measured on FortiManager
8.0.2 (#139).
"""

import json
from collections.abc import Iterator
from typing import Any

import pytest
import requests

from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import system_tools
from fortimanager_mcp.utils import adom_locks
from tests.appliance_wire import Wire, _response, new_client

DENIED = (-11, "No permission for the resource", None)
#: What a tool answers for a -11 with the server's text for it.
SHARED_TEXT = "No permission for the resource (or the session expired)"


class Sessions(Wire):
    """A Wire with sessions: each login opens a new one, a logout ends it.

    A request on an ended session is answered -11, whatever it asks. A
    (session, url) pair in ``silent`` gets no answer, or the page it maps to.
    """

    def __init__(self) -> None:
        super().__init__()
        self.opened = 0
        self.ended: set[str] = set()
        self.silent: dict[tuple[str, str], tuple[int, bytes] | None] = {}
        #: (method, url, session) of every request sent, in order.
        self.sent: list[tuple[str, str, str | None]] = []

    def send(self, request: requests.PreparedRequest) -> requests.Response:
        call = json.loads(request.body or b"{}")
        url = call["params"][0]["url"]
        sid = call.get("session")
        self.sent.append((call["method"], url, sid))
        if url == "sys/login/user":
            self.opened += 1
            self.session = f"session-{self.opened}"
        elif (sid, url) in self.silent:
            page = self.silent[(sid, url)]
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
        lambda adapter, request, **kwargs: answering.send(request),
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
