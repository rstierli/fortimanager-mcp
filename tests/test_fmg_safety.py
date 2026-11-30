"""FMG-specific safety additions (bundle D of #11).

Covers the preview-before-install gate, ADOM lock tracking + shutdown
release, and per-item bulk delete reporting.
"""

import asyncio
import threading
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import fortimanager_mcp.server as server
from fortimanager_mcp.api.client import FortiManagerClient
from fortimanager_mcp.tools import policy_tools, system_tools
from fortimanager_mcp.utils import adom_locks, install_gate, task_guard
from fortimanager_mcp.utils.config import get_settings

DEVICES = [{"name": "FGT1", "vdom": "root"}]


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Isolated registries + settings per test."""
    monkeypatch.setenv("FORTIMANAGER_HOST", "test.example.com")
    get_settings.cache_clear()
    install_gate._reset()
    adom_locks._reset()
    task_guard._reset()
    yield
    install_gate._reset()
    adom_locks._reset()
    task_guard._reset()
    get_settings.cache_clear()


def _client(**methods: Any) -> MagicMock:
    client = MagicMock()
    for name, value in methods.items():
        setattr(client, name, AsyncMock(**value) if isinstance(value, dict) else value)
    return client


def _preview_flow() -> dict[str, Any]:
    """Client methods for a preview that stages as task 3 and renders as task 9."""
    return {
        "install_package": {"return_value": {"task": 3}},
        "install_preview": {"return_value": {"task": 9}},
        "get_task": {"return_value": {"state": 4}},
        "get_preview_result": {"return_value": {"message": "[]"}},
        "cancel_install": {"return_value": {}},
        # A build with the staged preview (preview_taskid scopes the release).
        "_detect_version": {"return_value": (8, 0, 2)},
    }


async def _install(client: MagicMock, preview: bool = False) -> dict[str, Any]:
    with patch.object(system_tools, "get_fmg_client", return_value=client):
        return await system_tools.install_package(
            adom="root", package="default", devices=DEVICES, preview=preview
        )


class TestInstallGateRegistry:
    @pytest.mark.asyncio
    async def test_record_find_consume(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        assert install_gate.find_preview("root", "default", DEVICES) == 7
        install_gate.consume_preview("root", "default", DEVICES)
        assert install_gate.find_preview("root", "default", DEVICES) is None

    @pytest.mark.asyncio
    async def test_scope_key_is_order_insensitive(self) -> None:
        two = [{"name": "B", "vdom": "root"}, {"name": "A", "vdom": "root"}]
        install_gate.record_preview("root", "default", two, 7)
        assert install_gate.find_preview("root", "default", list(reversed(two))) == 7

    @pytest.mark.asyncio
    async def test_different_scope_does_not_match(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        other = [{"name": "FGT2", "vdom": "root"}]
        assert install_gate.find_preview("root", "default", other) is None

    @pytest.mark.asyncio
    async def test_expired_preview_is_dropped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(install_gate, "PREVIEW_VALIDITY_TTL", -1.0)
        install_gate.record_preview("root", "default", DEVICES, 7)
        assert install_gate.find_preview("root", "default", DEVICES) is None


class TestPreviewBeforeInstallGate:
    @pytest.mark.asyncio
    async def test_strict_refuses_without_preview(self) -> None:
        client = _client(install_package={"return_value": {"task": 1}})
        result = await _install(client)
        assert result["status"] == "error"
        assert result["error"] == "preview_required"
        assert result["recommendation"] == "preview_install"
        client.install_package.assert_not_called()

    @pytest.mark.asyncio
    async def test_strict_installs_with_verified_preview(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},  # preview done
        )
        result = await _install(client)
        assert result["status"] == "success"
        assert result["task_id"] == 2
        assert "warning" not in result
        # The preview is spent: a second install needs a fresh one.
        second = await _install(client)
        assert second["status"] == "error"
        assert second["error"] == "preview_required"

    @pytest.mark.asyncio
    async def test_strict_refuses_unfinished_preview(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 1}},  # still running
        )
        result = await _install(client)
        assert result["status"] == "error"
        assert "not finished" in result["message"]
        client.install_package.assert_not_called()
        # A refusal leaves the preview on record: once it finishes, it counts.
        assert install_gate.find_preview("root", "default", DEVICES) == 7

    @pytest.mark.asyncio
    async def test_strict_refuses_failed_preview(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 5}},  # preview errored
        )
        result = await _install(client)
        assert result["status"] == "error"
        assert "state 'error'" in result["message"]
        client.install_package.assert_not_called()

    @pytest.mark.asyncio
    async def test_preview_flag_bypasses_gate(self) -> None:
        """install_package(preview=True) is itself a dry run — no gate."""
        client = _client(**_preview_flow())
        result = await _install(client, preview=True)
        assert result["status"] == "success"
        assert result["preview"] is True
        # Only ever staged with the preview flag, and the stage is released.
        assert client.install_package.await_args.kwargs["flags"] == ["preview"]
        client.cancel_install.assert_awaited_once_with("root", preview_taskid=3)

    @pytest.mark.asyncio
    async def test_warn_mode_installs_with_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FMG_INSTALL_SAFETY", "warn")
        get_settings.cache_clear()
        client = _client(install_package={"return_value": {"task": 2}})
        result = await _install(client)
        assert result["status"] == "success"
        assert "without a verified preview" in result["warning"]

    @pytest.mark.asyncio
    async def test_disabled_mode_skips_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FMG_INSTALL_SAFETY", "disabled")
        get_settings.cache_clear()
        client = _client(install_package={"return_value": {"task": 2}})
        result = await _install(client)
        assert result["status"] == "success"
        assert "warning" not in result
        client.get_task.assert_not_called()

    @pytest.mark.asyncio
    async def test_preview_install_records_for_gate(self) -> None:
        client = _client(**_preview_flow())
        with patch.object(policy_tools, "get_fmg_client", return_value=client):
            result = await policy_tools.preview_install(
                adom="root", package="default", devices=DEVICES
            )
        assert result["status"] == "success"
        assert install_gate.find_preview("root", "default", DEVICES) == 9


class TestAdomLockTracking:
    @pytest.mark.asyncio
    async def test_lock_unlock_tracks_state(self) -> None:
        client = _client(
            lock_adom={"return_value": {}},
            unlock_adom={"return_value": {}},
        )
        with patch.object(system_tools, "get_fmg_client", return_value=client):
            await system_tools.lock_adom("root")
            assert adom_locks.held_locks() == ["root"]
            await system_tools.unlock_adom("root")
            assert adom_locks.held_locks() == []

    @pytest.mark.asyncio
    async def test_failed_lock_is_not_tracked(self) -> None:
        client = _client(lock_adom={"side_effect": RuntimeError("locked by other admin")})
        with patch.object(system_tools, "get_fmg_client", return_value=client):
            result = await system_tools.lock_adom("root")
        assert result["status"] == "error"
        assert adom_locks.held_locks() == []

    @pytest.mark.asyncio
    async def test_release_held_locks_unlocks_all(self) -> None:
        adom_locks.record_lock("root")
        adom_locks.record_lock("branch")
        client = _client(unlock_adom={"return_value": {}})
        await adom_locks.release_held_locks(client)
        assert adom_locks.held_locks() == []
        assert client.unlock_adom.await_count == 2

    @pytest.mark.asyncio
    async def test_release_swallows_unlock_failure(self) -> None:
        adom_locks.record_lock("root")
        client = _client(unlock_adom={"side_effect": RuntimeError("connection lost")})
        await adom_locks.release_held_locks(client)  # must not raise
        # Still tracked, but shutdown proceeds; the FMG session end releases it.
        assert adom_locks.held_locks() == ["root"]

    @pytest.mark.asyncio
    async def test_release_is_deadline_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(adom_locks, "UNLOCK_TIMEOUT", 0.01)
        adom_locks.record_lock("root")

        async def wedged(adom: str) -> dict[str, Any]:
            await asyncio.sleep(1.0)
            return {}

        client = MagicMock()
        client.unlock_adom = MagicMock(side_effect=wedged)
        await adom_locks.release_held_locks(client)  # returns promptly, no raise


def _connected_client(fmg: MagicMock, **kwargs: Any) -> FortiManagerClient:
    client = FortiManagerClient(host="fmg.example.com", timeout=30, **kwargs)
    # pyfmg's timeout is a number; a bare MagicMock attribute is not.
    if not isinstance(fmg.timeout, int | float):
        fmg.timeout = client.timeout
    client._fmg = fmg
    client._connected = True
    client._ever_connected = True
    return client


class TestShutdownReleaseIsBounded:
    """The shutdown unlock and logout against a FortiManager that stopped
    answering. ``wait_for`` around the unlock bounds only the await: the
    pyfmg thread keeps running and holds the request lock, so the logout
    queued behind it for the full request timeout, about twice that in all."""

    async def test_stop_caps_the_timeout_before_the_unlock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fmg = MagicMock()
        fmg.timeout = 30
        seen: list[float] = []

        def execute(url: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
            seen.append(fmg.timeout)
            return 0, {}

        fmg.execute.side_effect = execute
        client = _connected_client(fmg, api_token="t")
        monkeypatch.setattr(server, "_fmg_client", client)
        adom_locks.record_lock("root")

        await server._stop_fmg_client(None)

        budget = FortiManagerClient._SHUTDOWN_IO_BUDGET
        assert len(seen) == 1
        assert budget - 1 < seen[0] <= budget
        assert adom_locks.held_locks() == []
        fmg.logout.assert_not_called()

    async def test_wedged_unlocks_and_logout_share_one_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Through the real ``_run_fmg_call``, with pyfmg calls that block a
        worker thread until pyfmg's own timeout, like requests does. The first
        unlock uses up the budget; the second unlock and the logout are not
        sent, so the stop takes the budget however many ADOMs are locked."""
        monkeypatch.setattr(FortiManagerClient, "_SHUTDOWN_IO_BUDGET", 0.3)
        monkeypatch.setattr(adom_locks, "UNLOCK_TIMEOUT", 1.0)
        unblock = threading.Event()
        fmg = MagicMock()
        fmg.timeout = 30

        def wedged(*args: Any, **kwargs: Any) -> tuple[int, dict[str, Any]]:
            unblock.wait(fmg.timeout)
            raise OSError("read timeout")

        fmg.execute.side_effect = wedged
        fmg.logout.side_effect = wedged
        client = _connected_client(fmg, username="admin", password="pw")
        monkeypatch.setattr(server, "_fmg_client", client)
        adom_locks.record_lock("root")
        adom_locks.record_lock("branch")

        started = time.monotonic()
        try:
            await asyncio.wait_for(server._stop_fmg_client(None), timeout=5)
        finally:
            unblock.set()
        elapsed = time.monotonic() - started

        assert elapsed < 0.8, f"stop took {elapsed:.1f}s"
        assert fmg.execute.call_count == 1
        fmg.logout.assert_not_called()
        assert not client.is_connected

    async def test_a_cancelled_tool_call_does_not_hold_the_logout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """uvicorn cancels a tool call still running when its connection wait
        ends. The call's thread keeps the request lock until pyfmg's full
        request timeout, so the logout waits for the lock only as long as the
        budget lasts."""
        monkeypatch.setattr(FortiManagerClient, "_SHUTDOWN_IO_BUDGET", 0.3)
        unblock = threading.Event()
        entered = threading.Event()
        fmg = MagicMock()
        fmg.timeout = 30

        def wedged(*args: Any, **kwargs: Any) -> tuple[int, dict[str, Any]]:
            entered.set()
            unblock.wait(fmg.timeout)
            raise OSError("read timeout")

        fmg.get.side_effect = wedged
        client = _connected_client(fmg, username="admin", password="pw")
        monkeypatch.setattr(server, "_fmg_client", client)

        tool_call = asyncio.ensure_future(client.get("/dvmdb/adom"))
        await asyncio.to_thread(entered.wait, 5)
        tool_call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await tool_call
        assert client._request_lock.locked()  # handed to the running thread

        started = time.monotonic()
        try:
            await asyncio.wait_for(server._stop_fmg_client(None), timeout=5)
        finally:
            unblock.set()
        elapsed = time.monotonic() - started

        assert elapsed < 0.8, f"stop took {elapsed:.1f}s"
        fmg.logout.assert_not_called()
        assert not client.is_connected


class TestBulkDeletePartialSuccess:
    async def _bulk(self, client: MagicMock, ids: list[int]) -> dict[str, Any]:
        with patch.object(policy_tools, "get_fmg_client", return_value=client):
            return await policy_tools.delete_firewall_policies_bulk(
                adom="root", package="default", policyids=ids
            )

    @pytest.mark.asyncio
    async def test_all_succeed(self) -> None:
        client = _client(delete_firewall_policy={"return_value": {}})
        result = await self._bulk(client, [1, 2, 3])
        assert result["status"] == "success"
        assert result["deleted"] == [1, 2, 3]
        assert result["deleted_count"] == 3
        assert result["failed"] == []

    @pytest.mark.asyncio
    async def test_partial_failure_reports_per_item(self) -> None:
        def delete(adom: str, pkg: str, policyid: int) -> Any:
            async def run() -> dict[str, Any]:
                if policyid == 2:
                    raise RuntimeError("does not exist")
                return {}

            return run()

        client = MagicMock()
        client.delete_firewall_policy = MagicMock(side_effect=delete)
        result = await self._bulk(client, [1, 2, 3])
        assert result["status"] == "partial"
        assert result["deleted"] == [1, 3]
        assert result["deleted_count"] == 2
        assert [f["policyid"] for f in result["failed"]] == [2]
        assert "message" in result["failed"][0]

    @pytest.mark.asyncio
    async def test_all_fail(self) -> None:
        client = _client(delete_firewall_policy={"side_effect": RuntimeError("nope")})
        result = await self._bulk(client, [1, 2])
        assert result["status"] == "error"
        assert result["deleted"] == []
        assert len(result["failed"]) == 2

    @pytest.mark.asyncio
    async def test_empty_ids_rejected(self) -> None:
        client = _client()
        result = await self._bulk(client, [])
        assert result["status"] == "error"

    @pytest.mark.asyncio
    async def test_a_string_is_not_iterated_as_ids(self) -> None:
        """policyids="12" passed the emptiness check, was iterated per
        character and deleted policies 1 and 2."""
        client = _client(delete_firewall_policy={"return_value": {}})
        result = await self._bulk(client, "12")
        assert result["status"] == "error", result
        assert result.get("error_code") == "validation_error"
        client.delete_firewall_policy.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("not_a_list", [12, (1, 2)])
    async def test_anything_but_a_list_is_refused(self, not_a_list: Any) -> None:
        """A bare id or a tuple of ids is not a list, and nothing is deleted."""
        client = _client(delete_firewall_policy={"return_value": {}})
        result = await self._bulk(client, not_a_list)
        assert result["status"] == "error", result
        assert result.get("error_code") == "validation_error"
        client.delete_firewall_policy.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("bad", ["2", True, 1.5, -1, None])
    async def test_one_bad_id_refuses_the_whole_list(self, bad: Any) -> None:
        """Checked before the first delete, so a malformed list deletes nothing."""
        client = _client(delete_firewall_policy={"return_value": {}})
        result = await self._bulk(client, [1, bad, 3])
        assert result["status"] == "error", result
        assert result.get("error_code") == "validation_error"
        client.delete_firewall_policy.assert_not_called()


class TestPreviewRevisionGate:
    """Revision fingerprinting closes the TOCTOU between preview and install
    (issue #25): a package edited after the preview must force a re-preview.
    """

    @pytest.mark.asyncio
    async def test_preview_install_records_revision(self) -> None:
        client = _client(
            **_preview_flow(),
            get_package={"return_value": {"name": "default", "obj ver": 5}},
        )
        with patch.object(policy_tools, "get_fmg_client", return_value=client):
            result = await policy_tools.preview_install(
                adom="root", package="default", devices=DEVICES
            )
        assert result["status"] == "success"
        assert install_gate.recorded_fingerprint("root", "default", DEVICES) == {"package": 5}

    @pytest.mark.asyncio
    async def test_unchanged_revision_installs(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7, fingerprint={"package": 5})
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
            get_package={"return_value": {"obj ver": 5}},
        )
        result = await _install(client)
        assert result["status"] == "success"

    @pytest.mark.asyncio
    async def test_changed_revision_refuses_stale_and_expires(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7, fingerprint={"package": 5})
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
            get_package={"return_value": {"obj ver": 6}},  # edited since preview
        )
        result = await _install(client)
        assert result["status"] == "error"
        assert result["error"] == "preview_stale"
        assert "changed since the preview" in result["message"]
        assert "5 -> 6" in result["message"]
        client.install_package.assert_not_called()
        # The stale record is expired: the next attempt reports no preview.
        assert install_gate.find_preview("root", "default", DEVICES) is None
        second = await _install(client)
        assert second["error"] == "preview_required"

    @pytest.mark.asyncio
    async def test_legacy_record_without_revision_installs(self) -> None:
        """A record carrying no revision (fetch failed at preview time, or an
        older build without `obj ver`) degrades to TTL + single-use."""
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
        )
        result = await _install(client)
        assert result["status"] == "success"
        client.get_package.assert_not_called()

    @pytest.mark.asyncio
    async def test_unverifiable_revision_refuses_in_strict(self) -> None:
        """Recorded revision exists but the install-time fetch fails: strict
        mode must refuse rather than install unverified."""
        install_gate.record_preview("root", "default", DEVICES, 7, fingerprint={"package": 5})
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
            get_package={"side_effect": RuntimeError("connection lost")},
        )
        result = await _install(client)
        assert result["status"] == "error"
        assert result["error"] == "preview_required"
        assert "could not be verified" in result["message"]
        client.install_package.assert_not_called()

    @pytest.mark.asyncio
    async def test_warn_mode_installs_stale_with_warning(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FMG_INSTALL_SAFETY", "warn")
        get_settings.cache_clear()
        install_gate.record_preview("root", "default", DEVICES, 7, fingerprint={"package": 5})
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
            get_package={"return_value": {"obj ver": 6}},
        )
        result = await _install(client)
        assert result["status"] == "success"
        assert "changed since the preview" in result["warning"]


class TestScopeKey:
    """The gate's scope key holds exactly what FMG installs to: name and
    vdom, stripped; a missing vdom is not "root" (M5)."""

    def test_missing_vdom_is_not_root(self) -> None:
        install_gate.record_preview("root", "default", [{"name": "FGT1", "vdom": "root"}], 7)
        assert install_gate.find_preview("root", "default", [{"name": "FGT1"}]) is None

    def test_missing_vdom_preview_does_not_authorize_root(self) -> None:
        install_gate.record_preview("root", "default", [{"name": "FGT1"}], 7)
        assert install_gate.find_preview("root", "default", DEVICES) is None
        assert install_gate.find_preview("root", "default", [{"name": "FGT1"}]) == 7

    def test_only_name_and_vdom_count_and_are_stripped(self) -> None:
        install_gate.record_preview(
            "root", "default", [{"name": " FGT1 ", "vdom": "root ", "oid": "5"}], 7
        )
        assert install_gate.find_preview("root", "default", DEVICES) == 7

    def test_separator_in_a_name_cannot_forge_another_scope(self) -> None:
        install_gate.record_preview("root", "default", [{"name": "A/x,B", "vdom": "y"}], 7)
        forged = [{"name": "A", "vdom": "x"}, {"name": "B", "vdom": "y"}]
        assert install_gate.find_preview("root", "default", forged) is None


#: The install and preview tools, called with ``devices``.
SCOPED_TOOLS = [
    (policy_tools, "preview_install", {"package": "default"}),
    (policy_tools, "get_preview_result", {}),
    (system_tools, "install_package", {"package": "default"}),
    (system_tools, "install_device_settings", {}),
]


class TestAVdomInAScopeName:
    """They share the scope check of the bulk template tools: the VDOM of an
    entry goes in "vdom", not in its name."""

    @pytest.mark.parametrize(("module", "tool", "kwargs"), SCOPED_TOOLS)
    @pytest.mark.parametrize(
        "devices", [[{"name": "FGT1[dmz]", "vdom": "root"}], [{"name": "FGT1[dmz]"}]]
    )
    @pytest.mark.asyncio
    async def test_it_is_refused(
        self, module: Any, tool: str, kwargs: dict[str, Any], devices: Any
    ) -> None:
        client = _client(**_preview_flow(), install_device={"return_value": {"task": 3}})
        with patch.object(module, "get_fmg_client", return_value=client):
            result = await getattr(module, tool)(adom="root", devices=devices, **kwargs)

        assert result == {
            "status": "error",
            "error_code": "validation_error",
            "message": "devices[0] name 'FGT1[dmz]' carries a [vdom] suffix. "
            "Pass the device name alone and the VDOM as 'vdom'.",
        }
        client.install_package.assert_not_called()
        client.install_preview.assert_not_called()
        client.install_device.assert_not_called()
        client.get_preview_result.assert_not_called()


class TestFingerprint:
    """The gate compares a fingerprint, not one hard-wired field (M6)."""

    @pytest.mark.asyncio
    async def test_package_fingerprint_is_its_revision(self) -> None:
        client = _client(get_package={"return_value": {"obj ver": 5}})
        assert await install_gate.preview_fingerprint(client, "root", "default") == {"package": 5}

    @pytest.mark.asyncio
    async def test_unreadable_revision_is_no_fingerprint(self) -> None:
        client = _client(get_package={"side_effect": RuntimeError("down")})
        assert await install_gate.preview_fingerprint(client, "root", "default") is None

    @pytest.mark.asyncio
    async def test_device_settings_have_no_fingerprint(self) -> None:
        client = _client(get_package={"return_value": {"obj ver": 5}})
        assert await install_gate.preview_fingerprint(client, "root", None) is None
        client.get_package.assert_not_called()


async def _install_unpatched() -> dict[str, Any]:
    return await system_tools.install_package(adom="root", package="default", devices=DEVICES)


class TestParallelInstalls:
    """One preview authorizes one install even when installs race (M4).

    get_fmg_client is patched once around the gather: patch contexts
    entered by concurrent calls unwind out of order and leak the mock.
    """

    @staticmethod
    def _racing_client() -> MagicMock:
        async def slow_task(task_id: int) -> dict[str, Any]:
            await asyncio.sleep(0.01)  # yields: the other call runs meanwhile
            return {"state": 4}

        return _client(
            install_package={"return_value": {"task": 2}},
            get_task={"side_effect": slow_task},
        )

    @pytest.mark.asyncio
    async def test_two_parallel_installs_only_one_runs(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = self._racing_client()

        with patch.object(system_tools, "get_fmg_client", return_value=client):
            results = await asyncio.gather(_install_unpatched(), _install_unpatched())

        assert sorted(r["status"] for r in results) == ["error", "success"]
        assert [r for r in results if r["status"] == "error"][0]["error"] == "preview_required"
        client.install_package.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_parallel_device_settings_installs_only_one_runs(self) -> None:
        install_gate.record_preview("root", None, DEVICES, 7)
        client = self._racing_client()
        client.install_device = AsyncMock(return_value={"task": 3})

        with patch.object(system_tools, "get_fmg_client", return_value=client):
            results = await asyncio.gather(
                system_tools.install_device_settings("root", DEVICES),
                system_tools.install_device_settings("root", DEVICES),
            )

        assert sorted(r["status"] for r in results) == ["error", "success"]
        client.install_device.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_installs_of_one_target_are_serialized(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Even where the gate lets both through (warn), the same target is
        never installed by two calls at once."""
        monkeypatch.setenv("FMG_INSTALL_SAFETY", "warn")
        get_settings.cache_clear()
        running = 0
        overlap = 0

        async def install(**kwargs: Any) -> dict[str, Any]:
            nonlocal running, overlap
            running += 1
            overlap = max(overlap, running)
            await asyncio.sleep(0.01)
            running -= 1
            return {"task": 2}

        client = _client(install_package={"side_effect": install})
        with patch.object(system_tools, "get_fmg_client", return_value=client):
            results = await asyncio.gather(*(_install_unpatched() for _ in range(3)))

        assert all(r["status"] == "success" for r in results)
        assert overlap == 1
        assert not install_gate._INSTALL_LOCKS

    @pytest.mark.asyncio
    async def test_failed_gate_check_restores_the_preview(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(get_task={"side_effect": RuntimeError("timeout")})
        result = await _install(client)
        assert result["error"] == "preview_required"
        assert install_gate.find_preview("root", "default", DEVICES) == 7

    @pytest.mark.asyncio
    async def test_failed_install_call_does_not_restore_the_preview(self) -> None:
        """The install may have reached FortiManager: fail closed."""
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"side_effect": RuntimeError("connection reset")},
            get_task={"return_value": {"state": 4}},
        )
        result = await _install(client)
        assert result["status"] == "error"
        assert install_gate.find_preview("root", "default", DEVICES) is None

    @pytest.mark.asyncio
    async def test_preview_recorded_during_a_refused_install_wins(self) -> None:
        """A restore never overwrites a preview recorded while the gate
        check was running."""
        install_gate.record_preview("root", "default", DEVICES, 7)

        async def task(task_id: int) -> dict[str, Any]:
            install_gate.record_preview("root", "default", DEVICES, 8)
            return {"state": 1}

        client = _client(get_task={"side_effect": task})
        result = await _install(client)
        assert result["error"] == "preview_required"
        assert install_gate.find_preview("root", "default", DEVICES) == 8

    @pytest.mark.asyncio
    async def test_preview_started_during_a_refused_install_is_not_undone(self) -> None:
        """A preview attempt that starts while the gate check runs drops the
        old record (L5); the refused install must not bring it back."""
        install_gate.record_preview("root", "default", DEVICES, 7)

        async def task(task_id: int) -> dict[str, Any]:
            install_gate.consume_preview("root", "default", DEVICES)
            return {"state": 1}

        client = _client(get_task={"side_effect": task})
        result = await _install(client)
        assert result["error"] == "preview_required"
        assert install_gate.find_preview("root", "default", DEVICES) is None


class TestPreviewSurvivesWhatWasNeverSent:
    """Re-audit: an install refused before it was sent keeps the preview."""

    @pytest.mark.asyncio
    async def test_full_task_slots_keep_the_preview(self) -> None:
        install_gate.record_preview("root", "default", DEVICES, 7)
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 4}},
        )

        async def no_slot(kind: str, submit: Any) -> dict[str, Any]:
            raise task_guard.TaskSlotsExhausted("no slot")

        with patch.object(system_tools, "spawn_guarded", side_effect=no_slot):
            result = await _install(client)

        assert result["status"] == "error", result
        client.install_package.assert_not_called()
        assert install_gate.find_preview("root", "default", DEVICES) == 7

    @pytest.mark.asyncio
    async def test_warn_mode_spends_the_preview_it_installs_past(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FMG_INSTALL_SAFETY", "warn")
        get_settings.cache_clear()
        install_gate.record_preview("root", "default", DEVICES, 7)
        # Preview task still running: a refusal strict would put back.
        client = _client(
            install_package={"return_value": {"task": 2}},
            get_task={"return_value": {"state": 1}},
        )

        result = await _install(client)

        assert result["status"] == "success" and "warning" in result, result
        client.install_package.assert_awaited_once()
        assert install_gate.find_preview("root", "default", DEVICES) is None
