"""Tests for configuration management."""

import io
import logging
from pathlib import Path

import pytest

from fortimanager_mcp.utils.config import Settings


class TestSettings:
    """Test Settings class."""

    def test_settings_load(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Test that settings load correctly."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")

        settings = Settings()
        # Test that settings object is created and has expected attributes
        assert settings.FORTIMANAGER_HOST == "test-fmg.example.com"
        assert hasattr(settings, "FORTIMANAGER_VERIFY_SSL")
        assert hasattr(settings, "FORTIMANAGER_TIMEOUT")
        assert hasattr(settings, "FMG_TOOL_MODE")
        assert settings.FMG_TOOL_MODE in ("full", "dynamic")

    def test_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Test environment variable override."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "override-fmg.example.com")
        monkeypatch.setenv("FORTIMANAGER_TIMEOUT", "60")

        settings = Settings()
        assert settings.FORTIMANAGER_HOST == "override-fmg.example.com"
        assert settings.FORTIMANAGER_TIMEOUT == 60

    def test_host_validator_strips_protocol(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Test that host validator strips protocol prefix."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "https://fmg.example.com/")

        settings = Settings()
        assert settings.FORTIMANAGER_HOST == "fmg.example.com"

    def test_stateless_http_defaults_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Stateless HTTP is opt-in: default preserves stateful session behavior."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")
        monkeypatch.delenv("MCP_STATELESS_HTTP", raising=False)

        settings = Settings()
        assert settings.MCP_STATELESS_HTTP is False

    def test_stateless_http_env_override(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """MCP_STATELESS_HTTP=true enables stateless streamable-HTTP transport."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")
        monkeypatch.setenv("MCP_STATELESS_HTTP", "true")

        settings = Settings()
        assert settings.MCP_STATELESS_HTTP is True

    def test_allowed_hosts_comma_separated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Comma-separated MCP_ALLOWED_HOSTS parses instead of crashing settings load."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")
        monkeypatch.setenv("MCP_ALLOWED_HOSTS", "mcp.example.com, alt.example.com:8000")

        settings = Settings()
        assert settings.MCP_ALLOWED_HOSTS == ["mcp.example.com", "alt.example.com:8000"]

    def test_allowed_hosts_json_array(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """JSON-array MCP_ALLOWED_HOSTS (README form) still parses."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")
        monkeypatch.setenv("MCP_ALLOWED_HOSTS", '["mcp.example.com", "10.1.5.62:*"]')

        settings = Settings()
        assert settings.MCP_ALLOWED_HOSTS == ["mcp.example.com", "10.1.5.62:*"]

    def test_allowed_hosts_single_value_and_empty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A single bare host works; an empty value means no extra hosts."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")

        monkeypatch.setenv("MCP_ALLOWED_HOSTS", "10.1.5.62:*")
        assert Settings().MCP_ALLOWED_HOSTS == ["10.1.5.62:*"]

        monkeypatch.setenv("MCP_ALLOWED_HOSTS", "")
        assert Settings().MCP_ALLOWED_HOSTS == []


class TestLogHandlers:
    """Tests for log records emitted by configured handlers."""

    @staticmethod
    def _settings(log_file: Path | None = None) -> Settings:
        return Settings(
            FORTIMANAGER_HOST="test-fmg.example.com",
            LOG_FORMAT="%(message)s",
            LOG_FILE=log_file,
        )

    @staticmethod
    def _record(message: str) -> logging.LogRecord:
        return logging.LogRecord(
            name="fortimanager_mcp.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg=message,
            args=(),
            exc_info=None,
        )

    def test_handlers_escape_controls_but_leave_tab_unchanged(self, tmp_path: Path) -> None:
        log_file = tmp_path / "server.log"
        handlers = self._settings(log_file)._get_log_handlers()
        console_output = io.StringIO()
        assert isinstance(handlers[0], logging.StreamHandler)
        handlers[0].setStream(console_output)
        message = (
            "".join(chr(code) for code in range(0x20))
            + "".join(chr(code) for code in range(0x7F, 0xA0))
            + "\u2028\u2029"
        )
        expected = (
            r"\x00\x01\x02\x03\x04\x05\x06\x07\x08"
            "\t"
            r"\n\v\f\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"
            r"\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f\x80\x81\x82"
            r"\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e"
            r"\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a"
            r"\x9b\x9c\x9d\x9e\x9f\u2028\u2029"
        )

        try:
            for handler in handlers:
                handler.handle(self._record(message))

            assert console_output.getvalue() == expected + "\n"
            assert log_file.read_text() == expected + "\n"
        finally:
            for handler in handlers:
                handler.close()

    def test_stream_handler_escapes_exception_traceback_as_one_line(self) -> None:
        handler = self._settings()._get_log_handlers()[0]
        output = io.StringIO()
        assert isinstance(handler, logging.StreamHandler)
        handler.setStream(output)

        try:
            try:
                raise RuntimeError("first\n\x1b[31msecond")
            except RuntimeError as exc:
                record = self._record("request failed")
                record.exc_info = (type(exc), exc, exc.__traceback__)
                handler.handle(record)

            rendered = output.getvalue()
            assert rendered.startswith(r"request failed\nTraceback (most recent call last):\n")
            assert rendered.endswith(r"RuntimeError: first\n\x1b[31msecond" + "\n")
            assert rendered.count("\n") == 1
            assert "\x1b" not in rendered
        finally:
            handler.close()

    def test_handlers_bound_the_whole_rendered_record(self) -> None:
        handler = self._settings()._get_log_handlers()[0]
        marker = "... (truncated)"

        try:
            assert handler.format(self._record("x" * 16_384)) == "x" * 16_384
            assert handler.format(self._record("x" * 16_385)) == (
                "x" * (16_384 - len(marker)) + marker
            )
        finally:
            handler.close()

    def test_handlers_bound_the_rendered_exception_traceback(self) -> None:
        handler = self._settings()._get_log_handlers()[0]
        marker = "... (truncated)"

        try:
            try:
                raise RuntimeError("x" * 20_000)
            except RuntimeError as exc:
                record = self._record("request failed")
                record.exc_info = (type(exc), exc, exc.__traceback__)

            rendered = handler.format(record)

            assert len(rendered) == 16_384
            assert rendered.endswith(marker)
        finally:
            handler.close()

    def test_handlers_leave_short_single_line_messages_unchanged(self) -> None:
        handler = self._settings()._get_log_handlers()[0]
        message = "FortiManager request failed for caf\u00e9.example.com"

        try:
            assert handler.format(self._record(message)) == message
        finally:
            handler.close()

    def test_handlers_escape_a_backslash_so_a_literal_backslash_n_is_not_a_line_break(
        self,
    ) -> None:
        handler = self._settings()._get_log_handlers()[0]
        message = "FortiManager wrote \\n here\nand a real line break there"

        try:
            assert handler.format(self._record(message)) == (
                r"FortiManager wrote \\n here\nand a real line break there"
            )
        finally:
            handler.close()

    def test_handlers_escape_bidi_controls_like_the_line_separators(self) -> None:
        handler = self._settings()._get_log_handlers()[0]
        message = "".join(chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))

        try:
            assert handler.format(self._record(message)) == (
                r"\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
            )
        finally:
            handler.close()

    def test_a_reader_gets_the_record_back_by_reading_the_escapes(self) -> None:
        """``\\\\`` is a backslash; any other backslash starts an escape.

        The escapes are Python's string escapes, so the ``unicode_escape``
        codec turns the line back into the record.
        """
        handler = self._settings()._get_log_handlers()[0]
        message = "a\\nb\\\nc\td\x1b[0m\x7f\u2028\u202e\\x41\\"

        try:
            rendered = handler.format(self._record(message))

            assert rendered == r"a\\nb\\\nc" + "\t" + r"d\x1b[0m\x7f\u2028\u202e\\x41\\"
            assert rendered.encode("ascii").decode("unicode_escape") == message
        finally:
            handler.close()

    def test_handlers_bound_the_record_after_escaping(self) -> None:
        """The bound counts the escaped line; a cut can fall inside an escape."""
        handler = self._settings()._get_log_handlers()[0]
        marker = "... (truncated)"

        try:
            assert handler.format(self._record("\\" * 8_192)) == r"\\" * 8_192
            assert handler.format(self._record("\\" * 8_193)) == (r"\\" * 8_184 + "\\" + marker)
        finally:
            handler.close()

    def test_server_startup_handler_escapes_controls(self) -> None:
        from fortimanager_mcp import server

        rendered = server.console_handler.format(self._record("request\n\x1b[31mfailed"))

        assert rendered.endswith(r" - request\n\x1b[31mfailed")
        assert "\n" not in rendered
        assert "\x1b" not in rendered

    def test_handlers_redact_secrets_in_the_record(self, tmp_path: Path) -> None:
        log_file = tmp_path / "server.log"
        handlers = self._settings(log_file)._get_log_handlers()
        console_output = io.StringIO()
        assert isinstance(handlers[0], logging.StreamHandler)
        handlers[0].setStream(console_output)
        message = (
            "login failed for user=admin password=hunter2example; token: hunter2example; "
            "session 0123456789abcdef0123456789abcdef expired"
        )
        expected = (
            "login failed for user=admin password=***REDACTED***; token=***REDACTED***; "
            "session ***REDACTED*** expired"
        )

        try:
            for handler in handlers:
                handler.handle(self._record(message))

            assert console_output.getvalue() == expected + "\n"
            assert log_file.read_text() == expected + "\n"
        finally:
            for handler in handlers:
                handler.close()

    def test_server_startup_handler_redacts_secrets(self) -> None:
        from fortimanager_mcp import server

        rendered = server.console_handler.format(
            self._record("login failed: password=hunter2example")
        )

        assert rendered.endswith(" - login failed: password=***REDACTED***")
        assert "hunter2example" not in rendered

    def test_redaction_runs_before_escaping_so_a_value_ends_at_a_line_break(self) -> None:
        handler = self._settings()._get_log_handlers()[0]

        try:
            assert handler.format(self._record("password=hunter2example\nnext line")) == (
                r"password=***REDACTED***\nnext line"
            )
        finally:
            handler.close()

    def test_handlers_redact_a_secret_in_an_exception_traceback(self) -> None:
        handler = self._settings()._get_log_handlers()[0]

        try:
            try:
                raise RuntimeError("login failed: password=hunter2example")
            except RuntimeError as exc:
                record = self._record("request failed")
                record.exc_info = (type(exc), exc, exc.__traceback__)

            rendered = handler.format(record)

            assert rendered.startswith(r"request failed\nTraceback (most recent call last):\n")
            assert r'raise RuntimeError("login failed: password=***REDACTED***")' in rendered
            assert rendered.endswith(r"\nRuntimeError: login failed: password=***REDACTED***")
            assert "hunter2example" not in rendered
        finally:
            handler.close()

    def test_handlers_redact_a_secret_in_a_chained_exception_mid_traceback(self) -> None:
        handler = self._settings()._get_log_handlers()[0]

        try:
            try:
                try:
                    raise ConnectionError("FortiManager said password=hunter2example")
                except ConnectionError as cause:
                    raise RuntimeError("request failed") from cause
            except RuntimeError as exc:
                record = self._record("tool failed")
                record.exc_info = (type(exc), exc, exc.__traceback__)

            rendered = handler.format(record)

            assert (
                r"\nConnectionError: FortiManager said password=***REDACTED***\n\n"
                r"The above exception was the direct cause of the following exception:\n\n"
                r"Traceback (most recent call last):\n"
            ) in rendered
            assert rendered.endswith(r"\nRuntimeError: request failed")
            assert "hunter2example" not in rendered
        finally:
            handler.close()

    def test_handlers_bound_the_record_after_redaction(self) -> None:
        """A record within the bound can cross it once a secret is masked."""
        handler = self._settings()._get_log_handlers()[0]
        marker = "... (truncated)"
        message = "password=hunter2 " + "x" * (16_384 - 17)

        try:
            assert len(message) == 16_384
            assert handler.format(self._record(message)) == (
                "password=***REDACTED*** " + "x" * 16_345 + marker
            )
        finally:
            handler.close()

    def test_handlers_keep_the_endpoint_in_an_error_message(self) -> None:
        """The log is the operator's: the API path scrub of tool errors is not applied."""
        handler = self._settings()._get_log_handlers()[0]
        message = "Failed to get /pm/config/adom/demo/obj/firewall/address: Invalid url"

        try:
            assert handler.format(self._record(message)) == message
        finally:
            handler.close()


class TestSafetyDefaultsAreShippedStrict:
    """The shipped default of every safety gate, pinned.

    upstream #69: flipping FMG_SCRIPT_SAFETY's default from strict to
    disabled left the whole suite green, because every script-safety test
    sets the env var explicitly and so never exercises the default anyone
    actually deploys with. The same held for the other five.

    Read off the model rather than a constructed instance so a stray env
    var or a developer's .env cannot make this pass by accident.
    """

    @pytest.mark.parametrize(
        "name",
        [
            "FMG_SCRIPT_SAFETY",
            "FMG_RESTORE_SAFETY",
            "FMG_REVERT_SAFETY",
            "FMG_FIRMWARE_SAFETY",
            "FMG_POLICY_SAFETY",
            "FMG_INSTALL_SAFETY",
        ],
    )
    def test_shipped_default_is_strict(self, name: str) -> None:
        assert Settings.model_fields[name].default == "strict", (
            f"{name} ships defaulting to "
            f"{Settings.model_fields[name].default!r}, not 'strict'. A gate "
            f"that is off unless someone opts in is not a gate."
        )

    def test_a_deployment_with_no_env_overrides_gets_strict(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The model default is only the shipped value if nothing in the
        settings machinery overrides it on the way out."""
        monkeypatch.setenv("FORTIMANAGER_HOST", "test-fmg.example.com")
        for name in (
            "FMG_SCRIPT_SAFETY",
            "FMG_RESTORE_SAFETY",
            "FMG_REVERT_SAFETY",
            "FMG_FIRMWARE_SAFETY",
            "FMG_POLICY_SAFETY",
            "FMG_INSTALL_SAFETY",
        ):
            monkeypatch.delenv(name, raising=False)

        settings = Settings(_env_file=None)

        assert settings.FMG_SCRIPT_SAFETY == "strict"
        assert settings.FMG_RESTORE_SAFETY == "strict"
        assert settings.FMG_REVERT_SAFETY == "strict"
        assert settings.FMG_FIRMWARE_SAFETY == "strict"
        assert settings.FMG_POLICY_SAFETY == "strict"
        assert settings.FMG_INSTALL_SAFETY == "strict"
