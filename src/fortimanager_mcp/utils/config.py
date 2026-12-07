"""Configuration management for FortiManager MCP server."""

import json
import logging
import stat
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Compute project root (3 levels up from this file: utils -> fortimanager_mcp -> src -> project)
_PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
_ENV_FILE = _PROJECT_ROOT / ".env"
_MAX_LOG_RECORD_LENGTH = 16_384
_LOG_TRUNCATION_MARKER = "... (truncated)"
_LOG_CONTROL_ESCAPES = str.maketrans(
    {
        **{
            chr(code): rf"\x{code:02x}"
            for code in range(0xA0)
            if code != ord("\t") and (code < 0x20 or code >= 0x7F)
        },
        "\n": r"\n",
        "\r": r"\r",
        "\v": r"\v",
        "\f": r"\f",
        "\u2028": r"\u2028",
        "\u2029": r"\u2029",
        # The bidi embedding, override and isolate controls, which reorder
        # how a terminal or viewer shows the text after them.
        **{
            chr(code): rf"\u{code:04x}" for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))
        },
        # Escaped so that every other backslash in the line starts an escape:
        # a backslash-n FortiManager wrote reads as \\n, a line break as \n.
        "\\": r"\\",
    }
)


class SingleLineLogFormatter(logging.Formatter):
    r"""Render bounded log records with unsafe controls escaped.

    In the line, ``\\`` is a backslash of the record and every other
    backslash starts an escape the formatter wrote (``\n``, ``\xHH``,
    ``\uHHHH`` and the rest of Python's string escapes), so reading the
    escapes gives the record back. A line that ends with the truncation
    marker was cut at the bound, which can fall inside an escape.
    """

    def format(self, record: logging.LogRecord) -> str:
        """Redact secrets, escape controls and truncate the fully rendered record."""
        # Imported here: responses imports validation, which imports this module.
        from fortimanager_mcp.utils.responses import redact_log_record

        # Redacted before escaping: once a line break is written as \n, a
        # masked value would run on into the next line of the record.
        rendered = redact_log_record(super().format(record)).translate(_LOG_CONTROL_ESCAPES)
        if len(rendered) > _MAX_LOG_RECORD_LENGTH:
            prefix_length = _MAX_LOG_RECORD_LENGTH - len(_LOG_TRUNCATION_MARKER)
            return rendered[:prefix_length] + _LOG_TRUNCATION_MARKER
        return rendered


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE) if _ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # FortiManager Connection
    FORTIMANAGER_HOST: str = Field(
        ...,
        description="FortiManager hostname or IP address",
    )

    FORTIMANAGER_API_TOKEN: str | None = Field(
        default=None,
        description="FortiManager API token for authentication",
    )

    FORTIMANAGER_USERNAME: str | None = Field(
        default=None,
        description="FortiManager username (for session-based auth)",
    )

    FORTIMANAGER_PASSWORD: str | None = Field(
        default=None,
        description="FortiManager password (for session-based auth)",
    )

    FORTIMANAGER_VERIFY_SSL: bool = Field(
        default=True,
        description="Verify SSL certificates",
    )

    FORTIMANAGER_CA_BUNDLE: str = Field(
        default="",
        description="Path to a PEM CA bundle used to verify the FortiManager "
        "certificate. Only consulted when FORTIMANAGER_VERIFY_SSL is true. A "
        "factory appliance certificate is self-signed with the serial as CN and "
        "carries no subjectAltName, so verification cannot succeed against one "
        "however it is trusted; this setting is for estates that have installed "
        "a certificate naming the address actually connected to. A path that "
        "does not exist is refused at startup rather than falling back to the "
        "system trust store.",
    )

    FORTIMANAGER_TIMEOUT: int = Field(
        default=30,
        ge=1,
        le=300,
        description="Request timeout in seconds",
    )

    FORTIMANAGER_MAX_RETRIES: int = Field(
        default=2,
        ge=0,
        le=10,
        description="Retries, with exponential backoff, of a request that failed with a "
        "transient error (network error or FortiManager internal error -1). Requests "
        "that could change something twice (install, script run, add, clone, move) are "
        "retried only when they never left the client.",
    )

    # Default ADOM
    DEFAULT_ADOM: str = Field(
        default="root",
        description="Default ADOM for API operations when not specified",
    )

    # Default managed device (optional). When set, device-scoped tools may
    # fall back to it if the caller omits `device`. Unset by default because
    # there is no universal device name; set it (e.g. "myfw01") in
    # single-FortiGate deployments so `device` can be optional.
    DEFAULT_DEVICE: str = Field(
        default="",
        description="Default managed device for device-scoped tools when not specified",
    )

    # MCP Server Settings
    MCP_SERVER_HOST: str = Field(
        # Operator-controlled bind. 0.0.0.0 is intended for Docker / reverse-proxy
        # deployments; pair it with MCP_AUTH_TOKEN so the HTTP transport requires
        # Bearer auth on a non-loopback bind.
        default="0.0.0.0",  # nosec B104
        description="MCP server bind address",
    )

    MCP_SERVER_PORT: int = Field(
        default=8000,
        ge=1,
        le=65535,
        description="MCP server port",
    )

    # MCP Server Mode
    MCP_SERVER_MODE: Literal["http", "stdio", "auto"] = Field(
        default="auto",
        description="Server mode: 'http' for Docker/web, 'stdio' for Claude Desktop, 'auto' to detect",
    )

    # MCP HTTP Auth
    MCP_AUTH_TOKEN: str | None = Field(
        default=None,
        description="Bearer token for HTTP auth. If set, all HTTP requests (except /health) must include Authorization: Bearer <token>",
    )

    MCP_ALLOW_NO_AUTH: bool = Field(
        default=False,
        description="Explicit opt-out to run the HTTP transport WITHOUT authentication when "
        "MCP_AUTH_TOKEN is unset. Default False = fail closed: the HTTP server refuses to start "
        "without a token, so destructive tools are never exposed unauthenticated. Only enable on "
        "a trusted, isolated bind (e.g. 127.0.0.1 behind a gateway).",
    )

    # MCP HTTP Request Bounds
    MCP_MAX_REQUEST_BYTES: int = Field(
        default=4 * 1024 * 1024,
        ge=0,
        description="Maximum accepted HTTP request body, in bytes. The Streamable HTTP "
        "transport buffers the whole body before decoding it, so an unbounded body is an "
        "unbounded allocation. Oversize requests get 413. The default, 4 MiB, is the limit "
        "the MCP SDK applies to any body by itself (mcp 2.0 to 2.3), so a value above it has "
        "no effect; set a lower value to refuse smaller bodies. Set 0 to turn off this "
        "server's own check; the SDK's limit stays.",
    )

    MCP_MAX_CONCURRENT_REQUESTS: int = Field(
        default=64,
        ge=0,
        description="Maximum HTTP requests in flight before returning 503. Every "
        "FortiManager call serializes behind one shared session lock, so an unbounded "
        "queue only grows latency. Set 0 to disable the bound.",
    )

    # Reversible data masking (FPE), issue #34 / FAZ RFC #40
    MASKING_ENABLED: bool = Field(
        default=False,
        description="Mask IOC-bearing values in tool outputs via format-preserving "
        "encryption (requires FMG_MASKING_KEY). Off by default; enabling without a "
        "valid key fails closed at startup. Object, ADOM and package names are never "
        "masked: they route follow-up calls.",
    )

    FMG_MASKING_KEY: str | None = Field(
        default=None,
        description="FPE key (32/48/64 hex chars) for masking. Read here so it resolves "
        "from .env consistently with MASKING_ENABLED; the masking engine otherwise reads "
        "the process environment.",
    )

    # MCP Allowed Hosts (for reverse proxy / Docker deployments)
    MCP_ALLOWED_HOSTS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Allowed Host header values for DNS rebinding protection, beside "
        "the loopback hosts (127.0.0.1, localhost, [::1], any port), which are always "
        'accepted. Accepts a comma-separated list (host1,host2) or a JSON array (["host1"]) '
        "in the env var. The Host header is always checked, whatever address the server is "
        "bound to: when this is unset, only a loopback Host is accepted and any other gets "
        "421.",
    )

    MCP_ALLOWED_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Additional allowed Origin header values, for a browser-based client "
        "that reaches the public hostname (for example https://app.example.com). Same "
        "format as MCP_ALLOWED_HOSTS. Added to the loopback origins; every other Origin "
        "gets 403. Works with or without MCP_ALLOWED_HOSTS.",
    )

    # MCP Streamable HTTP Transport Mode
    MCP_STATELESS_HTTP: bool = Field(
        default=False,
        description="Run the Streamable HTTP transport in stateless mode. Default False keeps "
        "per-session state (the client must echo the Mcp-Session-Id header). Set True when the "
        "server runs behind a load balancer / multiple replicas, or a proxy that does not "
        "preserve the session id, so each request is handled independently. Tradeoff: disables "
        "server-initiated streaming that relies on a persistent session.",
    )

    # Tool Loading Mode
    FMG_TOOL_MODE: Literal["full", "dynamic"] = Field(
        default="full",
        description="Tool loading mode: 'full' loads all 106 tools, 'dynamic' loads meta-tools only (~90% context reduction)",
    )

    # Logging Configuration
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Logging level",
    )

    LOG_FILE: Path | None = Field(
        default=None,
        description="Log file path (if file logging enabled)",
    )

    LOG_FORMAT: str = Field(
        default="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        description="Log message format",
    )

    # Output Security
    FMG_ALLOWED_OUTPUT_DIRS: str | None = Field(
        default=None,
        description="Comma-separated list of allowed output directories. "
        "No defaults — file output is disabled until explicitly configured. "
        "Example: FMG_ALLOWED_OUTPUT_DIRS=~/Downloads",
    )

    # Script Safety
    FMG_SCRIPT_SAFETY: Literal["strict", "disabled"] = Field(
        default="strict",
        description="Script content safety mode. 'strict' blocks dangerous CLI commands "
        "(factory-reset, reboot, shutdown, format). 'disabled' allows all commands.",
    )

    # Restore Safety
    FMG_RESTORE_SAFETY: Literal["strict", "disabled"] = Field(
        default="strict",
        description="FortiManager-restore safety mode. 'strict' refuses trigger_fmg_restore "
        "unless the caller also passes confirm=True (restoring replaces FMG's entire "
        "configuration and interrupts the service). 'disabled' allows it unconditionally.",
    )

    # Revert Safety
    FMG_REVERT_SAFETY: Literal["strict", "disabled"] = Field(
        default="strict",
        description="ADOM-DB-revert safety mode. 'strict' refuses revert_adom_revision "
        "unless the caller also passes confirm=True (a clone restores the entire live "
        "ADOM DB in one call). 'disabled' allows it unconditionally.",
    )

    # Firmware Upgrade Safety
    FMG_FIRMWARE_SAFETY: Literal["strict", "disabled"] = Field(
        default="strict",
        description="Firmware-upgrade safety mode. 'strict' refuses upgrade_device_firmware, "
        "and add_model_device with a blueprint that enforces a firmware version, unless "
        "the caller also passes confirm=True (upgrading reboots the real managed device). "
        "'disabled' allows it unconditionally.",
    )

    # Policy Safety
    FMG_POLICY_SAFETY: Literal["strict", "warn", "disabled"] = Field(
        default="strict",
        description="Policy permissiveness safety mode. 'strict' blocks overly permissive "
        "policies (srcaddr=all + dstaddr=all + action=accept). 'warn' allows but returns "
        "a warning. 'disabled' allows all policies.",
    )

    # Install Safety
    FMG_INSTALL_SAFETY: Literal["strict", "warn", "disabled"] = Field(
        default="strict",
        description="Preview-before-install gate. 'strict' refuses install_package without "
        "a verified preview_install for the same ADOM/package/device set, and "
        "install_device_settings without one run with package=None for the same "
        "ADOM/device set. 'warn' installs but returns a warning. 'disabled' skips the gate.",
    )

    # Testing Configuration
    TEST_ADOM: str = Field(
        default="root",
        description="ADOM to use for integration tests",
    )

    TEST_DEVICE: str | None = Field(
        default=None,
        description="Device name for device-specific tests",
    )

    TEST_SKIP_WRITE_TESTS: bool = Field(
        default=False,
        description="Skip write operations in tests",
    )

    @field_validator("MCP_ALLOWED_HOSTS", "MCP_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_hosts(cls, v: object) -> object:
        """Accept both comma-separated and JSON-array env values, for the
        allowed hosts and the allowed origins.

        ``NoDecode`` disables pydantic-settings' JSON-only decoding for this
        field, so the raw env string arrives here; without this, the
        comma-separated form would crash settings load with a SettingsError.
        """
        if isinstance(v, str):
            raw = v.strip()
            if not raw:
                return []
            if raw.startswith("["):
                return json.loads(raw)
            return [host.strip() for host in raw.split(",") if host.strip()]
        return v

    @field_validator("FORTIMANAGER_HOST")
    @classmethod
    def validate_host(cls, v: str) -> str:
        """Validate FortiManager host."""
        if not v:
            raise ValueError("FORTIMANAGER_HOST cannot be empty")
        # Remove protocol if present
        v = v.replace("https://", "").replace("http://", "")
        # Remove trailing slash
        v = v.rstrip("/")
        return v

    @field_validator("LOG_FILE")
    @classmethod
    def validate_log_file(cls, v: Path | None) -> Path | None:
        """Ensure log directory exists."""
        if v is not None:
            v.parent.mkdir(parents=True, exist_ok=True)
        return v

    @property
    def has_token_auth(self) -> bool:
        """Check if API token authentication is configured."""
        return self.FORTIMANAGER_API_TOKEN is not None

    @property
    def has_session_auth(self) -> bool:
        """Check if session-based authentication is configured."""
        return self.FORTIMANAGER_USERNAME is not None and self.FORTIMANAGER_PASSWORD is not None

    @property
    def base_url(self) -> str:
        """Get FortiManager base URL."""
        return f"https://{self.FORTIMANAGER_HOST}/jsonrpc"

    def configure_logging(self) -> None:
        """Configure application logging based on settings."""
        # Set log level
        log_level = getattr(logging, self.LOG_LEVEL)

        # Configure root logger
        logging.basicConfig(
            level=log_level,
            format=self.LOG_FORMAT,
            handlers=self._get_log_handlers(),
        )

        # Set httpx2 logging to WARNING to reduce noise. mcp 2.x uses
        # httpx2, which logs under its own name, not "httpx".
        logging.getLogger("httpx2").setLevel(logging.WARNING)
        # Set pyFMG logging based on our log level
        logging.getLogger("pyFMG").setLevel(log_level)

    def _get_log_handlers(self) -> list[logging.Handler]:
        """Get configured log handlers."""
        handlers: list[logging.Handler] = []

        # Console handler (always enabled)
        console_handler = logging.StreamHandler()
        console_handler.setLevel(getattr(logging, self.LOG_LEVEL))
        console_handler.setFormatter(SingleLineLogFormatter(self.LOG_FORMAT))
        handlers.append(console_handler)

        # File handler (if configured)
        if self.LOG_FILE:
            file_handler = logging.FileHandler(self.LOG_FILE)
            file_handler.setLevel(getattr(logging, self.LOG_LEVEL))
            file_handler.setFormatter(SingleLineLogFormatter(self.LOG_FORMAT))
            handlers.append(file_handler)

        return handlers


def _check_env_file_permissions() -> None:
    """Warn if .env files have overly permissive permissions."""
    logger = logging.getLogger(__name__)
    for env_file in _PROJECT_ROOT.glob(".env*"):
        if env_file.is_file() and not env_file.name.endswith(".example"):
            try:
                file_stat = env_file.stat()
                mode = file_stat.st_mode
                # Warn if group or other can read
                if mode & (stat.S_IRGRP | stat.S_IROTH):
                    logger.warning(
                        f"Security: {env_file.name} is readable by group/others "
                        f"(mode {oct(mode & 0o777)}). Run: chmod 600 {env_file}"
                    )
            except OSError:
                pass


@lru_cache
def get_settings() -> Settings:
    """Get cached settings instance.

    Returns:
        Settings instance with configuration from environment

    Raises:
        ValidationError: If required settings are missing or invalid
    """
    _check_env_file_permissions()
    try:
        # pydantic-settings reads required fields from env vars at runtime;
        # mypy can't see that and reports a false positive call-arg error.
        return Settings()  # type: ignore[call-arg]
    except ValidationError as exc:
        if not _ENV_FILE.exists():
            exc.add_note(
                f"No .env file was read: {_ENV_FILE} does not exist. That path is derived "
                "from the package location, so it only resolves in a source checkout or an "
                "editable install (pip install -e .); a .env in the working directory is "
                "not read either. Set the variables in the environment instead."
            )
        raise


def get_default_adom() -> str:
    """Get the default ADOM from environment or fallback to 'root'.

    This function is safe to call even before full settings are available,
    as it only reads the DEFAULT_ADOM environment variable.

    Returns:
        The default ADOM name
    """
    import os

    return os.environ.get("DEFAULT_ADOM", "root")


def get_default_device() -> str:
    """Get the default managed device from the environment, or "" if unset.

    Device-scoped tools may fall back to this when the caller omits `device`.
    There is no universal device name, so the fallback is empty unless
    DEFAULT_DEVICE is configured (e.g. "myfw01" in a single-FortiGate setup).

    Returns:
        The default device name, or an empty string if none is configured.
    """
    import os

    return os.environ.get("DEFAULT_DEVICE", "").strip()
