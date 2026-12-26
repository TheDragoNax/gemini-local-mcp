from __future__ import annotations

import json
import logging
import logging.handlers
import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Literal

request_id_var: ContextVar[str | None] = ContextVar("gemini_mcp_request_id", default=None)

_PRINCIPAL_LOCK = threading.Lock()
_CACHED_WINDOWS_PRINCIPAL: str | None = None
_PRINCIPAL_RESOLVED = False

_ACTIVE_AUDIT_LOCK = threading.Lock()
_ACTIVE_AUDIT_LOGGER: AuditLogger | None = None

_SENSITIVE_AUDIT_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "client_secret",
        "passphrase",
        "password",
        "authorization",
        "code",
        "code_verifier",
        "csrf_nonce",
        "hmac_secret",
        "api_key",
        "private_key",
    }
)
_SENSITIVE_AUDIT_SUFFIXES = ("_token", "_secret", "_passphrase", "_password", "_api_key")


def _no_window_kwargs() -> dict[str, Any]:
    """Return CREATE_NO_WINDOW creationflags on Windows to avoid console popups."""
    if os.name == "nt":
        flag = getattr(subprocess, "CREATE_NO_WINDOW", None)
        if isinstance(flag, int):
            return {"creationflags": flag}
    return {}


def _is_sensitive_audit_key(key: str) -> bool:
    lowered = key.lower()
    return lowered in _SENSITIVE_AUDIT_KEYS or lowered.endswith(_SENSITIVE_AUDIT_SUFFIXES)


def _sanitize_audit_fields(value: Any) -> Any:
    """Recursively redact sensitive keys from structured audit payloads."""
    if isinstance(value, Mapping):
        sanitized: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _is_sensitive_audit_key(k):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = _sanitize_audit_fields(v)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_sanitize_audit_fields(item) for item in value]
    return value


def _emit_acl_warning(path: Path, *, returncode: int | None = None, error: str | None = None) -> None:
    """Emit ACL_LOCK_WARNING to stderr unless the active logger is running in stdio mode."""
    with _ACTIVE_AUDIT_LOCK:
        active = _ACTIVE_AUDIT_LOGGER
    if active is not None and active.transport_mode == "stdio":
        return
    payload: dict[str, Any] = {
        "ts": int(time.time()),
        "event": "ACL_LOCK_WARNING",
        "path": path.name,
    }
    if returncode is not None:
        payload["returncode"] = returncode
    if error is not None:
        payload["error"] = error
    print(json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str), file=sys.stderr, flush=True)


def _resolve_windows_principal() -> str:
    """Resolve and cache the current Windows principal for icacls ACL locks."""
    global _CACHED_WINDOWS_PRINCIPAL, _PRINCIPAL_RESOLVED
    with _PRINCIPAL_LOCK:
        if _PRINCIPAL_RESOLVED and _CACHED_WINDOWS_PRINCIPAL:
            return _CACHED_WINDOWS_PRINCIPAL
        principal = ""
        try:
            res = subprocess.run(
                ["whoami"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                **_no_window_kwargs(),
            )
            candidate = res.stdout.strip()
            if res.returncode == 0 and candidate:
                principal = candidate
        except (OSError, subprocess.SubprocessError):
            pass
        if not principal:
            domain = os.environ.get("USERDOMAIN", "").strip()
            username = os.environ.get("USERNAME", "").strip()
            if domain and username:
                principal = f"{domain}\\{username}"
            else:
                principal = username
        if principal:
            _CACHED_WINDOWS_PRINCIPAL = principal
            _PRINCIPAL_RESOLVED = True
        return principal


def _restrict_file_permissions(path: Path) -> None:
    """Restrict file permissions to the current user across Windows and POSIX."""
    if not path.exists():
        return
    if os.name == "nt":
        principal = _resolve_windows_principal()
        if principal:
            try:
                res = subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
                    check=False,
                    timeout=5,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    **_no_window_kwargs(),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                _emit_acl_warning(path, error=type(exc).__name__)
                return
            if res.returncode != 0:
                _emit_acl_warning(path, returncode=res.returncode)
    elif hasattr(os, "chmod"):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class AclRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler that enforces user-only file ACLs on open and rollover."""

    def _open(self):  # type: ignore[override]
        stream = super()._open()
        _restrict_file_permissions(Path(self.baseFilename))
        return stream

    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except OSError:
            pass

    def doRollover(self) -> None:
        try:
            super().doRollover()
        except OSError:
            return
        base = Path(self.baseFilename)
        _restrict_file_permissions(base)
        for idx in range(1, self.backupCount + 1):
            rotated = Path(f"{self.baseFilename}.{idx}")
            if rotated.exists():
                _restrict_file_permissions(rotated)


class AuditLogger:
    """Structured JSON audit logger writing exclusively to mcp-audit.log or stderr (never stdout)."""

    def __init__(
        self,
        audit_log_path: Path | None = None,
        *,
        transport_mode: Literal["http", "stdio"] = "http",
        max_bytes: int = 5 * 1024 * 1024,
        backup_count: int = 3,
    ) -> None:
        self.audit_log_path = audit_log_path
        self.transport_mode = transport_mode
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.Lock()
        self._handler: AclRotatingFileHandler | None = None

    def _get_or_create_handler(self) -> AclRotatingFileHandler | None:
        if self.audit_log_path is None:
            return None
        if self._handler is None:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = AclRotatingFileHandler(
                str(self.audit_log_path),
                maxBytes=self.max_bytes,
                backupCount=self.backup_count,
                encoding="utf-8",
                delay=True,
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._handler = handler
        return self._handler

    def log(self, event: str, **fields: Any) -> None:
        payload: dict[str, Any] = {
            "ts": int(time.time()),
            "event": event,
            **_sanitize_audit_fields(fields),
        }
        rid = request_id_var.get()
        if rid is not None and "request_id" not in payload:
            payload["request_id"] = rid
        line = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str)

        with self._lock:
            handler = self._get_or_create_handler()
            if handler is not None:
                record = logging.LogRecord(
                    name="gemini_local_mcp.audit",
                    level=logging.INFO,
                    pathname=__file__,
                    lineno=0,
                    msg=line,
                    args=(),
                    exc_info=None,
                )
                handler.emit(record)
                return

        if self.transport_mode != "stdio":
            print(line, file=sys.stderr, flush=True)

    def close(self) -> None:
        with self._lock:
            if self._handler is not None:
                try:
                    self._handler.flush()
                    self._handler.close()
                finally:
                    self._handler = None


def set_active_audit_logger(logger: AuditLogger | None) -> None:
    global _ACTIVE_AUDIT_LOGGER
    with _ACTIVE_AUDIT_LOCK:
        _ACTIVE_AUDIT_LOGGER = logger


def audit_log(event: str, **fields: Any) -> None:
    """Emit a structured JSON audit line without sensitive values."""
    with _ACTIVE_AUDIT_LOCK:
        active = _ACTIVE_AUDIT_LOGGER
    if active is not None:
        active.log(event, **fields)
        return
    payload: dict[str, Any] = {
        "ts": int(time.time()),
        "event": event,
        **_sanitize_audit_fields(fields),
    }
    rid = request_id_var.get()
    if rid is not None and "request_id" not in payload:
        payload["request_id"] = rid
    print(json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str), file=sys.stderr, flush=True)
