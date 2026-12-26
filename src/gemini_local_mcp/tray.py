from __future__ import annotations

import argparse
import atexit
import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import IO, Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

if sys.platform == "win32":
    from ctypes import wintypes

    import pystray
    import pywintypes
    import win32api
    import win32con
    import win32job
    from PIL import Image, ImageDraw
else:
    pywintypes = None
    win32api = None
    win32con = None
    win32job = None

from .audit import _restrict_file_permissions
from .config import DOTENV_LINE_RE as CONFIG_DOTENV_LINE_RE
from .config import _validate_allowed_project_root, parse_dotenv_file
from .sandbox import _atomic_write_bytes
from .server import (
    PACKAGE_VERSION,
    PLACEHOLDER_PUBLIC_URLS,
    SERVER_REPO_ROOT,
    load_permissions_deny,
)

_STDLIB_POPEN = subprocess.Popen
_PROCESS_SUSPEND_RESUME = 0x0800

VALID_FUNNEL_PORTS = frozenset({443, 8443, 10000})
DEFAULT_FUNNEL_PORT = 443
DEFAULT_MCP_PORT = 8765
MUTEX_NAME = r"Local\GeminiLocalMcpTray"

STARTUP_HEALTH_TIMEOUT_SECONDS = 15.0
STARTUP_HEALTH_INTERVAL_SECONDS = 0.5
AUTOSTART_TAILSCALE_TIMEOUT_SECONDS = 30.0
AUTOSTART_TAILSCALE_INTERVAL_SECONDS = 2.0
WATCHER_PROCESS_POLL_SECONDS = 3.0
WATCHER_HEALTH_POLL_SECONDS = 20.0
WATCHER_HEALTH_TIMEOUT_SECONDS = 2.0
WATCHER_MAX_HEALTH_FAILURES = 3

CLIPBOARD_OPEN_RETRIES = 5
CLIPBOARD_OPEN_RETRY_DELAY_SECONDS = 0.02

PLACEHOLDER_PROJECT_ROOT = "/path/to/your-target-git-repo"
SECRET_ENV_KEYS = frozenset(
    {"OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"}
)

ERROR_ALREADY_EXISTS = 183


class BridgeState(Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


class PreflightError(ValueError):
    """Raised when configuration, permissions, or Tailscale preflight fails."""


@dataclass(frozen=True)
class PreflightConfig:
    public_base_url: str
    mcp_port: int
    funnel_port: int
    project_root: Path
    repo_name: str
    env_map: Mapping[str, str] = field(repr=False)


@dataclass(frozen=True)
class BridgeSnapshot:
    state: BridgeState
    repo_name: str | None = None
    funnel_port: int = DEFAULT_FUNNEL_PORT
    error_message: str | None = None


def _no_window_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _sanitize_message(message: str, env_map: Mapping[str, str] | None = None) -> str:
    """Redact any known secret values from user-visible error or status text."""
    cleaned = message
    if env_map:
        for key in SECRET_ENV_KEYS:
            secret = env_map.get(key, "")
            if secret:
                cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


class SingleInstanceMutex:
    """Windows named mutex ensuring only one tray instance runs per user session."""

    def __init__(self, name: str = MUTEX_NAME) -> None:
        self._name = name
        self._handle: int | None = None
        self.last_error: int = 0

    def acquire(self) -> bool:
        self.last_error = 0
        if sys.platform != "win32":
            return True

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, self._name)
        last_error = ctypes.get_last_error()
        if not handle:
            self.last_error = last_error or -1
            print(
                f"Failed to create single-instance mutex {self._name!r} (Win32 error {self.last_error}).",
                file=sys.stderr,
            )
            return False
        if last_error == ERROR_ALREADY_EXISTS:
            self.last_error = ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        self._handle = int(handle)
        return True

    def release(self) -> None:
        if sys.platform != "win32" or self._handle is None:
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(wintypes.HANDLE(self._handle))
        self._handle = None


def _resume_windows_pid(pid: int) -> None:
    """Resume a process spawned with CREATE_SUSPENDED using NtResumeProcess."""
    if sys.platform != "win32" or win32api is None or pywintypes is None:
        return
    try:
        proc_handle = win32api.OpenProcess(_PROCESS_SUSPEND_RESUME, False, pid)
    except pywintypes.error as exc:
        raise ctypes.WinError(exc.winerror) from exc
    try:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [ctypes.c_void_p]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        ntdll.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
        ntdll.RtlNtStatusToDosError.restype = ctypes.c_ulong
        status = int(ntdll.NtResumeProcess(ctypes.c_void_p(int(proc_handle))))
    finally:
        win32api.CloseHandle(proc_handle)
    if status < 0:
        raise ctypes.WinError(int(ntdll.RtlNtStatusToDosError(status)))


class ProcessJobObject:
    """Native pywin32 Job Object configured with KILL_ON_JOB_CLOSE for deterministic tree cleanup."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._job: Any | None = None
        self._unassigned_procs: list[Any] = []
        if sys.platform != "win32":
            return
        self._ensure_job()

    @staticmethod
    def _force_terminate_proc(proc: Any) -> None:
        try:
            poll = getattr(proc, "poll", None)
            if callable(poll) and poll() is not None:
                return
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except Exception:
                kill = getattr(proc, "kill", None)
                if callable(kill):
                    kill()
                    proc.wait(timeout=2.0)
        except Exception:
            pass

    def _track_unassigned(self, proc: Any) -> None:
        with self._lock:
            alive: list[Any] = []
            for item in self._unassigned_procs:
                poll = getattr(item, "poll", None)
                if callable(poll):
                    try:
                        if poll() is not None:
                            continue
                    except Exception:
                        continue
                alive.append(item)
            if proc not in alive:
                alive.append(proc)
            self._unassigned_procs = alive

    def _terminate_unassigned_locked(self) -> None:
        pending = list(self._unassigned_procs)
        self._unassigned_procs.clear()
        for proc in pending:
            self._force_terminate_proc(proc)

    def _ensure_job(self) -> Any | None:
        if sys.platform != "win32" or win32job is None or win32api is None or pywintypes is None:
            return None
        with self._lock:
            if self._job is not None:
                return self._job
            job = None
            try:
                job = win32job.CreateJobObject(None, "")
                if not job:
                    return None
                info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
                info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
                self._job = job
                return job
            except pywintypes.error:
                if job is not None:
                    try:
                        win32api.CloseHandle(job)
                    except pywintypes.error:
                        pass
                return None

    def assign_process(self, proc: Any) -> bool:
        if sys.platform != "win32" or win32job is None or win32api is None or win32con is None or pywintypes is None:
            return False
        with self._lock:
            job = self._ensure_job()
            if job is None:
                return False

            pid = getattr(proc, "pid", None)
            if isinstance(pid, int) and pid > 0:
                try:
                    proc_handle = win32api.OpenProcess(
                        win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE,
                        False,
                        pid,
                    )
                except pywintypes.error:
                    proc_handle = None
                if proc_handle is not None:
                    try:
                        win32job.AssignProcessToJobObject(job, proc_handle)
                        return True
                    except pywintypes.error:
                        return False
                    finally:
                        try:
                            win32api.CloseHandle(proc_handle)
                        except pywintypes.error:
                            pass

            raw_handle = getattr(proc, "_handle", None)
            if raw_handle is None:
                return False
            try:
                win32job.AssignProcessToJobObject(job, int(raw_handle))
                return True
            except Exception:
                # Non-fatal if OS/nested job restricts assignment; tracked for explicit teardown.
                return False

    def spawn_process(self, cmd: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
        """Spawn a process assigned to the Job Object before resuming (so children inherit membership)."""
        if sys.platform != "win32" or win32con is None or subprocess.Popen is not _STDLIB_POPEN:
            proc = subprocess.Popen(cmd, **kwargs)
            if not self.assign_process(proc):
                self._track_unassigned(proc)
            return proc

        if self._ensure_job() is None:
            proc = subprocess.Popen(cmd, **kwargs)
            self._track_unassigned(proc)
            return proc

        base_flags = int(kwargs.get("creationflags", 0)) | win32con.CREATE_NO_WINDOW
        suspended_kwargs = {**kwargs, "creationflags": base_flags | win32con.CREATE_SUSPENDED}
        proc = subprocess.Popen(cmd, **suspended_kwargs)
        try:
            assigned = self.assign_process(proc)
            _resume_windows_pid(int(proc.pid))
            if not assigned:
                self._track_unassigned(proc)
            return proc
        except Exception:
            self._force_terminate_proc(proc)
            fallback_proc = subprocess.Popen(cmd, **{**kwargs, "creationflags": base_flags})
            if not self.assign_process(fallback_proc):
                self._track_unassigned(fallback_proc)
            return fallback_proc

    def terminate(self, exit_code: int = 1) -> None:
        if sys.platform != "win32":
            return
        with self._lock:
            if self._job is not None and win32job is not None and pywintypes is not None:
                try:
                    win32job.TerminateJobObject(self._job, exit_code)
                except pywintypes.error:
                    pass
            self._terminate_unassigned_locked()

    def close(self) -> None:
        if sys.platform != "win32":
            return
        with self._lock:
            job = self._job
            self._job = None
            if job is not None and win32job is not None and pywintypes is not None:
                try:
                    win32job.TerminateJobObject(job, 1)
                except pywintypes.error:
                    pass
            if job is not None and win32api is not None and pywintypes is not None:
                try:
                    win32api.CloseHandle(job)
                except pywintypes.error:
                    pass
            self._terminate_unassigned_locked()


def parse_env_file(env_path: Path) -> dict[str, str]:
    """Parse a .env file line-by-line without shell evaluation."""
    if not env_path.is_file():
        raise PreflightError(f"Missing .env file at {env_path}.")
    return parse_dotenv_file(env_path)


def _create_private_file_if_missing(path: Path) -> None:
    if path.exists():
        return
    try:
        fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return
    os.close(fd)


def lock_sensitive_files(
    env_path: Path,
    audit_log_path: Path,
    stderr_log_path: Path | None = None,
) -> None:
    """Restrict .env, mcp-audit.log, and optional mcp-stderr.log permissions to the current user."""
    _create_private_file_if_missing(audit_log_path)
    if stderr_log_path is not None:
        _create_private_file_if_missing(stderr_log_path)

    targets = [env_path, audit_log_path]
    if stderr_log_path is not None:
        targets.append(stderr_log_path)
    for target in targets:
        if target.exists():
            _restrict_file_permissions(target)


def _validate_public_base_url(raw_base_url: str) -> str:
    """Validate and normalize PUBLIC_BASE_URL as an https:// origin with no path/query/userinfo."""
    raw = raw_base_url.strip()
    placeholder_lower = {p.lower() for p in PLACEHOLDER_PUBLIC_URLS}
    if not raw or raw.lower() in placeholder_lower:
        raise PreflightError("Set PUBLIC_BASE_URL in .env to your real https:// Tailscale URL.")
    if raw.endswith("/"):
        raise PreflightError("PUBLIC_BASE_URL must not have a trailing slash.")
    if any(ch.isspace() for ch in raw):
        raise PreflightError("PUBLIC_BASE_URL must be a valid https:// origin without path or slash.")
    parsed_url = urlsplit(raw)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.path != ""
        or parsed_url.query != ""
        or parsed_url.fragment != ""
    ):
        raise PreflightError("PUBLIC_BASE_URL must be a valid https:// origin without path or slash.")
    try:
        port = parsed_url.port
    except ValueError as exc:
        raise PreflightError("PUBLIC_BASE_URL contains an invalid port.") from exc
    if port is not None and not (1 <= port <= 65535):
        raise PreflightError("PUBLIC_BASE_URL port must be between 1 and 65535.")
    host = parsed_url.hostname
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is None or port == 443:
        return f"https://{host_fmt}"
    return f"https://{host_fmt}:{port}"


def validate_preflight_env(env_map: Mapping[str, str], repo_root: Path) -> PreflightConfig:
    """Validate .env settings and permissions.json without exposing secrets."""
    resolved_server_root = repo_root.resolve()

    raw_base_url = _validate_public_base_url(env_map.get("PUBLIC_BASE_URL", ""))

    raw_root = env_map.get("ALLOWED_PROJECT_ROOT", "").strip()
    if not raw_root or raw_root == PLACEHOLDER_PROJECT_ROOT:
        raise PreflightError("Set ALLOWED_PROJECT_ROOT in .env to your target Git repository.")

    try:
        project_root = Path(raw_root).expanduser().resolve(strict=True)
    except OSError as exc:
        raise PreflightError(f"ALLOWED_PROJECT_ROOT does not exist: {raw_root}") from exc

    if not project_root.is_dir():
        raise PreflightError("ALLOWED_PROJECT_ROOT must be a directory.")
    if project_root == Path.home().resolve():
        raise PreflightError("ALLOWED_PROJECT_ROOT must not be your home directory.")
    if project_root == Path(project_root.anchor) or project_root.parent == project_root:
        raise PreflightError("ALLOWED_PROJECT_ROOT must not be a drive or filesystem root.")
    if (
        resolved_server_root == project_root
        or resolved_server_root.is_relative_to(project_root)
        or project_root.is_relative_to(resolved_server_root)
    ):
        raise PreflightError("ALLOWED_PROJECT_ROOT must not equal or overlap gemini-local-mcp.")
    if not (project_root / ".git").exists():
        raise PreflightError("ALLOWED_PROJECT_ROOT must be a Git repository or worktree (missing .git).")

    raw_mcp_port = env_map.get("MCP_PORT", "").strip() or str(DEFAULT_MCP_PORT)
    try:
        mcp_port = int(raw_mcp_port)
    except ValueError as exc:
        raise PreflightError("MCP_PORT must be an integer between 1 and 65535.") from exc
    if not (1 <= mcp_port <= 65535):
        raise PreflightError("MCP_PORT must be between 1 and 65535.")

    raw_funnel_port = env_map.get("FUNNEL_PORT", "").strip() or str(DEFAULT_FUNNEL_PORT)
    try:
        funnel_port = int(raw_funnel_port)
    except ValueError as exc:
        raise PreflightError("FUNNEL_PORT must be 443, 8443, or 10000.") from exc
    if funnel_port not in VALID_FUNNEL_PORTS:
        raise PreflightError("FUNNEL_PORT must be 443, 8443, or 10000.")

    try:
        load_permissions_deny(resolved_server_root / "permissions.json")
    except ValueError as exc:
        raise PreflightError(_sanitize_message(str(exc), env_map)) from exc

    for secret_key in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"):
        if len(env_map.get(secret_key, "").strip()) < 12:
            raise PreflightError(f"{secret_key} in .env must be at least 12 characters long.")

    repo_name = project_root.name or str(project_root)
    return PreflightConfig(
        public_base_url=raw_base_url,
        mcp_port=mcp_port,
        funnel_port=funnel_port,
        project_root=project_root,
        repo_name=repo_name,
        env_map=dict(env_map),
    )


def check_tailscale_running(tailscale_exe: str) -> str | None:
    """Verify Tailscale CLI reports BackendState == 'Running' and return Self.DNSName if present."""
    try:
        res = subprocess.run(
            [tailscale_exe, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=5,
            **_no_window_kwargs(),
        )
    except Exception as exc:
        raise PreflightError(f"Failed to query tailscale status: {exc}") from exc

    if res.returncode != 0:
        raise PreflightError("tailscale status --json failed. Ensure Tailscale is signed in.")

    try:
        status = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise PreflightError("tailscale status --json returned invalid JSON.") from exc

    backend_state = status.get("BackendState")
    if backend_state != "Running":
        raise PreflightError(
            f"Tailscale is not Running (BackendState={backend_state!r}). Connect Tailscale first."
        )

    self_info = status.get("Self")
    if isinstance(self_info, dict):
        raw_dns = self_info.get("DNSName")
        if isinstance(raw_dns, str) and raw_dns.strip():
            return raw_dns.strip().rstrip(".")
    return None


def rotate_stderr_log_if_needed(stderr_log_path: Path, max_bytes: int = 5 * 1024 * 1024) -> None:
    """Rotate mcp-stderr.log to mcp-stderr.log.1 before child launch if >= max_bytes."""
    try:
        if not stderr_log_path.is_file():
            return
        if stderr_log_path.stat().st_size < max_bytes:
            return
        rotated = Path(f"{stderr_log_path}.1")
        os.replace(stderr_log_path, rotated)
        _restrict_file_permissions(rotated)
    except OSError:
        pass


def get_mcp_endpoint_url(repo_root: Path) -> str:
    """Return the validated HTTPS /mcp endpoint URL from .env."""
    env_map = parse_env_file(repo_root / ".env")
    normalized = _validate_public_base_url(env_map.get("PUBLIC_BASE_URL", ""))
    return f"{normalized}/mcp"


def update_env_project_root(env_path: Path, new_project_root: Path, repo_root: Path) -> Path:
    """Validate and atomically update ALLOWED_PROJECT_ROOT in .env while preserving all secrets/comments."""
    if not env_path.is_file():
        raise PreflightError(f"Missing .env file at {env_path}.")
    try:
        resolved_target = _validate_allowed_project_root(str(new_project_root), repo_root.resolve())
    except ValueError as exc:
        raise PreflightError(str(exc)) from exc

    formatted_root = resolved_target.as_posix()
    existing_lines = env_path.read_text(encoding="utf-8-sig").splitlines()
    replaced = False
    updated_lines: list[str] = []
    for raw_line in existing_lines:
        match = CONFIG_DOTENV_LINE_RE.match(raw_line)
        if match and match.group(1) == "ALLOWED_PROJECT_ROOT":
            updated_lines.append(f"ALLOWED_PROJECT_ROOT={formatted_root}")
            replaced = True
        else:
            updated_lines.append(raw_line)
    if not replaced:
        updated_lines.append(f"ALLOWED_PROJECT_ROOT={formatted_root}")

    _atomic_write_bytes(env_path, ("\n".join(updated_lines) + "\n").encode("utf-8"))
    _restrict_file_permissions(env_path)
    return resolved_target


def copy_text_to_clipboard(text: str) -> None:
    """Copy plain text to the desktop clipboard cleanly."""
    if sys.platform == "win32":
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        cf_unicodetext = 13
        gmem_moveable = 0x0002

        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
        kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalFree.restype = wintypes.HGLOBAL
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalLock.restype = wintypes.LPVOID
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.restype = wintypes.BOOL
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = wintypes.BOOL
        user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        user32.SetClipboardData.restype = wintypes.HANDLE
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = wintypes.BOOL

        encoded = (text + "\0").encode("utf-16-le")
        hmem = kernel32.GlobalAlloc(gmem_moveable, len(encoded))
        if not hmem:
            raise OSError("GlobalAlloc failed")
        hmem_owned = True
        try:
            ptr = kernel32.GlobalLock(hmem)
            if not ptr:
                raise OSError("GlobalLock failed")
            try:
                ctypes.memmove(ptr, encoded, len(encoded))
            finally:
                kernel32.GlobalUnlock(hmem)

            opened = False
            last_open_err = 0
            for attempt in range(CLIPBOARD_OPEN_RETRIES):
                if user32.OpenClipboard(None):
                    opened = True
                    break
                last_open_err = ctypes.get_last_error()
                if attempt + 1 < CLIPBOARD_OPEN_RETRIES:
                    time.sleep(CLIPBOARD_OPEN_RETRY_DELAY_SECONDS)
            if not opened:
                raise OSError(f"OpenClipboard failed (Win32 error {last_open_err})")
            try:
                user32.EmptyClipboard()
                if not user32.SetClipboardData(cf_unicodetext, hmem):
                    raise OSError("SetClipboardData failed")
                # Windows owns hmem after SetClipboardData succeeds.
                hmem_owned = False
            finally:
                user32.CloseClipboard()
        finally:
            if hmem_owned:
                kernel32.GlobalFree(hmem)
        return

    import tkinter as tk

    root = tk.Tk()
    try:
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
    finally:
        root.destroy()


def pick_git_repository_dialog(initial_dir: Path | None = None) -> Path | None:
    """Open a native folder picker dialog for selecting ALLOWED_PROJECT_ROOT."""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    try:
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        selected = filedialog.askdirectory(
            title="Select Target Git Repository",
            initialdir=str(initial_dir) if initial_dir and initial_dir.exists() else None,
            mustexist=True,
        )
        return Path(selected) if selected else None
    finally:
        root.destroy()


def resolve_python_executable(repo_root: Path) -> str:
    """Resolve console-free child python.exe (works even when tray runs under pythonw.exe)."""
    sibling_python = Path(sys.executable).with_name("python.exe")
    if sibling_python.is_file():
        return str(sibling_python)
    venv_python = repo_root / ".venv" / "Scripts" / "python.exe"
    if venv_python.is_file():
        return str(venv_python)
    return sys.executable


def probe_health(mcp_port: int, timeout: float = 2.0) -> bool:
    """Return True if local /health responds HTTP 200 with {"status": "ok"}."""
    url = f"http://127.0.0.1:{mcp_port}/health"
    try:
        with urlopen(url, timeout=timeout) as resp:
            if getattr(resp, "status", None) != 200:
                return False
            payload = json.loads(resp.read().decode("utf-8"))
            return isinstance(payload, dict) and payload.get("status") == "ok"
    except (OSError, URLError, ValueError):
        return False


class BridgeController:
    """Thread-safe lifecycle controller for gemini-local-mcp + Tailscale Funnel."""

    def __init__(
        self,
        repo_root: Path = SERVER_REPO_ROOT,
        *,
        on_state_change: Callable[[BridgeSnapshot], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
        probe_health_fn: Callable[[int, float], bool] = probe_health,
        startup_health_timeout: float = STARTUP_HEALTH_TIMEOUT_SECONDS,
        startup_health_interval: float = STARTUP_HEALTH_INTERVAL_SECONDS,
        autostart_tailscale_timeout: float = AUTOSTART_TAILSCALE_TIMEOUT_SECONDS,
        autostart_tailscale_interval: float = AUTOSTART_TAILSCALE_INTERVAL_SECONDS,
        watcher_process_interval: float = WATCHER_PROCESS_POLL_SECONDS,
        watcher_health_interval: float = WATCHER_HEALTH_POLL_SECONDS,
        watcher_health_timeout: float = WATCHER_HEALTH_TIMEOUT_SECONDS,
        funnel_settle_seconds: float = 0.5,
        job_object: ProcessJobObject | None = None,
    ) -> None:
        self.repo_root = Path(repo_root)
        self._on_state_change = on_state_change
        self._on_notify = on_notify
        self._probe_health = probe_health_fn
        self._startup_health_timeout = startup_health_timeout
        self._startup_health_interval = startup_health_interval
        self._autostart_tailscale_timeout = autostart_tailscale_timeout
        self._autostart_tailscale_interval = autostart_tailscale_interval
        self._watcher_process_interval = watcher_process_interval
        self._watcher_health_interval = watcher_health_interval
        self._watcher_health_timeout = watcher_health_timeout
        self._funnel_settle_seconds = funnel_settle_seconds
        self._job_object = job_object if job_object is not None else ProcessJobObject()

        self._state_lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._session_id = 0

        self._state = BridgeState.STOPPED
        self._repo_name: str | None = None
        self._funnel_port: int = DEFAULT_FUNNEL_PORT
        self._error_message: str | None = None

        self._server_proc: subprocess.Popen[Any] | None = None
        self._funnel_proc: subprocess.Popen[Any] | None = None
        self._stderr_fh: IO[bytes] | None = None
        self._tailscale_exe: str | None = None
        self._funnel_started = False
        self._watcher_thread: threading.Thread | None = None

    @property
    def snapshot(self) -> BridgeSnapshot:
        with self._state_lock:
            return BridgeSnapshot(
                state=self._state,
                repo_name=self._repo_name,
                funnel_port=self._funnel_port,
                error_message=self._error_message,
            )

    def _emit_state(self) -> None:
        cb = self._on_state_change
        if cb is not None:
            cb(self.snapshot)

    def _notify(self, title: str, message: str) -> None:
        cb = self._on_notify
        if cb is not None:
            cb(title, message)

    def _set_state(
        self,
        state: BridgeState,
        *,
        repo_name: str | None | object = ...,
        funnel_port: int | None = None,
        error_message: str | None = None,
    ) -> None:
        with self._state_lock:
            self._state = state
            if repo_name is not ...:
                self._repo_name = repo_name  # type: ignore[assignment]
            if funnel_port is not None:
                self._funnel_port = funnel_port
            self._error_message = error_message
        self._emit_state()

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[Any] | None, timeout: float = 3.0) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is not None:
                return
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
        except Exception:
            pass

    @staticmethod
    def _turn_funnel_off(tailscale_exe: str | None, funnel_port: int) -> None:
        if not tailscale_exe:
            return
        try:
            subprocess.run(
                [tailscale_exe, "funnel", f"--https={funnel_port}", "off"],
                capture_output=True,
                text=True,
                timeout=5,
                **_no_window_kwargs(),
            )
        except Exception:
            pass

    def _teardown_resources(
        self,
        *,
        server_proc: subprocess.Popen[Any] | None,
        funnel_proc: subprocess.Popen[Any] | None,
        stderr_fh: IO[bytes] | None,
        tailscale_exe: str | None,
        funnel_port: int,
        turn_funnel_off: bool,
    ) -> None:
        self._terminate_proc(funnel_proc, timeout=2.0)
        if turn_funnel_off:
            self._turn_funnel_off(tailscale_exe, funnel_port)
        self._terminate_proc(server_proc, timeout=3.0)
        if stderr_fh is not None:
            try:
                stderr_fh.close()
            except Exception:
                pass

    def _wait_for_tailscale(self, tailscale_exe: str, wait_for_tailscale: bool) -> str | None:
        if not wait_for_tailscale:
            return check_tailscale_running(tailscale_exe)

        deadline = time.monotonic() + self._autostart_tailscale_timeout
        while True:
            try:
                return check_tailscale_running(tailscale_exe)
            except PreflightError as exc:
                if self._stop_event.is_set() or time.monotonic() >= deadline:
                    raise exc
                if self._stop_event.wait(self._autostart_tailscale_interval):
                    raise PreflightError("Startup cancelled.") from exc

    def start(self, *, wait_for_tailscale: bool = False) -> bool:
        """Validate config, start the MCP server, wait for /health, and enable Tailscale Funnel."""
        with self._op_lock:
            with self._state_lock:
                if self._state == BridgeState.RUNNING:
                    return True
                self._stop_event.clear()
                self._session_id += 1
                session_id = self._session_id
                self._state = BridgeState.STARTING
                self._error_message = None
            self._emit_state()

            env_map: dict[str, str] = {}
            server_proc: subprocess.Popen[Any] | None = None
            funnel_proc: subprocess.Popen[Any] | None = None
            stderr_fh: IO[bytes] | None = None
            tailscale_exe: str | None = None
            funnel_port = DEFAULT_FUNNEL_PORT
            funnel_started = False

            try:
                env_path = self.repo_root / ".env"
                audit_log_path = self.repo_root / "mcp-audit.log"
                stderr_log_path = self.repo_root / "mcp-stderr.log"
                env_map = parse_env_file(env_path)
                lock_sensitive_files(env_path, audit_log_path, stderr_log_path)
                preflight = validate_preflight_env(env_map, self.repo_root)
                funnel_port = preflight.funnel_port
                mcp_port = preflight.mcp_port

                with self._state_lock:
                    self._repo_name = preflight.repo_name
                    self._funnel_port = funnel_port
                self._emit_state()

                tailscale_exe = shutil.which("tailscale")
                if not tailscale_exe:
                    raise PreflightError(
                        "tailscale CLI not found in PATH. Install Tailscale and sign in."
                    )

                dns_name = self._wait_for_tailscale(tailscale_exe, wait_for_tailscale)
                if self._stop_event.is_set():
                    self._set_state(BridgeState.STOPPED, error_message=None)
                    return False

                if dns_name:
                    expected_url = (
                        f"https://{dns_name}" if funnel_port == 443 else f"https://{dns_name}:{funnel_port}"
                    )
                    if preflight.public_base_url.lower() != expected_url.lower():
                        self._notify(
                            "Gemini Local MCP — URL Warning",
                            f"PUBLIC_BASE_URL ({preflight.public_base_url}) differs from Tailscale DNS ({expected_url}).",
                        )

                if self._probe_health(mcp_port, 1.0):
                    raise PreflightError(
                        f"Port {mcp_port} is already responding (another server instance may be running)."
                    )

                python_exe = resolve_python_executable(self.repo_root)
                child_env = os.environ.copy()
                child_env.update(preflight.env_map)

                rotate_stderr_log_if_needed(stderr_log_path)
                stderr_fh = open(stderr_log_path, "ab")
                spawn_fn: Callable[..., subprocess.Popen[Any]] | None = getattr(
                    self._job_object, "spawn_process", None
                )
                server_cmd = [python_exe, "-m", "gemini_local_mcp"]
                if callable(spawn_fn):
                    srv_proc: subprocess.Popen[Any] = spawn_fn(
                        server_cmd,
                        cwd=str(self.repo_root),
                        env=child_env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_fh,
                        **_no_window_kwargs(),
                    )
                    server_proc = srv_proc
                else:
                    srv_proc = subprocess.Popen(
                        server_cmd,
                        cwd=str(self.repo_root),
                        env=child_env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_fh,
                        **_no_window_kwargs(),
                    )
                    server_proc = srv_proc
                    self._job_object.assign_process(srv_proc)

                deadline = time.monotonic() + self._startup_health_timeout
                ready = False
                while time.monotonic() < deadline:
                    if self._stop_event.is_set():
                        break
                    rc = srv_proc.poll()
                    if rc is not None:
                        raise PreflightError(
                            f"MCP server exited prematurely (code {rc}). Check mcp-audit.log / mcp-stderr.log."
                        )
                    if self._probe_health(mcp_port, 2.0):
                        ready = True
                        break
                    if self._stop_event.wait(self._startup_health_interval):
                        break

                if self._stop_event.is_set():
                    self._teardown_resources(
                        server_proc=srv_proc,
                        funnel_proc=None,
                        stderr_fh=stderr_fh,
                        tailscale_exe=tailscale_exe,
                        funnel_port=funnel_port,
                        turn_funnel_off=False,
                    )
                    self._set_state(BridgeState.STOPPED, error_message=None)
                    return False

                if not ready:
                    raise PreflightError(
                        f"Timed out waiting for /health on port {mcp_port}. Check mcp-stderr.log / mcp-audit.log."
                    )

                funnel_cmd = [
                    tailscale_exe,
                    "funnel",
                    f"--https={funnel_port}",
                    f"http://127.0.0.1:{mcp_port}",
                ]
                if callable(spawn_fn):
                    fnl_proc: subprocess.Popen[Any] = spawn_fn(
                        funnel_cmd,
                        cwd=str(self.repo_root),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_fh,
                        **_no_window_kwargs(),
                    )
                    funnel_proc = fnl_proc
                else:
                    fnl_proc = subprocess.Popen(
                        funnel_cmd,
                        cwd=str(self.repo_root),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=stderr_fh,
                        **_no_window_kwargs(),
                    )
                    funnel_proc = fnl_proc
                    self._job_object.assign_process(fnl_proc)
                funnel_started = True

                if self._funnel_settle_seconds > 0:
                    if self._stop_event.wait(self._funnel_settle_seconds):
                        self._teardown_resources(
                            server_proc=srv_proc,
                            funnel_proc=fnl_proc,
                            stderr_fh=stderr_fh,
                            tailscale_exe=tailscale_exe,
                            funnel_port=funnel_port,
                            turn_funnel_off=True,
                        )
                        self._set_state(BridgeState.STOPPED, error_message=None)
                        return False

                funnel_rc = fnl_proc.poll()
                if funnel_rc is not None:
                    raise PreflightError(
                        f"Tailscale Funnel exited prematurely (code {funnel_rc}). Check mcp-stderr.log."
                    )

                with self._state_lock:
                    self._server_proc = server_proc
                    self._funnel_proc = funnel_proc
                    self._stderr_fh = stderr_fh
                    self._tailscale_exe = tailscale_exe
                    self._funnel_started = True
                    self._state = BridgeState.RUNNING
                    self._error_message = None
                    watcher = threading.Thread(
                        target=self._watch_loop,
                        args=(session_id, mcp_port, funnel_port, tailscale_exe),
                        name="gemini-local-mcp-watcher",
                        daemon=True,
                    )
                    self._watcher_thread = watcher
                self._emit_state()
                watcher.start()
                return True

            except Exception as exc:
                self._teardown_resources(
                    server_proc=server_proc,
                    funnel_proc=funnel_proc,
                    stderr_fh=stderr_fh,
                    tailscale_exe=tailscale_exe,
                    funnel_port=funnel_port,
                    turn_funnel_off=funnel_started,
                )
                if self._stop_event.is_set():
                    self._set_state(BridgeState.STOPPED, error_message=None)
                    return False

                safe_msg = _sanitize_message(str(exc), env_map)
                self._set_state(BridgeState.ERROR, error_message=safe_msg)
                self._notify("Gemini Local MCP — Error", safe_msg)
                return False

    def _watch_loop(
        self,
        session_id: int,
        mcp_port: int,
        funnel_port: int,
        tailscale_exe: str,
    ) -> None:
        last_health_check = time.monotonic()
        consecutive_failures = 0

        while not self._stop_event.wait(self._watcher_process_interval):
            with self._state_lock:
                if self._session_id != session_id or self._state != BridgeState.RUNNING:
                    return
                server_proc = self._server_proc
                funnel_proc = self._funnel_proc

            failure_reason: str | None = None
            server_rc = server_proc.poll() if server_proc is not None else -1
            if server_rc is not None:
                failure_reason = (
                    f"MCP server exited unexpectedly (code {server_rc}). Check mcp-stderr.log / mcp-audit.log."
                )
            else:
                funnel_rc = funnel_proc.poll() if funnel_proc is not None else -1
                if funnel_rc is not None:
                    failure_reason = (
                        f"Tailscale Funnel exited unexpectedly (code {funnel_rc}). Check mcp-stderr.log."
                    )
                else:
                    now = time.monotonic()
                    if now - last_health_check >= self._watcher_health_interval:
                        last_health_check = now
                        if self._probe_health(mcp_port, self._watcher_health_timeout):
                            consecutive_failures = 0
                        else:
                            consecutive_failures += 1
                            if consecutive_failures >= WATCHER_MAX_HEALTH_FAILURES:
                                failure_reason = (
                                    "MCP server failed 3 consecutive /health checks. Check mcp-stderr.log / mcp-audit.log."
                                )

            if failure_reason is None:
                continue

            with self._state_lock:
                if self._stop_event.is_set() or self._session_id != session_id:
                    return
                srv = self._server_proc
                fnl = self._funnel_proc
                fh = self._stderr_fh
                self._server_proc = None
                self._funnel_proc = None
                self._stderr_fh = None
                self._funnel_started = False

            self._teardown_resources(
                server_proc=srv,
                funnel_proc=fnl,
                stderr_fh=fh,
                tailscale_exe=tailscale_exe,
                funnel_port=funnel_port,
                turn_funnel_off=True,
            )
            with self._state_lock:
                if self._stop_event.is_set() or self._session_id != session_id:
                    return
            self._set_state(BridgeState.ERROR, error_message=failure_reason)
            self._notify("Gemini Local MCP — Crashed", failure_reason)
            return

    def update_repo_name_if_idle(self, repo_name: str) -> bool:
        """Update the displayed target repository name only when the bridge is idle."""
        with self._op_lock:
            with self._state_lock:
                if self._state in (BridgeState.RUNNING, BridgeState.STARTING, BridgeState.STOPPING):
                    return False
                self._repo_name = repo_name
                self._error_message = None
            self._emit_state()
            return True

    def stop(self) -> None:
        """Cancel any pending startup, turn Funnel off, and stop the server cleanly."""
        self._stop_event.set()
        with self._op_lock:
            with self._state_lock:
                self._session_id += 1
                was_active = self._state in (BridgeState.RUNNING, BridgeState.STARTING)
                if was_active:
                    self._state = BridgeState.STOPPING
                srv = self._server_proc
                fnl = self._funnel_proc
                fh = self._stderr_fh
                tailscale_exe = self._tailscale_exe or shutil.which("tailscale")
                funnel_port = self._funnel_port
                turn_off = self._funnel_started or fnl is not None
                watcher = self._watcher_thread

                self._server_proc = None
                self._funnel_proc = None
                self._stderr_fh = None
                self._funnel_started = False
                self._watcher_thread = None

            if was_active:
                self._emit_state()

            self._teardown_resources(
                server_proc=srv,
                funnel_proc=fnl,
                stderr_fh=fh,
                tailscale_exe=tailscale_exe,
                funnel_port=funnel_port,
                turn_funnel_off=turn_off,
            )

            if watcher is not None and watcher.is_alive() and watcher is not threading.current_thread():
                watcher.join(timeout=2.0)

            self._set_state(BridgeState.STOPPED, error_message=None)

    def restart(self) -> bool:
        """Stop the bridge and start again, reloading .env and permissions.json."""
        self.stop()
        return self.start(wait_for_tailscale=False)

    def shutdown(self) -> None:
        """Final teardown hook for Quit and atexit."""
        try:
            self.stop()
        finally:
            self._job_object.close()


_STATE_COLORS: dict[BridgeState, tuple[str, str]] = {
    BridgeState.RUNNING: ("#16A34A", "#DCFCE7"),
    BridgeState.STARTING: ("#D97706", "#FEF3C7"),
    BridgeState.STOPPING: ("#D97706", "#FEF3C7"),
    BridgeState.STOPPED: ("#6B7280", "#F3F4F6"),
    BridgeState.ERROR: ("#DC2626", "#FEE2E2"),
}


def render_badge_icon(state: BridgeState, size: int = 64) -> Any:
    """Render a crisp square rounded badge icon in memory."""
    if sys.platform != "win32":
        raise RuntimeError("Windows tray icon rendering is only supported on Windows.")
    fill_hex, accent_hex = _STATE_COLORS[state]
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(1, round(size * 4 / 64))
    radius = max(2, round(size * 14 / 64))
    outline_w = max(1, round(size * 2 / 64))
    outer_lo = round(size * 20 / 64)
    outer_hi = round(size * 44 / 64)
    inner_lo = round(size * 27 / 64)
    inner_hi = round(size * 37 / 64)
    draw.rounded_rectangle(
        (pad, pad, size - pad, size - pad),
        radius=radius,
        fill=fill_hex,
        outline="#111827",
        width=outline_w,
    )
    draw.ellipse((outer_lo, outer_lo, outer_hi, outer_hi), fill=accent_hex)
    draw.ellipse((inner_lo, inner_lo, inner_hi, inner_hi), fill=fill_hex)
    return img


def export_tray_icon(output_path: Path, state: BridgeState = BridgeState.RUNNING) -> Path:
    """Export a multi-resolution Windows .ico file for shortcuts."""
    if sys.platform != "win32":
        raise RuntimeError("Windows tray icon export is only supported on Windows.")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img = render_badge_icon(state, size=256)
    img.save(
        output_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    return output_path


def format_tooltip(snapshot: BridgeSnapshot) -> str:
    """Format a concise Windows tray tooltip (max 120 chars, zero secrets)."""
    repo_part = f" ({snapshot.repo_name})" if snapshot.repo_name else ""
    if snapshot.state == BridgeState.RUNNING:
        text = f"Gemini Local MCP — Running{repo_part}"
    elif snapshot.state == BridgeState.STARTING:
        text = f"Gemini Local MCP — Starting{repo_part}..."
    elif snapshot.state == BridgeState.STOPPING:
        text = f"Gemini Local MCP — Stopping{repo_part}..."
    elif snapshot.state == BridgeState.ERROR:
        text = f"Gemini Local MCP — Error{repo_part}"
    else:
        text = f"Gemini Local MCP — Stopped{repo_part}"
    return text[:120]


def format_status_header(snapshot: BridgeSnapshot) -> str:
    """Format the disabled status header menu item."""
    if snapshot.state == BridgeState.RUNNING:
        suffix = f" — {snapshot.repo_name}" if snapshot.repo_name else ""
        return f"Status: Running{suffix}"
    if snapshot.state == BridgeState.STARTING:
        return "Status: Starting..."
    if snapshot.state == BridgeState.STOPPING:
        return "Status: Stopping..."
    if snapshot.state == BridgeState.ERROR:
        if snapshot.error_message:
            compact = " ".join(snapshot.error_message.split())
            if len(compact) > 72:
                compact = compact[:69] + "..."
            return f"Status: Error — {compact}"
        return "Status: Error (see mcp-stderr.log / mcp-audit.log)"
    return "Status: Stopped"


def open_file_safely(path: Path, *, ensure_exists: bool = False) -> None:
    """Open a local project file in the user's editor without a console window."""
    if ensure_exists and not path.exists():
        path.touch()
    elif not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")

    if sys.platform == "win32":
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except OSError:
            subprocess.Popen(["notepad.exe", str(path)], **_no_window_kwargs())
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def build_tray_menu(
    controller: BridgeController,
    *,
    on_start: Callable[[Any, Any], None],
    on_stop: Callable[[Any, Any], None],
    on_restart: Callable[[Any, Any], None],
    on_open_audit: Callable[[Any, Any], None],
    on_open_env: Callable[[Any, Any], None],
    on_open_permissions: Callable[[Any, Any], None],
    on_quit: Callable[[Any, Any], None],
    on_switch_repo: Callable[[Any, Any], None] | None = None,
    on_copy_url: Callable[[Any, Any], None] | None = None,
    on_open_stderr: Callable[[Any, Any], None] | None = None,
) -> Any:
    """Construct the tray context menu with lifecycle, repo switcher, clipboard, and config actions."""
    if sys.platform != "win32":
        raise RuntimeError("Windows system tray menu is only supported on Windows.")

    def _noop(_icon: Any, _item: Any) -> None:
        return None

    switch_cb = on_switch_repo or _noop
    copy_cb = on_copy_url or _noop
    stderr_cb = on_open_stderr or _noop
    return pystray.Menu(
        pystray.MenuItem(
            lambda _: format_status_header(controller.snapshot),
            None,
            enabled=False,
        ),
        pystray.MenuItem(
            "Start Bridge",
            on_start,
            enabled=lambda _: controller.snapshot.state in (BridgeState.STOPPED, BridgeState.ERROR),  # type: ignore[arg-type]
        ),
        pystray.MenuItem(
            "Stop Bridge",
            on_stop,
            enabled=lambda _: controller.snapshot.state in (BridgeState.RUNNING, BridgeState.STARTING),  # type: ignore[arg-type]
        ),
        pystray.MenuItem(
            "Restart Bridge",
            on_restart,
            enabled=lambda _: controller.snapshot.state not in (BridgeState.STARTING, BridgeState.STOPPING),  # type: ignore[arg-type]
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(
            "Switch Target Repo...",
            switch_cb,
            enabled=lambda _: controller.snapshot.state not in (BridgeState.STARTING, BridgeState.STOPPING),  # type: ignore[arg-type]
        ),
        pystray.MenuItem("Copy MCP Endpoint URL", copy_cb),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open Audit Log", on_open_audit),
        pystray.MenuItem("Open Stderr Log", stderr_cb),
        pystray.MenuItem("Open .env", on_open_env),
        pystray.MenuItem("Open permissions.json", on_open_permissions),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit", on_quit),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Windows System Tray controller for gemini-local-mcp")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {PACKAGE_VERSION}",
    )
    parser.add_argument(
        "--stopped",
        action="store_true",
        help="Launch the tray icon without automatically starting the bridge.",
    )
    parser.add_argument(
        "--export-icon",
        type=Path,
        default=None,
        help="Write a multi-resolution .ico file to the given path and exit.",
    )
    args = parser.parse_args(argv)

    if sys.platform != "win32":
        print(
            "gemini-local-mcp-tray is only supported on Windows. "
            "On macOS/Linux, run ./start.sh or 'uv run gemini-local-mcp'.",
            file=sys.stderr,
        )
        return 1

    if args.export_icon is not None:
        export_tray_icon(args.export_icon)
        return 0

    mutex = SingleInstanceMutex()
    if not mutex.acquire():
        return 0 if mutex.last_error == ERROR_ALREADY_EXISTS else 1

    repo_root = SERVER_REPO_ROOT
    icon_holder: dict[str, Any] = {"icon": None}

    def on_state_change(snapshot: BridgeSnapshot) -> None:
        icon = icon_holder["icon"]
        if icon is None:
            return
        icon.icon = render_badge_icon(snapshot.state)
        icon.title = format_tooltip(snapshot)
        try:
            icon.update_menu()
        except Exception:
            pass

    def on_notify(title: str, message: str) -> None:
        icon = icon_holder["icon"]
        if icon is None:
            return
        try:
            icon.notify(message, title)
        except Exception:
            pass

    controller = BridgeController(
        repo_root=repo_root,
        on_state_change=on_state_change,
        on_notify=on_notify,
    )
    atexit.register(controller.shutdown)

    def _run_bg(fn: Callable[[], Any]) -> None:
        threading.Thread(target=fn, daemon=True).start()

    def _open_or_notify(path: Path, *, ensure_exists: bool = False) -> None:
        try:
            open_file_safely(path, ensure_exists=ensure_exists)
        except Exception as exc:
            on_notify("Gemini Local MCP", f"Could not open {path.name}: {exc}")

    def on_start(_icon: Any, _item: Any) -> None:
        _run_bg(lambda: controller.start(wait_for_tailscale=False))

    def on_stop(_icon: Any, _item: Any) -> None:
        _run_bg(controller.stop)

    def on_restart(_icon: Any, _item: Any) -> None:
        _run_bg(controller.restart)

    switch_lock = threading.Lock()

    def on_switch_repo(_icon: Any, _item: Any) -> None:
        def _switch_worker() -> None:
            if not switch_lock.acquire(blocking=False):
                return
            try:
                env_path = repo_root / ".env"
                initial_dir: Path | None = None
                try:
                    current_raw = parse_env_file(env_path).get("ALLOWED_PROJECT_ROOT", "").strip()
                    if current_raw:
                        initial_dir = Path(current_raw).expanduser().parent
                except Exception:
                    initial_dir = None

                selected = pick_git_repository_dialog(initial_dir)
                if selected is None:
                    return
                try:
                    resolved = update_env_project_root(env_path, selected, repo_root)
                except Exception as exc:
                    on_notify("Gemini Local MCP — Switch Failed", str(exc))
                    return

                was_running = controller.snapshot.state == BridgeState.RUNNING
                if was_running:
                    if controller.restart():
                        on_notify("Gemini Local MCP", f"Switched target repository to {resolved.name}.")
                elif controller.update_repo_name_if_idle(resolved.name):
                    on_notify("Gemini Local MCP", f"Target repository set to {resolved.name}.")
                elif controller.snapshot.state == BridgeState.RUNNING:
                    if controller.restart():
                        on_notify("Gemini Local MCP", f"Switched target repository to {resolved.name}.")
            finally:
                switch_lock.release()

        _run_bg(_switch_worker)

    def on_copy_url(_icon: Any, _item: Any) -> None:
        try:
            url = get_mcp_endpoint_url(repo_root)
            copy_text_to_clipboard(url)
            on_notify("Gemini Local MCP", f"Copied MCP endpoint URL: {url}")
        except Exception as exc:
            on_notify("Gemini Local MCP — Copy Failed", str(exc))

    def on_open_audit(_icon: Any, _item: Any) -> None:
        _open_or_notify(repo_root / "mcp-audit.log", ensure_exists=True)

    def on_open_stderr(_icon: Any, _item: Any) -> None:
        _open_or_notify(repo_root / "mcp-stderr.log", ensure_exists=True)

    def on_open_env(_icon: Any, _item: Any) -> None:
        _open_or_notify(repo_root / ".env", ensure_exists=False)

    def on_open_permissions(_icon: Any, _item: Any) -> None:
        _open_or_notify(repo_root / "permissions.json", ensure_exists=False)

    def on_quit(icon: Any, _item: Any) -> None:
        def _quit_worker() -> None:
            controller.shutdown()
            try:
                icon.stop()
            except Exception:
                pass

        _run_bg(_quit_worker)

    initial_snapshot = controller.snapshot
    icon = pystray.Icon(
        "gemini-local-mcp",
        icon=render_badge_icon(initial_snapshot.state),
        title=format_tooltip(initial_snapshot),
        menu=build_tray_menu(
            controller,
            on_start=on_start,
            on_stop=on_stop,
            on_restart=on_restart,
            on_open_audit=on_open_audit,
            on_open_env=on_open_env,
            on_open_permissions=on_open_permissions,
            on_quit=on_quit,
            on_switch_repo=on_switch_repo,
            on_copy_url=on_copy_url,
            on_open_stderr=on_open_stderr,
        ),
    )
    icon_holder["icon"] = icon

    def setup(tray_icon: Any) -> None:
        tray_icon.visible = True
        if not args.stopped:
            _run_bg(lambda: controller.start(wait_for_tailscale=True))

    try:
        icon.run(setup=setup)
    finally:
        controller.shutdown()
        mutex.release()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
