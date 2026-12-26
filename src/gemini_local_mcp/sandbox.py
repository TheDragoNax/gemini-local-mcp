from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
from pathlib import Path, PurePosixPath, PureWindowsPath

import pathspec
from mcp.server.mcpserver.exceptions import ResourceError, ToolError

DENIED_DIR_NAMES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__"})
DENIED_FILE_NAMES = frozenset(
    {
        ".env",
        ".htpasswd",
        ".mcp_tokens.json",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "kubeconfig",
        "terraform.tfstate",
    }
)
DENIED_SUFFIXES = frozenset(
    {".jks", ".kdbx", ".key", ".keystore", ".kubeconfig", ".ovpn", ".p12", ".pem", ".pfx", ".tfstate", ".tfvars"}
)
WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        *(f"COM{i}" for i in range(0, 10)),
        *(f"LPT{i}" for i in range(0, 10)),
    }
)
PROTECTED_AGENT_DIRS = frozenset({".agents", ".agent"})
SKILL_READ_PREFIXES = (".agents/skills/", ".agent/skills/", ".agents/rules/", ".agent/rules/")


class SandboxError(ToolError, ResourceError, ValueError):
    """Raised when a requested path or file operation violates sandbox policy."""


class ScopeDeniedError(ToolError, PermissionError):
    """Raised when the active OAuth token lacks the scope required for a write or delete operation."""


def load_permissions_deny(permissions_path: Path | None) -> tuple[str, ...]:
    """Load and fail-closed validate server-side permissions.json deny patterns."""
    if permissions_path is None or not permissions_path.exists():
        return ()
    if not permissions_path.is_file():
        raise ValueError(f"permissions.json must be a regular file: {permissions_path}")

    try:
        raw_text = permissions_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to parse permissions.json: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("permissions.json root must be a JSON object.")
    permissions_obj = data.get("permissions")
    if not isinstance(permissions_obj, dict):
        raise ValueError("permissions.json must contain a 'permissions' object.")
    deny_list = permissions_obj.get("deny")
    if not isinstance(deny_list, list):
        raise ValueError("permissions.json 'permissions.deny' must be a list of strings.")

    patterns: list[str] = []
    for entry in deny_list:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError("Each entry in permissions.deny must be a non-empty string.")
        cleaned = entry.strip()
        if cleaned.startswith("!"):
            raise ValueError(f"Negation patterns ('!') are not allowed in permissions.deny: {cleaned!r}")
        patterns.append(cleaned)
    return tuple(patterns)


def _is_denied_segment(segment: str) -> bool:
    lowered = segment.lower()
    if lowered in DENIED_DIR_NAMES or lowered in DENIED_FILE_NAMES:
        return True
    if lowered.startswith(".env."):
        return True
    if ".tfstate." in lowered:
        return True
    if any(lowered.endswith(suffix) for suffix in DENIED_SUFFIXES):
        return True
    return False


class PermissionsPolicy:
    """Two-layer fail-closed deny policy (built-in baseline OR permissions.json)."""

    def __init__(self, deny_patterns: tuple[str, ...] = ()) -> None:
        self.deny_patterns = deny_patterns
        if deny_patterns:
            normalized_patterns = [p.replace("\\", "/") for p in deny_patterns]
            self._spec_exact: pathspec.GitIgnoreSpec | None = pathspec.GitIgnoreSpec.from_lines(normalized_patterns)
            self._spec_lower: pathspec.GitIgnoreSpec | None = pathspec.GitIgnoreSpec.from_lines(
                [p.lower() for p in normalized_patterns]
            )
        else:
            self._spec_exact = None
            self._spec_lower = None

    @classmethod
    def from_path(cls, permissions_path: Path | None) -> PermissionsPolicy:
        return cls(load_permissions_deny(permissions_path))

    def is_denied(self, rel_posix: str, *, is_dir: bool = False) -> bool:
        """Return True if rel_posix matches EITHER baseline rules OR permissions.json."""
        clean = rel_posix.replace("\\", "/").strip("/")
        if not clean or clean == ".":
            return False

        parts = [part for part in clean.split("/") if part not in ("", ".")]
        for part in parts:
            if _is_denied_segment(part):
                return True

        if self._spec_exact is None or self._spec_lower is None:
            return False

        candidates: list[str] = []
        for idx in range(1, len(parts)):
            prefix = "/".join(parts[:idx])
            candidates.append(f"{prefix}/")
            candidates.append(prefix)
        candidates.append(clean)
        if is_dir:
            candidates.append(f"{clean}/")

        for cand in candidates:
            if self._spec_exact.match_file(cand) or self._spec_lower.match_file(cand.lower()):
                return True
        return False


class PermissionsManager:
    """Fail-closed, stat-cached hot-reloader for server-side permissions.json."""

    def __init__(self, permissions_path: Path | None) -> None:
        self.permissions_path = permissions_path
        self._lock = threading.Lock()
        self._cached_sig: tuple[int, int] | None = None
        self._cached_policy: PermissionsPolicy | None = None
        self._had_existing_file = False
        self.snapshot()

    def snapshot(self) -> PermissionsPolicy:
        """Return a consistent PermissionsPolicy for one tool call; never fall back to stale cache."""
        with self._lock:
            if self.permissions_path is None:
                return PermissionsPolicy(())

            try:
                st = self.permissions_path.stat()
            except FileNotFoundError as exc:
                self._cached_sig = None
                self._cached_policy = None
                if self._had_existing_file:
                    raise SandboxError(
                        "permissions.json was removed at runtime; refusing operation fail-closed."
                    ) from exc
                return PermissionsPolicy(())
            except OSError as exc:
                self._cached_sig = None
                self._cached_policy = None
                raise SandboxError(f"Unable to stat permissions.json: {exc}") from exc

            if not stat.S_ISREG(st.st_mode):
                self._cached_sig = None
                self._cached_policy = None
                raise SandboxError(f"permissions.json must be a regular file: {self.permissions_path}")

            sig = (int(st.st_mtime_ns), int(st.st_size))
            if self._cached_policy is not None and self._cached_sig == sig:
                return self._cached_policy

            try:
                patterns = load_permissions_deny(self.permissions_path)
            except ValueError as exc:
                self._cached_sig = None
                self._cached_policy = None
                raise SandboxError(str(exc)) from exc

            policy = PermissionsPolicy(patterns)
            self._had_existing_file = True
            self._cached_sig = sig
            self._cached_policy = policy
            return policy


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return False
    return False


def _validate_windows_segment(part: str) -> None:
    if ":" in part:
        raise SandboxError(f"Colon / alternate data stream syntax is not allowed: '{part}'.")
    if part.endswith(".") or part.endswith(" "):
        raise SandboxError(f"Trailing dot or space in path segment is not allowed: '{part}'.")
    stem = part.split(".", 1)[0].rstrip(" .").upper()
    if stem in WINDOWS_RESERVED_NAMES:
        raise SandboxError(f"Reserved Windows device name is not allowed: '{part}'.")


def has_hidden_or_agent_segment(rel_path: Path) -> bool:
    """Return True if any path segment starts with '.' or enters .agents/.agent."""
    for part in rel_path.parts:
        if part.startswith(".") or part.lower() in PROTECTED_AGENT_DIRS:
            return True
    return False


def _resolve_safe_path(
    project_root: Path,
    relative_path: str,
    allow_missing_leaf: bool = False,
    policy: PermissionsPolicy | None = None,
) -> Path:
    """Resolve a user-supplied relative path strictly inside project_root."""
    active_policy = policy or PermissionsPolicy(())

    if not isinstance(relative_path, str):
        raise SandboxError("Path must be a string.")
    if "\x00" in relative_path:
        raise SandboxError("Path contains null bytes.")

    stripped = relative_path.strip()
    if not stripped:
        raise SandboxError("Path must not be empty.")

    p_native = Path(stripped)
    p_win = PureWindowsPath(stripped)
    p_posix = PurePosixPath(stripped)
    if (
        p_native.is_absolute()
        or p_native.drive
        or p_native.root
        or p_win.is_absolute()
        or p_win.drive
        or p_win.root
        or p_posix.is_absolute()
    ):
        raise SandboxError("Absolute paths and drive letters are not allowed.")

    normalized = stripped.replace("\\", "/")
    raw_parts = [part for part in normalized.split("/") if part not in ("", ".")]
    for idx, part in enumerate(raw_parts):
        if part == "..":
            raise SandboxError("Path traversal ('..') is not allowed.")
        _validate_windows_segment(part)
        prefix = "/".join(raw_parts[: idx + 1])
        is_parent_dir = idx < len(raw_parts) - 1
        if active_policy.is_denied(prefix, is_dir=is_parent_dir):
            raise SandboxError(f"Access to protected path '{prefix}' is denied.")

    current = project_root
    for part in raw_parts:
        current = current / part
        if _is_reparse_or_symlink(current):
            raise SandboxError(f"Symlink or junction traversal is not allowed: '{part}'.")

    if not raw_parts:
        return project_root

    candidate = project_root.joinpath(*raw_parts)
    if not allow_missing_leaf:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise SandboxError(f"Path does not exist: '{relative_path}'.") from exc
    else:
        if candidate.exists() or _is_reparse_or_symlink(candidate):
            if _is_reparse_or_symlink(candidate):
                raise SandboxError("Symlink or junction targets are not allowed.")
            resolved = candidate.resolve(strict=True)
        else:
            ancestor = candidate
            tail: list[str] = []
            while ancestor != project_root and not ancestor.exists() and not _is_reparse_or_symlink(ancestor):
                tail.append(ancestor.name)
                ancestor = ancestor.parent
            if ancestor != project_root and _is_reparse_or_symlink(ancestor):
                raise SandboxError("Symlink or junction ancestor is not allowed.")
            resolved_ancestor = ancestor.resolve(strict=True)
            if resolved_ancestor != project_root and not resolved_ancestor.is_relative_to(project_root):
                raise SandboxError("Resolved ancestor escapes project root.")
            resolved = resolved_ancestor.joinpath(*reversed(tail))

    if resolved != project_root and not resolved.is_relative_to(project_root):
        raise SandboxError("Resolved path escapes project root.")

    rel_posix = resolved.relative_to(project_root).as_posix()
    is_target_dir = resolved.is_dir() if resolved.exists() else False
    if active_policy.is_denied(rel_posix, is_dir=is_target_dir):
        raise SandboxError(f"Access to protected path '{rel_posix}' is denied.")
    return resolved


_UMASK_LOCK = threading.Lock()


def _current_umask() -> int:
    """Read process umask fail-closed (temporarily tightening to 0o077 rather than 0o000)."""
    with _UMASK_LOCK:
        cur = os.umask(0o077)
        os.umask(cur)
        return cur


def _atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    mode: int | None = 0o600,
    preserve_mode: bool = False,
) -> None:
    """Write raw bytes atomically using tempfile.mkstemp + close + os.replace.

    Defaults to mode 0o600 for sensitive config/secret files. Pass
    `mode=None, preserve_mode=True` for target repository files so existing
    POSIX permissions (e.g. +x scripts) are preserved and new files respect umask.
    """
    existing_mode: int | None = None
    if preserve_mode and target.exists():
        existing_mode = stat.S_IMODE(target.stat().st_mode)

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".tmp", dir=str(target.parent))
    fd_owned = False
    try:
        fchmod = getattr(os, "fchmod", None)
        if callable(fchmod):
            desired_mode: int | None
            if preserve_mode:
                desired_mode = existing_mode if existing_mode is not None else (0o666 & ~_current_umask())
            else:
                desired_mode = mode
            if desired_mode is not None:
                fchmod(fd, desired_mode)
        fd_owned = True
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if not fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
