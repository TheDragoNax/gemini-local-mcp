from __future__ import annotations

import os
import re
import threading
import weakref
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from .audit import AuditLogger
from .sandbox import PermissionsManager, load_permissions_deny

if TYPE_CHECKING:
    from .auth import OAuthFlowState, TokenStore

SERVER_REPO_ROOT = Path(__file__).resolve().parents[2]
DOTENV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SUPPORTED_SCOPE = "mcp:local"
READ_ONLY_SCOPE = "mcp:read"
SUPPORTED_SCOPES: tuple[str, ...] = (SUPPORTED_SCOPE, READ_ONLY_SCOPE)

MAX_READ_BYTES = 200 * 1024  # 200 KB slice/write cap
MAX_FILE_BYTES = MAX_READ_BYTES
MAX_SLICEABLE_FILE_BYTES = 5 * 1024 * 1024  # 5 MB max file size for sliced reads
MAX_TREE_ENTRIES = 500
MAX_SEARCH_MATCHES = 80
MAX_GIT_COMMITS = 30
GIT_TIMEOUT_SECONDS = 5
SEARCH_TIMEOUT_SECONDS = 5.0

PLACEHOLDER_PUBLIC_URLS = frozenset(
    {
        "https://mcp-local.yourdomain.com",
        "https://your-machine.your-tailnet.ts.net",
    }
)


@dataclass(frozen=True)
class ServerConfig:
    public_base_url: str
    public_host: str
    resource_url: str
    mcp_port: int
    allowed_project_root: Path
    oauth_client_id: str
    oauth_client_secret: str
    owner_approval_passphrase: str
    token_store_path: Path
    permissions_path: Path | None = None
    audit_log_path: Path | None = None
    transport_mode: Literal["http", "stdio"] = "http"


class _ManagedFileLock:
    """Weak-referenceable mutex wrapper for per-file edit/delete serialization."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def acquire(self) -> bool:
        return self._lock.acquire()

    def release(self) -> None:
        self._lock.release()

    def __enter__(self) -> _ManagedFileLock:
        self._lock.acquire()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._lock.release()


class FileLockRegistry:
    """Thread-safe registry providing one weak-referenced lock per resolved project file path."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: weakref.WeakValueDictionary[Path, _ManagedFileLock] = weakref.WeakValueDictionary()

    def get_lock(self, target: Path) -> _ManagedFileLock:
        key = target.resolve(strict=False)
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = _ManagedFileLock()
                self._locks[key] = lock
            return lock

    def lock_for(self, target: Path) -> _ManagedFileLock:
        return self.get_lock(target)

    @contextmanager
    def acquire(self, target: Path) -> Iterator[None]:
        """Hold a strong local reference to the lock across the critical section."""
        lock = self.get_lock(target)
        with lock:
            yield


@dataclass
class ServerRuntime:
    """Shared mutable runtime container avoiding stale by-value module global copies."""

    config: ServerConfig
    permissions: PermissionsManager
    audit: AuditLogger
    file_locks: FileLockRegistry = field(default_factory=FileLockRegistry)
    token_store: TokenStore | None = None
    flow_state: OAuthFlowState | None = None


def parse_dotenv_file(dotenv_path: Path) -> dict[str, str]:
    """Parse a .env file safely without shell execution."""
    parsed: dict[str, str] = {}
    if not dotenv_path.is_file():
        return parsed
    for raw_line in dotenv_path.read_text(encoding="utf-8-sig").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = DOTENV_LINE_RE.match(raw_line)
        if not match:
            continue
        key, val = match.group(1), match.group(2).strip()
        if val.startswith(('"', "'")):
            quote_char = val[0]
            close_idx = val.find(quote_char, 1)
            if close_idx != -1:
                trailing = val[close_idx + 1 :].strip()
                if not trailing or trailing.startswith("#"):
                    parsed[key] = val[1:close_idx]
                    continue
        parsed[key] = re.sub(r"\s+#.*$", "", val).strip()
    return parsed


def _merge_env(
    env: Mapping[str, str] | None,
    *,
    dotenv_path: Path | None,
    effective_server_root: Path,
) -> dict[str, str]:
    if env is not None:
        return dict(env)
    merged = dict(os.environ)
    env_file = dotenv_path or (effective_server_root / ".env")
    for key, val in parse_dotenv_file(env_file).items():
        merged.setdefault(key, val)
    return merged


def _validate_allowed_project_root(raw_root: str, effective_server_root: Path) -> Path:
    stripped = raw_root.strip()
    if not stripped:
        raise ValueError("ALLOWED_PROJECT_ROOT must be explicitly set.")

    try:
        project_root = Path(stripped).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"ALLOWED_PROJECT_ROOT does not exist or cannot be resolved: {stripped}") from exc

    if not project_root.is_dir():
        raise ValueError("ALLOWED_PROJECT_ROOT must point to a directory.")
    if project_root == Path.home().resolve():
        raise ValueError("ALLOWED_PROJECT_ROOT must not be the user's home directory.")
    if project_root == Path(project_root.anchor) or project_root.parent == project_root:
        raise ValueError("ALLOWED_PROJECT_ROOT must not be a filesystem or drive root.")
    if (
        effective_server_root == project_root
        or effective_server_root.is_relative_to(project_root)
        or project_root.is_relative_to(effective_server_root)
    ):
        raise ValueError("ALLOWED_PROJECT_ROOT must not overlap with the gemini-local-mcp directory.")
    if not (project_root / ".git").exists():
        raise ValueError("ALLOWED_PROJECT_ROOT must be a Git repository or worktree (missing .git).")
    return project_root


def load_config_from_env(
    env: Mapping[str, str] | None = None,
    *,
    dotenv_path: Path | None = None,
    server_root: Path | None = None,
) -> ServerConfig:
    """Load and strictly validate Streamable HTTP server configuration."""
    effective_server_root = (server_root or SERVER_REPO_ROOT).resolve()
    merged_env = _merge_env(env, dotenv_path=dotenv_path, effective_server_root=effective_server_root)

    raw_base_url = merged_env.get("PUBLIC_BASE_URL", "").strip()
    if not raw_base_url:
        raise ValueError("PUBLIC_BASE_URL must be set.")
    if raw_base_url.lower() in PLACEHOLDER_PUBLIC_URLS:
        raise ValueError("PUBLIC_BASE_URL must be updated from the placeholder value.")
    if raw_base_url.endswith("/"):
        raise ValueError("PUBLIC_BASE_URL must not have a trailing slash.")
    parsed_url = urlsplit(raw_base_url)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.path != ""
        or parsed_url.query != ""
        or parsed_url.fragment != ""
        or any(ch.isspace() for ch in raw_base_url)
    ):
        raise ValueError("PUBLIC_BASE_URL must be an https:// origin with a valid hostname and no path/trailing slash.")

    try:
        parsed_port = parsed_url.port
    except ValueError as exc:
        raise ValueError("PUBLIC_BASE_URL contains an invalid port.") from exc
    if parsed_port == 0:
        raise ValueError("PUBLIC_BASE_URL must not use port 0.")

    hostname = parsed_url.hostname.lower()
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    if parsed_port is None or parsed_port == 443:
        public_host = host_part
        if parsed_port == 443:
            netloc_no_port = parsed_url.netloc.rsplit(":", 1)[0]
            raw_base_url = f"https://{netloc_no_port}"
    else:
        public_host = f"{host_part}:{parsed_port}"
    resource_url = f"{raw_base_url}/mcp"

    raw_port = merged_env.get("MCP_PORT", "8765").strip() or "8765"
    try:
        mcp_port = int(raw_port)
    except ValueError as exc:
        raise ValueError("MCP_PORT must be an integer between 1 and 65535.") from exc
    if not (1 <= mcp_port <= 65535):
        raise ValueError("MCP_PORT must be between 1 and 65535.")

    client_id = merged_env.get("OAUTH_CLIENT_ID", "").strip()
    client_secret = merged_env.get("OAUTH_CLIENT_SECRET", "").strip()
    passphrase = merged_env.get("OWNER_APPROVAL_PASSPHRASE", "").strip()
    for name, val in (
        ("OAUTH_CLIENT_ID", client_id),
        ("OAUTH_CLIENT_SECRET", client_secret),
        ("OWNER_APPROVAL_PASSPHRASE", passphrase),
    ):
        if len(val) < 12:
            raise ValueError(f"{name} must be at least 12 characters long.")

    project_root = _validate_allowed_project_root(merged_env.get("ALLOWED_PROJECT_ROOT", ""), effective_server_root)

    token_store_path = effective_server_root / ".mcp_tokens.json"
    permissions_path = effective_server_root / "permissions.json"
    audit_log_path = effective_server_root / "mcp-audit.log"
    load_permissions_deny(permissions_path)

    return ServerConfig(
        public_base_url=raw_base_url,
        public_host=public_host,
        resource_url=resource_url,
        mcp_port=mcp_port,
        allowed_project_root=project_root,
        oauth_client_id=client_id,
        oauth_client_secret=client_secret,
        owner_approval_passphrase=passphrase,
        token_store_path=token_store_path,
        permissions_path=permissions_path,
        audit_log_path=audit_log_path,
        transport_mode="http",
    )


def load_stdio_config_from_env(
    env: Mapping[str, str] | None = None,
    *,
    project_root_override: str | None = None,
    dotenv_path: Path | None = None,
    server_root: Path | None = None,
) -> ServerConfig:
    """Load and validate minimal configuration for local --stdio IDE mode."""
    effective_server_root = (server_root or SERVER_REPO_ROOT).resolve()
    merged_env = _merge_env(env, dotenv_path=dotenv_path, effective_server_root=effective_server_root)

    raw_root = project_root_override if project_root_override is not None else merged_env.get("ALLOWED_PROJECT_ROOT", "")
    project_root = _validate_allowed_project_root(raw_root, effective_server_root)

    permissions_path = effective_server_root / "permissions.json"
    audit_log_path = effective_server_root / "mcp-audit.log"
    load_permissions_deny(permissions_path)

    return ServerConfig(
        public_base_url="",
        public_host="127.0.0.1",
        resource_url="",
        mcp_port=0,
        allowed_project_root=project_root,
        oauth_client_id="",
        oauth_client_secret="",
        owner_approval_passphrase="",
        token_store_path=effective_server_root / ".mcp_tokens.json",
        permissions_path=permissions_path,
        audit_log_path=audit_log_path,
        transport_mode="stdio",
    )
