from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

import anyio.to_thread
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .audit import AuditLogger, _restrict_file_permissions, audit_log, request_id_var
from .config import READ_ONLY_SCOPE, SUPPORTED_SCOPE, SUPPORTED_SCOPES, ServerConfig

PKCE_CHALLENGE_RE = re.compile(r"\A[A-Za-z0-9_-]{43,128}\Z")
PKCE_VERIFIER_RE = re.compile(r"\A[A-Za-z0-9._~-]{43,128}\Z")

ALLOWED_GOOGLE_REDIRECT_HOSTS = frozenset(
    {
        "oauth-redirect.googleusercontent.com",
        "oauth-redirect-sandbox.googleusercontent.com",
        "oauth-redirect-test.googleusercontent.com",
    }
)
ALLOWED_LOCAL_REDIRECT_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
RESERVED_OAUTH_CALLBACK_PARAMS = frozenset(
    {"code", "state", "error", "error_description", "error_uri", "iss"}
)

ACCESS_TOKEN_TTL_SECONDS = 3600
REFRESH_TOKEN_TTL_SECONDS = 30 * 86400
AUTH_CODE_TTL_SECONDS = 300
CSRF_NONCE_TTL_SECONDS = 600
LOCKOUT_WINDOW_SECONDS = 300
MAX_FAILED_PASSPHRASE_ATTEMPTS = 5
MAX_AUTHORIZE_POST_ATTEMPTS = 20
AUTHORIZE_POST_WINDOW_SECONDS = 300
MAX_TOKEN_FAILURE_ATTEMPTS = 10
MAX_PUBLIC_CLIENT_FAILURE_ATTEMPTS = 30
MAX_DCR_REGISTER_ATTEMPTS = 10
DCR_RATE_WINDOW_SECONDS = 300
PENDING_DCR_TTL_SECONDS = 900
MAX_PENDING_DCR_CLIENTS = 32
MAX_PENDING_DCR_PER_CALLER = 4
MAX_REGISTERED_CLIENTS = 16
MAX_CONSUMED_JTIS = 1024
MAX_AUTH_CODES = 16
MAX_ACTIVE_ACCESS_TOKENS = 16
MAX_ACTIVE_REFRESH_TOKENS = 5
MAX_RATE_LIMIT_KEYS = 2048
MAX_OAUTH_BODY_BYTES = 16 * 1024

ALLOWED_DCR_GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
ALLOWED_DCR_AUTH_METHODS = frozenset({"none", "client_secret_post", "client_secret_basic"})

NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
CORS_ALLOW_METHODS = "GET, POST, DELETE, OPTIONS"
CORS_ALLOW_METHODS_SET = frozenset({"GET", "POST", "DELETE", "OPTIONS"})
CORS_ALLOW_HEADERS = "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id"
CORS_EXPOSE_HEADERS = "Mcp-Session-Id, WWW-Authenticate"


def _has_unsafe_header_chars(value: str) -> bool:
    """Return True if a security header is empty, whitespace-padded, or contains control/whitespace chars."""
    if not value or value != value.strip():
        return True
    return any(ord(ch) < 33 or ord(ch) == 127 for ch in value)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ScopeEscalationError(ValueError):
    """Raised when a refresh_token request attempts to escalate beyond its granted scopes."""


def _parse_and_validate_scopes(
    raw_scope: str,
    *,
    default: tuple[str, ...] = (SUPPORTED_SCOPE,),
) -> list[str] | None:
    """Parse OAuth space-separated scopes fail-closed against SUPPORTED_SCOPES."""
    cleaned = raw_scope.strip()
    if not cleaned:
        return list(default)
    tokens = cleaned.split()
    if any(tok not in SUPPORTED_SCOPES for tok in tokens):
        return None
    if SUPPORTED_SCOPE in tokens:
        return [SUPPORTED_SCOPE]
    return [READ_ONLY_SCOPE]


def _effective_token_scopes(rec: Mapping[str, Any]) -> list[str]:
    """Resolve persisted token scopes, defaulting legacy records missing 'scopes' to mcp:local."""
    if "scopes" not in rec or rec["scopes"] is None:
        return [SUPPORTED_SCOPE]
    raw_scopes = rec["scopes"]
    if not isinstance(raw_scopes, list) or not raw_scopes:
        return []
    if any(not isinstance(s, str) or s not in SUPPORTED_SCOPES for s in raw_scopes):
        return []
    if SUPPORTED_SCOPE in raw_scopes:
        return [SUPPORTED_SCOPE]
    return [READ_ONLY_SCOPE]


class SlidingWindowLimiter:
    """Bounded LRU-evicting per-key sliding-window rate limiter using monotonic timestamps."""

    def __init__(
        self,
        max_attempts: int,
        window_seconds: float,
        max_keys: int = MAX_RATE_LIMIT_KEYS,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}

    def _prune(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        attempts = [ts for ts in self._buckets.get(key, ()) if ts > cutoff]
        if attempts:
            self._buckets[key] = attempts
        else:
            self._buckets.pop(key, None)
        return attempts

    def _prune_all_expired(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired = [k for k, vals in self._buckets.items() if not any(ts > cutoff for ts in vals)]
        for k in expired:
            del self._buckets[k]

    def _touch_bucket(self, key: str, attempts: list[float], now: float) -> None:
        if key in self._buckets:
            del self._buckets[key]
        elif len(self._buckets) >= self.max_keys:
            self._prune_all_expired(now)
            if len(self._buckets) >= self.max_keys and self._buckets:
                oldest = next(iter(self._buckets))
                del self._buckets[oldest]
        self._buckets[key] = attempts

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(key, now)
            if attempts:
                self._touch_bucket(key, attempts, now)
            return len(attempts) >= self.max_attempts

    def record(self, key: str) -> bool:
        """Record an event and return True if the caller has now reached the limit."""
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(key, now)
            if len(attempts) < self.max_attempts:
                attempts.append(now)
            self._touch_bucket(key, attempts, now)
            return len(attempts) >= self.max_attempts

    def consume_if_allowed(self, key: str) -> bool:
        """Return True and record one hit if under limit; return False if rate-limited."""
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(key, now)
            if len(attempts) >= self.max_attempts:
                self._touch_bucket(key, attempts, now)
                return False
            attempts.append(now)
            self._touch_bucket(key, attempts, now)
            return True

    def clear(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class TokenStore:
    """Cross-platform persistent OAuth 2.1 token and approved-DCR client store."""

    def __init__(self, path: os.PathLike[str] | str) -> None:
        from pathlib import Path

        self.path = Path(path)
        self._lock_path = self.path.with_name(f".tokens_{self.path.name}.lock")
        self._lock = threading.RLock()
        self._local = threading.local()
        self._file_sig: tuple[int, int, int] | None = None
        self._corrupt_on_disk = False
        self._data: dict[str, Any] = self._empty_data()
        with self._lock, self._file_lock(create=False):
            self._reload_if_changed()

    @staticmethod
    def _empty_data() -> dict[str, Any]:
        return {
            "version": 1,
            "rev": 0,
            "access_tokens": {},
            "refresh_tokens": {},
            "registered_clients": {},
        }

    @contextmanager
    def _file_lock(self, *, create: bool) -> Iterator[None]:
        """Acquire a re-entrant cross-process OS file lock on a sidecar lock file."""
        depth = int(getattr(self._local, "lock_depth", 0))
        if depth > 0:
            self._local.lock_depth = depth + 1
            try:
                yield
            finally:
                self._local.lock_depth = depth
            return

        if not create and not self.path.exists():
            yield
            return

        self.path.parent.mkdir(parents=True, exist_ok=True)
        existed = self._lock_path.exists()
        flags = os.O_CREAT | os.O_RDWR
        fd = os.open(str(self._lock_path), flags, 0o600)
        locked = False
        try:
            if not existed:
                _restrict_file_permissions(self._lock_path)
            if sys.platform == "win32":
                import msvcrt

                # Ensure lock file has at least 1 byte for byte-range locking.
                st = os.fstat(fd)
                if st.st_size == 0:
                    os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
                deadline = time.monotonic() + 5.0
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True

            self._local.lock_depth = 1
            yield
        finally:
            self._local.lock_depth = 0
            if locked:
                try:
                    if sys.platform == "win32":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)

    def _reload_if_changed(self) -> None:
        with self._lock, self._file_lock(create=False):
            try:
                st = self.path.stat()
            except FileNotFoundError:
                if self._file_sig is not None or self._corrupt_on_disk:
                    self._data = self._empty_data()
                    self._file_sig = None
                    self._corrupt_on_disk = False
                return
            except OSError:
                self._data = self._empty_data()
                self._file_sig = None
                self._corrupt_on_disk = False
                return

            sig = (int(st.st_mtime_ns), int(st.st_size), int(getattr(st, "st_ino", 0)))
            if self._file_sig == sig:
                return

            try:
                raw_text = self.path.read_text(encoding="utf-8")
            except OSError:
                # Transient read failure (e.g. AV lock): fail closed without caching sig so next call retries.
                self._data = self._empty_data()
                self._file_sig = None
                self._corrupt_on_disk = False
                return

            try:
                raw = json.loads(raw_text)
                if (
                    isinstance(raw, dict)
                    and isinstance(raw.get("access_tokens", {}), dict)
                    and isinstance(raw.get("refresh_tokens", {}), dict)
                    and isinstance(raw.get("registered_clients", {}), dict)
                ):
                    self._data = {
                        "version": 1,
                        "rev": int(raw.get("rev", 0)),
                        "access_tokens": dict(raw.get("access_tokens", {})),
                        "refresh_tokens": dict(raw.get("refresh_tokens", {})),
                        "registered_clients": dict(raw.get("registered_clients", {})),
                    }
                    self._corrupt_on_disk = False
                else:
                    self._data = self._empty_data()
                    self._corrupt_on_disk = True
            except (UnicodeDecodeError, ValueError, TypeError):
                self._data = self._empty_data()
                self._corrupt_on_disk = True
            self._file_sig = sig

    @staticmethod
    def _cap_bucket(bucket: dict[str, Any], limit: int) -> dict[str, Any]:
        if len(bucket) <= limit:
            return bucket
        ordered = sorted(
            bucket.items(),
            key=lambda item: (
                int(item[1].get("last_used_at", item[1].get("created_at", 0))),
                int(item[1].get("created_at", 0)),
            ),
            reverse=True,
        )
        return dict(ordered[:limit])

    def _prune_expired_in(self, data: dict[str, Any], now: int) -> None:
        access = {k: v for k, v in data["access_tokens"].items() if int(v.get("expires_at", 0)) > now}
        refresh = {k: v for k, v in data["refresh_tokens"].items() if int(v.get("expires_at", 0)) > now}
        data["access_tokens"] = self._cap_bucket(access, MAX_ACTIVE_ACCESS_TOKENS)
        data["refresh_tokens"] = self._cap_bucket(refresh, MAX_ACTIVE_REFRESH_TOKENS)
        data["registered_clients"] = self._cap_bucket(
            data.get("registered_clients", {}), MAX_REGISTERED_CLIENTS
        )

    def _prune_expired(self, now: int) -> None:
        self._prune_expired_in(self._data, now)

    def _save_draft(self, draft: dict[str, Any], *, allow_corrupt_overwrite: bool = False) -> None:
        from pathlib import Path

        if self._corrupt_on_disk and not allow_corrupt_overwrite:
            raise OSError("Refusing to overwrite corrupt token store file.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        prev_mtime_ns = self._file_sig[0] if self._file_sig is not None else None
        draft["rev"] = int(draft.get("rev", 0)) + 1
        fd, tmp_name = tempfile.mkstemp(prefix=".tokens_", suffix=".tmp", dir=str(self.path.parent))
        fd_owned = False
        try:
            fchmod = getattr(os, "fchmod", None)
            if callable(fchmod):
                fchmod(fd, 0o600)
            payload = json.dumps(draft, indent=2, sort_keys=True) + "\n"
            fd_owned = True
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            _restrict_file_permissions(Path(tmp_name))
            os.replace(tmp_name, self.path)
        except Exception:
            if not fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            self._file_sig = None
            raise

        self._data = draft
        self._corrupt_on_disk = False
        _restrict_file_permissions(self.path)
        try:
            st = self.path.stat()
            if prev_mtime_ns is not None and int(st.st_mtime_ns) <= prev_mtime_ns:
                os.utime(self.path, ns=(int(st.st_atime_ns), prev_mtime_ns + 1_000))
                st = self.path.stat()
            self._file_sig = (int(st.st_mtime_ns), int(st.st_size), int(getattr(st, "st_ino", 0)))
        except OSError:
            self._file_sig = None

    def _save(self) -> None:
        self._save_draft(copy.deepcopy(self._data))

    def persist_approved_client(self, client_record: Mapping[str, Any]) -> None:
        """Persist an owner-approved dynamically registered OAuth client."""
        client_id = str(client_record["client_id"])
        with self._lock, self._file_lock(create=True):
            self._reload_if_changed()
            if self._corrupt_on_disk:
                raise OSError("Refusing to overwrite corrupt token store file.")
            draft = copy.deepcopy(self._data)
            clients = draft.setdefault("registered_clients", {})
            created_at_val = int(client_record.get("created_at", int(time.time())))
            clients[client_id] = {
                "client_id": client_id,
                "client_name": str(client_record.get("client_name", "MCP Client")),
                "redirect_uris": list(client_record.get("redirect_uris", [])),
                "token_endpoint_auth_method": str(client_record.get("token_endpoint_auth_method", "none")),
                "grant_types": list(client_record.get("grant_types", ["authorization_code", "refresh_token"])),
                "client_secret_hash": client_record.get("client_secret_hash"),
                "created_at": created_at_val,
                "last_used_at": int(client_record.get("last_used_at", created_at_val)),
            }
            self._prune_expired_in(draft, int(time.time()))
            self._save_draft(draft)

    async def persist_approved_client_async(self, client_record: Mapping[str, Any]) -> None:
        await anyio.to_thread.run_sync(self.persist_approved_client, client_record)

    def get_registered_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock, self._file_lock(create=False):
            self._reload_if_changed()
            rec = self._data.get("registered_clients", {}).get(client_id)
            if not isinstance(rec, dict):
                return None
            return dict(rec)

    def issue_initial_tokens(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str,
        issue_refresh_token: bool = True,
    ) -> tuple[str, str | None, int]:
        now = int(time.time())
        access_token = secrets.token_urlsafe(32)
        refresh_token: str | None = secrets.token_urlsafe(40) if issue_refresh_token else None
        refresh_hash = _sha256_hex(refresh_token) if refresh_token is not None else None
        with self._lock, self._file_lock(create=True):
            self._reload_if_changed()
            if self._corrupt_on_disk:
                raise OSError("Refusing to overwrite corrupt token store file.")
            draft = copy.deepcopy(self._data)
            draft["access_tokens"][_sha256_hex(access_token)] = {
                "client_id": client_id,
                "scopes": list(scopes),
                "resource": resource,
                "refresh_token_hash": refresh_hash,
                "created_at": now,
                "last_used_at": now,
                "expires_at": now + ACCESS_TOKEN_TTL_SECONDS,
            }
            if refresh_token is not None and refresh_hash is not None:
                draft["refresh_tokens"][refresh_hash] = {
                    "client_id": client_id,
                    "scopes": list(scopes),
                    "resource": resource,
                    "created_at": now,
                    "last_used_at": now,
                    "expires_at": now + REFRESH_TOKEN_TTL_SECONDS,
                }
            registered = draft.get("registered_clients", {}).get(client_id)
            if isinstance(registered, dict):
                registered["last_used_at"] = now
            self._prune_expired_in(draft, now)
            self._save_draft(draft)
        return access_token, refresh_token, ACCESS_TOKEN_TTL_SECONDS

    async def issue_initial_tokens_async(
        self,
        *,
        client_id: str,
        scopes: list[str],
        resource: str,
        issue_refresh_token: bool = True,
    ) -> tuple[str, str | None, int]:
        return await anyio.to_thread.run_sync(
            lambda: self.issue_initial_tokens(
                client_id=client_id,
                scopes=scopes,
                resource=resource,
                issue_refresh_token=issue_refresh_token,
            )
        )

    def refresh_access_token(
        self,
        *,
        refresh_token: str,
        client_id: str,
        requested_resource: str | None = None,
        requested_scopes: list[str] | None = None,
    ) -> tuple[str, str, int, list[str]] | None:
        now = int(time.time())
        refresh_hash = _sha256_hex(refresh_token)
        with self._lock, self._file_lock(create=True):
            self._reload_if_changed()
            if self._corrupt_on_disk:
                return None
            rec = self._data["refresh_tokens"].get(refresh_hash)
            if not rec:
                return None
            if int(rec.get("expires_at", 0)) <= now:
                draft = copy.deepcopy(self._data)
                draft["refresh_tokens"].pop(refresh_hash, None)
                self._save_draft(draft)
                return None
            if not secrets.compare_digest(str(rec.get("client_id", "")), client_id):
                return None
            bound_resource = str(rec.get("resource", ""))
            if requested_resource and requested_resource != bound_resource:
                return None

            granted_scopes = _effective_token_scopes(rec)
            if not granted_scopes:
                return None
            if requested_scopes is not None:
                if any(s not in SUPPORTED_SCOPES for s in requested_scopes):
                    raise ScopeEscalationError("Unsupported scope requested.")
                if SUPPORTED_SCOPE not in granted_scopes and SUPPORTED_SCOPE in requested_scopes:
                    raise ScopeEscalationError("Cannot escalate token scope on refresh.")
                minted_scopes = (
                    [SUPPORTED_SCOPE] if SUPPORTED_SCOPE in requested_scopes else [READ_ONLY_SCOPE]
                )
            else:
                minted_scopes = granted_scopes

            # Keep non-rotating persistent refresh token and extend its 30-day expiry.
            draft = copy.deepcopy(self._data)
            draft_rec = draft["refresh_tokens"][refresh_hash]
            draft_rec["last_used_at"] = now
            draft_rec["expires_at"] = now + REFRESH_TOKEN_TTL_SECONDS
            new_access_token = secrets.token_urlsafe(32)
            draft["access_tokens"][_sha256_hex(new_access_token)] = {
                "client_id": client_id,
                "scopes": minted_scopes,
                "resource": bound_resource,
                "refresh_token_hash": refresh_hash,
                "created_at": now,
                "last_used_at": now,
                "expires_at": now + ACCESS_TOKEN_TTL_SECONDS,
            }
            registered = draft.get("registered_clients", {}).get(client_id)
            if isinstance(registered, dict):
                registered["last_used_at"] = now
            self._prune_expired_in(draft, now)
            self._save_draft(draft)
        return new_access_token, refresh_token, ACCESS_TOKEN_TTL_SECONDS, minted_scopes

    async def refresh_access_token_async(
        self,
        *,
        refresh_token: str,
        client_id: str,
        requested_resource: str | None = None,
        requested_scopes: list[str] | None = None,
    ) -> tuple[str, str, int, list[str]] | None:
        return await anyio.to_thread.run_sync(
            lambda: self.refresh_access_token(
                refresh_token=refresh_token,
                client_id=client_id,
                requested_resource=requested_resource,
                requested_scopes=requested_scopes,
            )
        )

    def verify_access_token(self, token: str) -> AccessToken | None:
        now = int(time.time())
        token_hash = _sha256_hex(token)
        with self._lock, self._file_lock(create=False):
            self._reload_if_changed()
            rec = self._data["access_tokens"].get(token_hash)
            if not rec:
                return None
            expires_at = int(rec.get("expires_at", 0))
            if expires_at <= now:
                return None
            scopes = _effective_token_scopes(rec)
            if not scopes:
                return None
            return AccessToken(
                token=token,
                client_id=str(rec["client_id"]),
                scopes=scopes,
                expires_at=expires_at,
                resource=str(rec.get("resource", "")),
            )

    async def verify_access_token_async(self, token: str) -> AccessToken | None:
        return await anyio.to_thread.run_sync(self.verify_access_token, token)

    def revoke_token(self, *, token: str, client_id: str) -> bool:
        token_hash = _sha256_hex(token)
        with self._lock, self._file_lock(create=True):
            self._reload_if_changed()
            if self._corrupt_on_disk:
                return False
            draft = copy.deepcopy(self._data)
            removed = False
            access_rec = draft["access_tokens"].get(token_hash)
            if access_rec and secrets.compare_digest(str(access_rec.get("client_id", "")), client_id):
                del draft["access_tokens"][token_hash]
                removed = True

            refresh_rec = draft["refresh_tokens"].get(token_hash)
            if refresh_rec and secrets.compare_digest(str(refresh_rec.get("client_id", "")), client_id):
                del draft["refresh_tokens"][token_hash]
                removed = True
                # Cascade revocation to child access tokens minted from this refresh token.
                child_keys = [
                    k
                    for k, rec in draft["access_tokens"].items()
                    if secrets.compare_digest(str(rec.get("client_id", "")), client_id)
                    and rec.get("refresh_token_hash") in (token_hash, None)
                ]
                for child_key in child_keys:
                    del draft["access_tokens"][child_key]

            if removed:
                self._save_draft(draft)
            return removed

    async def revoke_token_async(self, *, token: str, client_id: str) -> bool:
        return await anyio.to_thread.run_sync(
            lambda: self.revoke_token(token=token, client_id=client_id)
        )

    def revoke_all(self) -> tuple[int, int]:
        """Clear all stored access and refresh tokens atomically and return counts removed."""
        with self._lock:
            if not self.path.exists():
                self._data = self._empty_data()
                self._file_sig = None
                self._corrupt_on_disk = False
                return 0, 0
            with self._file_lock(create=True):
                self._reload_if_changed()
                access_count = len(self._data.get("access_tokens", {}))
                refresh_count = len(self._data.get("refresh_tokens", {}))
                draft = copy.deepcopy(self._data)
                draft["access_tokens"] = {}
                draft["refresh_tokens"] = {}
                self._corrupt_on_disk = False
                self._save_draft(draft, allow_corrupt_overwrite=True)
                return access_count, refresh_count


@dataclass
class OAuthFlowState:
    """OAuth 2.1 flow state: stateless HMAC consent tokens, single-use auth codes, DCR staging, and rate limits."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    hmac_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    consumed_jtis: dict[str, float] = field(default_factory=dict)
    auth_codes: dict[str, dict[str, Any]] = field(default_factory=dict)
    pending_dcr_clients: dict[str, dict[str, Any]] = field(default_factory=dict)
    passphrase_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_FAILED_PASSPHRASE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    authorize_post_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_AUTHORIZE_POST_ATTEMPTS, AUTHORIZE_POST_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    invalid_client_token_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_TOKEN_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    valid_client_token_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_TOKEN_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    public_client_token_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_PUBLIC_CLIENT_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    invalid_client_revoke_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_TOKEN_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    valid_client_revoke_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_TOKEN_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    public_client_revoke_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_PUBLIC_CLIENT_FAILURE_ATTEMPTS, LOCKOUT_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    register_limiter: SlidingWindowLimiter = field(
        default_factory=lambda: SlidingWindowLimiter(
            MAX_DCR_REGISTER_ATTEMPTS, DCR_RATE_WINDOW_SECONDS, max_keys=MAX_RATE_LIMIT_KEYS
        )
    )
    pending_dcr_callers: dict[str, str] = field(default_factory=dict)

    @property
    def token_failure_limiter(self) -> SlidingWindowLimiter:
        return self.invalid_client_token_limiter

    def is_locked_out(self, caller_key: str = "global") -> bool:
        return self.passphrase_limiter.is_limited(caller_key)

    def allow_authorize_post(self, caller_key: str = "global") -> bool:
        return self.authorize_post_limiter.consume_if_allowed(caller_key)

    def record_failed_attempt(self, caller_key: str = "global") -> bool:
        return self.passphrase_limiter.record(caller_key)

    def clear_failed_attempts(self, caller_key: str = "global") -> None:
        self.passphrase_limiter.clear(caller_key)

    def is_invalid_client_token_limited(self, caller_key: str) -> bool:
        return self.invalid_client_token_limiter.is_limited(caller_key)

    def record_invalid_client_token_failure(self, caller_key: str) -> bool:
        return self.invalid_client_token_limiter.record(caller_key)

    def is_valid_client_token_limited(self, bucket_key: str, *, is_public: bool = False) -> bool:
        limiter = self.public_client_token_limiter if is_public else self.valid_client_token_limiter
        return limiter.is_limited(bucket_key)

    def record_valid_client_token_failure(self, bucket_key: str, *, is_public: bool = False) -> bool:
        limiter = self.public_client_token_limiter if is_public else self.valid_client_token_limiter
        return limiter.record(bucket_key)

    def clear_valid_client_token_failures(self, bucket_key: str, *, is_public: bool = False) -> None:
        limiter = self.public_client_token_limiter if is_public else self.valid_client_token_limiter
        limiter.clear(bucket_key)

    def is_invalid_client_revoke_limited(self, caller_key: str) -> bool:
        return self.invalid_client_revoke_limiter.is_limited(caller_key)

    def record_invalid_client_revoke_failure(self, caller_key: str) -> bool:
        return self.invalid_client_revoke_limiter.record(caller_key)

    def is_valid_client_revoke_limited(self, bucket_key: str, *, is_public: bool = False) -> bool:
        limiter = self.public_client_revoke_limiter if is_public else self.valid_client_revoke_limiter
        return limiter.is_limited(bucket_key)

    def record_valid_client_revoke_failure(self, bucket_key: str, *, is_public: bool = False) -> bool:
        limiter = self.public_client_revoke_limiter if is_public else self.valid_client_revoke_limiter
        return limiter.record(bucket_key)

    def is_token_rate_limited(self, caller_key: str) -> bool:
        return self.invalid_client_token_limiter.is_limited(caller_key)

    def record_token_failure(self, caller_key: str) -> bool:
        return self.invalid_client_token_limiter.record(caller_key)

    def allow_dcr_registration(self, caller_key: str) -> bool:
        return self.register_limiter.consume_if_allowed(caller_key)

    def create_csrf_nonce(self, params: Mapping[str, Any]) -> str:
        """Mint a stateless HMAC-SHA256 signed consent session token (zero server state allocated on GET)."""
        payload_dict = {
            **params,
            "jti": secrets.token_urlsafe(16),
            "exp": time.monotonic() + CSRF_NONCE_TTL_SECONDS,
        }
        payload_bytes = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
        sig = hmac.new(self.hmac_secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"{payload_b64}.{sig_b64}"

    def consume_csrf_nonce(self, token: str) -> tuple[dict[str, Any] | None, bool]:
        """Verify HMAC consent token and enforce single-use replay protection without evicting unexpired JTIs."""
        if "." not in token:
            return None, False
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(self.hmac_secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None, False

        try:
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception:
            return None, False
        if not isinstance(decoded, dict):
            return None, False

        jti = decoded.get("jti")
        exp = decoded.get("exp")
        if not isinstance(jti, str) or not isinstance(exp, (int, float)):
            return None, False
        now = time.monotonic()
        if float(exp) <= now:
            return None, False

        with self.lock:
            self.consumed_jtis = {k: v for k, v in self.consumed_jtis.items() if v > now}
            if jti in self.consumed_jtis:
                return None, False
            if len(self.consumed_jtis) >= MAX_CONSUMED_JTIS:
                # Fail closed rather than evicting unexpired JTIs and allowing replay.
                return None, True
            self.consumed_jtis[jti] = float(exp)

        return decoded, False

    def pop_csrf_nonce(self, token: str) -> dict[str, Any] | None:
        """Verify HMAC consent token and enforce single-use replay protection on POST."""
        decoded, _ = self.consume_csrf_nonce(token)
        return decoded

    def create_auth_code(self, data: dict[str, Any]) -> str:
        code = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.lock:
            active = {k: v for k, v in self.auth_codes.items() if v["expires_at"] > now}
            while len(active) >= MAX_AUTH_CODES:
                oldest = next(iter(active))
                del active[oldest]
            active[code] = {**data, "expires_at": now + AUTH_CODE_TTL_SECONDS}
            self.auth_codes = active
        return code

    def pop_auth_code(self, code: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self.lock:
            rec = self.auth_codes.pop(code, None)
            if not rec or rec["expires_at"] <= now:
                return None
            return rec

    def _prune_pending_dcr(self, now: float) -> dict[str, dict[str, Any]]:
        active = {k: v for k, v in self.pending_dcr_clients.items() if v["expires_at"] > now}
        self.pending_dcr_callers = {
            k: v for k, v in self.pending_dcr_callers.items() if k in active
        }
        return active

    def stage_pending_dcr_client(self, record: dict[str, Any], *, caller_key: str = "unknown") -> None:
        now = time.monotonic()
        client_id = str(record["client_id"])
        with self.lock:
            active = self._prune_pending_dcr(now)
            same_caller = [k for k in active if self.pending_dcr_callers.get(k) == caller_key]
            while len(same_caller) >= MAX_PENDING_DCR_PER_CALLER:
                oldest_caller_id = same_caller.pop(0)
                active.pop(oldest_caller_id, None)
                self.pending_dcr_callers.pop(oldest_caller_id, None)
            while len(active) >= MAX_PENDING_DCR_CLIENTS:
                oldest = next(iter(active))
                del active[oldest]
                self.pending_dcr_callers.pop(oldest, None)
            active[client_id] = {**record, "expires_at": now + PENDING_DCR_TTL_SECONDS}
            self.pending_dcr_clients = active
            self.pending_dcr_callers[client_id] = caller_key

    def get_pending_dcr_client(self, client_id: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self.lock:
            self.pending_dcr_clients = self._prune_pending_dcr(now)
            rec = self.pending_dcr_clients.get(client_id)
            return dict(rec) if rec is not None else None

    def pop_pending_dcr_client(self, client_id: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self.lock:
            self.pending_dcr_clients = self._prune_pending_dcr(now)
            self.pending_dcr_callers.pop(client_id, None)
            return self.pending_dcr_clients.pop(client_id, None)


class LocalTokenVerifier(TokenVerifier):
    """MCP TokenVerifier backed by TokenStore."""

    def __init__(self, store: TokenStore, audit: AuditLogger | None = None) -> None:
        self.store = store
        self.audit = audit

    async def verify_token(self, token: str) -> AccessToken | None:
        access = await self.store.verify_access_token_async(token)
        if access is None:
            if self.audit is not None:
                self.audit.log("OAUTH_TOKEN_REJECTED", reason="invalid_or_expired")
            else:
                audit_log("OAUTH_TOKEN_REJECTED", reason="invalid_or_expired")
        return access


class HostSecurityASGIWrapper:
    """Enforce strict Host/X-Forwarded-Host/Origin checks and tight CORS across HTTP routes."""

    def __init__(
        self,
        app: ASGIApp,
        settings: TransportSecuritySettings,
        *,
        audit: AuditLogger | None = None,
    ) -> None:
        self.app = app
        self.security = TransportSecurityMiddleware(settings)
        self.audit = audit

    def _emit_reject(self, *, status_code: int, reason: str, scope: Scope) -> None:
        fields = {
            "status_code": status_code,
            "reason": reason,
            "method": str(scope.get("method", "")),
            "path": str(scope.get("path", "")),
        }
        if self.audit is not None:
            self.audit.log("TRANSPORT_SECURITY_REJECTED", **fields)
        else:
            audit_log("TRANSPORT_SECURITY_REJECTED", **fields)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        token = request_id_var.set(secrets.token_hex(8))
        try:
            request = Request(scope, receive)
            validation_error = await self.security.validate_request(request, is_post=False)
            if validation_error is not None:
                reason = "invalid_host" if validation_error.status_code == 421 else "invalid_origin"
                self._emit_reject(status_code=validation_error.status_code, reason=reason, scope=scope)
                await validation_error(scope, receive, send)
                return

            origin: str | None = request.headers.get("origin")
            if self.security.settings.enable_dns_rebinding_protection:
                if self.security.settings.validate_host:
                    host = request.headers.get("host")
                    if host is None or _has_unsafe_header_chars(host):
                        self._emit_reject(status_code=421, reason="malformed_host", scope=scope)
                        response = Response("Invalid Host header", status_code=421)
                        await response(scope, receive, send)
                        return
                    xfh_headers = request.headers.getlist("x-forwarded-host")
                    if xfh_headers:
                        xfh_tokens: list[str] = []
                        malformed_xfh = False
                        for xfh_header in xfh_headers:
                            parts = [part.strip() for part in xfh_header.split(",")]
                            if not parts or any(not part or _has_unsafe_header_chars(part) for part in parts):
                                malformed_xfh = True
                                break
                            xfh_tokens.extend(parts)

                        peer_ip = (
                            _normalize_ip(request.client.host)
                            if request.client and request.client.host
                            else None
                        )
                        tokens_to_check = (
                            [xfh_tokens[-1]]
                            if (peer_ip is not None and peer_ip.is_loopback and xfh_tokens)
                            else xfh_tokens
                        )
                        if malformed_xfh or not tokens_to_check or any(
                            not self.security._validate_host(tok) for tok in tokens_to_check
                        ):
                            self._emit_reject(
                                status_code=421, reason="invalid_forwarded_host", scope=scope
                            )
                            response = Response("Invalid X-Forwarded-Host header", status_code=421)
                            await response(scope, receive, send)
                            return

                if origin is not None and self.security.settings.validate_origin:
                    if _has_unsafe_header_chars(origin):
                        self._emit_reject(status_code=403, reason="malformed_origin", scope=scope)
                        response = Response("Invalid Origin header", status_code=403)
                        await response(scope, receive, send)
                        return
                    parsed_origin = urlsplit(origin)
                    if (
                        parsed_origin.username is not None
                        or parsed_origin.password is not None
                        or parsed_origin.path != ""
                        or parsed_origin.query != ""
                        or parsed_origin.fragment != ""
                    ):
                        self._emit_reject(status_code=403, reason="malformed_origin", scope=scope)
                        response = Response("Invalid Origin header", status_code=403)
                        await response(scope, receive, send)
                        return

            acrm = request.headers.get("access-control-request-method")
            if (
                origin is not None
                and not _has_unsafe_header_chars(origin)
                and scope.get("method") == "OPTIONS"
                and acrm is not None
            ):
                if acrm.strip().upper() not in CORS_ALLOW_METHODS_SET:
                    self._emit_reject(status_code=405, reason="disallowed_cors_method", scope=scope)
                    response = Response("Disallowed CORS preflight method", status_code=405)
                    await response(scope, receive, send)
                    return
                response = Response(
                    status_code=204,
                    headers={
                        "Access-Control-Allow-Origin": origin,
                        "Access-Control-Allow-Methods": CORS_ALLOW_METHODS,
                        "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
                        "Access-Control-Expose-Headers": CORS_EXPOSE_HEADERS,
                        "Access-Control-Max-Age": "600",
                        "Vary": "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
                    },
                )
                await response(scope, receive, send)
                return

            if origin is None or _has_unsafe_header_chars(origin):
                await self.app(scope, receive, send)
                return

            async def _send_with_cors(message: Message) -> None:
                if message["type"] == "http.response.start":
                    headers = MutableHeaders(scope=message)
                    headers["Access-Control-Allow-Origin"] = origin
                    headers["Access-Control-Expose-Headers"] = CORS_EXPOSE_HEADERS
                    headers.add_vary_header("Origin")
                await send(message)

            await self.app(scope, receive, _send_with_cors)
        finally:
            request_id_var.reset(token)


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        parsed = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _format_caller_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(ip, ipaddress.IPv6Address) and not ip.is_loopback:
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


def _caller_key(request: Request) -> str:
    """Identify caller key; trust proxy headers strictly when socket peer is loopback."""
    if not request.client or not request.client.host:
        return "unknown"
    peer_ip = _normalize_ip(request.client.host)
    if peer_ip is None:
        return "unknown"
    if not peer_ip.is_loopback:
        return _format_caller_ip(peer_ip)

    ts_headers = request.headers.getlist("tailscale-user-login")
    if len(ts_headers) == 1:
        cleaned = ts_headers[0].strip()
        if 1 <= len(cleaned) <= 128 and not any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned
        ):
            return f"ts:{cleaned.lower()}"

    xff_headers = request.headers.getlist("x-forwarded-for")
    if xff_headers:
        parts: list[str] = []
        for xff in xff_headers:
            parts.extend(xff.split(","))
        if parts:
            rightmost = parts[-1].strip()
            if not rightmost:
                return "loopback"
            proxied = _normalize_ip(rightmost)
            if proxied is not None:
                return _format_caller_ip(proxied)

    return "loopback"


def _has_reserved_oauth_query_params(query: str) -> bool:
    return any(
        key in RESERVED_OAUTH_CALLBACK_PARAMS
        for key, _ in parse_qsl(query, keep_blank_values=True)
    )


def _parse_redirect_port(parsed: Any) -> tuple[int | None, bool]:
    try:
        port = parsed.port
    except ValueError:
        return None, False
    if port == 0:
        return None, False
    return port, True


def _is_allowed_static_redirect_uri(redirect_uri: str) -> bool:
    """Strictly validate static client redirect_uri against Google Connected Apps & localhost."""
    if not redirect_uri or _has_unsafe_header_chars(redirect_uri):
        return False
    parsed = urlsplit(redirect_uri)
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    if _has_reserved_oauth_query_params(parsed.query):
        return False
    port, valid_port = _parse_redirect_port(parsed)
    if not valid_port:
        return False
    hostname = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        return hostname in ALLOWED_GOOGLE_REDIRECT_HOSTS and port in (None, 443)
    if parsed.scheme == "http":
        return hostname in ALLOWED_LOCAL_REDIRECT_HOSTS
    return False


def _is_valid_dcr_redirect_uri(redirect_uri: str, config: ServerConfig) -> bool:
    """Validate DCR redirect_uri: https:// (excluding self-redirect loop) or http://localhost|127.0.0.1|[::1]."""
    if not redirect_uri or len(redirect_uri) > 1024 or _has_unsafe_header_chars(redirect_uri):
        return False
    parsed = urlsplit(redirect_uri)
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        return False
    if _has_reserved_oauth_query_params(parsed.query):
        return False
    port, valid_port = _parse_redirect_port(parsed)
    if not valid_port:
        return False
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False
    if parsed.scheme == "https":
        host_norm = f"[{hostname}]" if ":" in hostname else hostname
        if port not in (None, 443):
            host_norm = f"{host_norm}:{port}"
        public_host_norm = config.public_host.lower()
        if public_host_norm.endswith(":443") and ":" not in public_host_norm[:-4]:
            public_host_norm = public_host_norm[:-4]
        elif public_host_norm.endswith("]:443"):
            public_host_norm = public_host_norm[:-4]
        return host_norm != public_host_norm
    if parsed.scheme == "http":
        return hostname in ALLOWED_LOCAL_REDIRECT_HOSTS
    return False


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urlsplit(url)
    blocked = set(params.keys()) | RESERVED_OAUTH_CALLBACK_PARAMS
    existing = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k not in blocked
    ]
    merged = existing + list(params.items())
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(merged), ""))


def _oauth_error_json(
    error: str,
    description: str,
    status_code: int = 400,
    extra_headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    headers = dict(NO_STORE_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers=headers,
    )


async def _read_bounded_body(request: Request, max_bytes: int = MAX_OAUTH_BODY_BYTES) -> bytes | None:
    """Read request body up to max_bytes, returning None if exceeded or Content-Length invalid."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            parsed_len = int(content_length)
        except ValueError:
            return None
        if parsed_len < 0 or parsed_len > max_bytes:
            return None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


async def _parse_bounded_form(
    request: Request,
    max_bytes: int = MAX_OAUTH_BODY_BYTES,
) -> tuple[dict[str, str] | None, Response | None]:
    """Parse URL-encoded or multipart form body with a strict size limit."""
    raw = await _read_bounded_body(request, max_bytes=max_bytes)
    if raw is None:
        return None, _oauth_error_json(
            "invalid_request",
            "Request body exceeds maximum allowed size.",
            413,
        )
    sent = False

    async def _replay_receive() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.disconnect"}

    bounded_req = Request(request.scope, _replay_receive)
    try:
        form_data = await bounded_req.form()
    except Exception:
        return None, _oauth_error_json("invalid_request", "Malformed form body.", 400)
    return {k: str(v) for k, v in form_data.items()}, None


async def _parse_bounded_json(
    request: Request,
    max_bytes: int = MAX_OAUTH_BODY_BYTES,
) -> tuple[dict[str, Any] | None, Response | None]:
    """Parse JSON object body with a strict size limit."""
    raw = await _read_bounded_body(request, max_bytes=max_bytes)
    if raw is None:
        return None, _oauth_error_json(
            "invalid_request",
            "Request body exceeds maximum allowed size.",
            413,
        )
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, _oauth_error_json("invalid_client_metadata", "Request body must be valid JSON.", 400)
    if not isinstance(decoded, dict):
        return None, _oauth_error_json(
            "invalid_client_metadata",
            "Metadata payload must be a JSON object.",
            400,
        )
    return decoded, None


def _allowed_grant_types_for_client(
    client_id: str,
    config: ServerConfig,
    store: TokenStore,
) -> set[str]:
    if secrets.compare_digest(client_id, config.oauth_client_id):
        return {"authorization_code", "refresh_token"}
    dcr_client = store.get_registered_client(client_id)
    if dcr_client is None:
        return set()
    raw_grants = dcr_client.get("grant_types")
    if not isinstance(raw_grants, list) or not raw_grants:
        return {"authorization_code", "refresh_token"}
    return {str(g) for g in raw_grants if isinstance(g, str)}


def _extract_basic_credentials(headers: Mapping[str, str]) -> tuple[str | None, str | None, bool]:
    auth_header = headers.get("authorization", "")
    if not auth_header:
        return None, None, False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None, None, True
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
    except Exception:
        return None, None, True
    if ":" not in decoded:
        return None, None, True
    raw_id, raw_secret = decoded.split(":", 1)
    return unquote(raw_id), unquote(raw_secret), False


def _authenticate_client(
    headers: Mapping[str, str],
    form: Mapping[str, str],
    config: ServerConfig,
    store: TokenStore,
) -> str | None:
    """Authenticate static confidential client or owner-approved DCR client (confidential or PKCE public)."""
    basic_id, basic_secret, malformed_basic = _extract_basic_credentials(headers)
    if malformed_basic:
        return None

    post_id = form.get("client_id")
    post_secret = form.get("client_secret")

    if basic_id is not None:
        if post_id is not None and post_id != basic_id:
            return None
        if post_secret is not None and post_secret != basic_secret:
            return None
        client_id = basic_id
        client_secret = basic_secret or ""
        used_basic = True
    else:
        if not post_id:
            return None
        client_id = str(post_id)
        client_secret = str(post_secret) if post_secret is not None else ""
        used_basic = False

    # 1. Static .env confidential client
    if secrets.compare_digest(client_id, config.oauth_client_id):
        if not client_secret:
            return None
        if not secrets.compare_digest(client_secret, config.oauth_client_secret):
            return None
        return client_id

    # 2. Owner-approved DCR client
    dcr_client = store.get_registered_client(client_id)
    if dcr_client is None:
        return None

    auth_method = str(dcr_client.get("token_endpoint_auth_method", "none"))
    if auth_method == "none":
        if used_basic or post_secret is not None:
            return None
        return client_id
    if auth_method == "client_secret_basic" and not used_basic:
        return None
    if auth_method == "client_secret_post" and (used_basic or post_secret is None):
        return None

    secret_hash = dcr_client.get("client_secret_hash")
    if not isinstance(secret_hash, str) or not client_secret:
        return None
    if not secrets.compare_digest(_sha256_hex(client_secret), secret_hash):
        return None
    return client_id


def _is_public_dcr_client(client_id: str, config: ServerConfig, store: TokenStore) -> bool:
    if secrets.compare_digest(client_id, config.oauth_client_id):
        return False
    dcr_client = store.get_registered_client(client_id)
    if dcr_client is None:
        return False
    return str(dcr_client.get("token_endpoint_auth_method", "none")) == "none"


def _render_consent_html(
    *,
    nonce: str,
    client_id: str,
    client_name: str,
    redirect_uri: str,
    scope: str,
    error_message: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    escaped_error = (
        f"<p style='color:#b91c1c;font-weight:600;'>{html.escape(error_message)}</p>" if error_message else ""
    )
    if scope == SUPPORTED_SCOPE:
        scope_control = (
            "<label for='granted_scope'>Access Level</label>"
            "<select id='granted_scope' name='granted_scope' "
            "style='width:100%;padding:8px;border:1px solid #9ca3af;border-radius:6px;'>"
            "<option value='mcp:local' selected>mcp:local (Full read + write)</option>"
            "<option value='mcp:read'>mcp:read (Read-only)</option>"
            "</select>"
        )
    else:
        scope_control = "<input type='hidden' name='granted_scope' value='mcp:read'>"
    body = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Authorize gemini-local-mcp</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 460px; margin: 48px auto; padding: 0 16px; color: #111827; }}
    .card {{ border: 1px solid #d1d5db; border-radius: 10px; padding: 24px; background: #ffffff; }}
    label {{ display: block; margin: 14px 0 6px; font-weight: 600; }}
    input[type=password] {{ width: 100%; box-sizing: border-box; padding: 10px; border: 1px solid #9ca3af; border-radius: 6px; }}
    .actions {{ display: flex; gap: 10px; margin-top: 18px; }}
    button {{ padding: 10px 16px; border-radius: 6px; border: 0; cursor: pointer; font-weight: 600; }}
    .approve {{ background: #1d4ed8; color: #ffffff; }}
    .deny {{ background: #e5e7eb; color: #111827; }}
    code {{ background: #f3f4f6; padding: 2px 5px; border-radius: 4px; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Local MCP Access</h2>
    <p>Application: <strong>{html.escape(client_name)}</strong></p>
    <p>Client ID: <code>{html.escape(client_id)}</code></p>
    <p>Requested Scope: <code>{html.escape(scope)}</code></p>
    <p>Redirect: <code>{html.escape(redirect_uri)}</code></p>
    {escaped_error}
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="csrf_nonce" value="{html.escape(nonce)}">
      {scope_control}
      <label for="passphrase">Owner Approval Passphrase</label>
      <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" autofocus>
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
      </div>
    </form>
  </div>
</body>
</html>"""
    return HTMLResponse(
        body,
        status_code=status_code,
        headers={
            **NO_STORE_HEADERS,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
            # Omit form-action: Chromium applies form-action to the entire 302 redirect
            # chain after POST /oauth/authorize, which blocks redirecting back to external OAuth clients.
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        },
    )


def register_oauth_routes(
    mcp: Any,
    config: ServerConfig,
    store: TokenStore,
    state: OAuthFlowState,
    *,
    audit: AuditLogger | None = None,
) -> None:
    """Register RFC 8414, RFC 9728, RFC 7591 DCR, OAuth 2.1, and /health routes on MCPServer."""

    def _emit_audit(event: str, **fields: Any) -> None:
        if audit is not None:
            audit.log(event, **fields)
        else:
            audit_log(event, **fields)

    @mcp.custom_route("/health", methods=["GET"])
    async def health_check(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
    async def oauth_protected_resource_root(request: Request) -> Response:
        return JSONResponse(
            {
                "resource": config.resource_url,
                "authorization_servers": [config.public_base_url],
                "scopes_supported": list(SUPPORTED_SCOPES),
                "bearer_methods_supported": ["header"],
            }
        )

    @mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
    async def oauth_metadata(request: Request) -> Response:
        base = config.public_base_url
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "revocation_endpoint": f"{base}/oauth/revoke",
                "registration_endpoint": f"{base}/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                "revocation_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": list(SUPPORTED_SCOPES),
                "authorization_response_iss_parameter_supported": True,
            }
        )

    @mcp.custom_route("/oauth/register", methods=["POST"])
    async def oauth_register(request: Request) -> Response:
        caller = _caller_key(request)
        if not state.allow_dcr_registration(caller):
            _emit_audit("OAUTH_DCR_RATE_LIMITED")
            return _oauth_error_json(
                "too_many_requests",
                "Too many registration attempts.",
                429,
                extra_headers={"Retry-After": str(DCR_RATE_WINDOW_SECONDS)},
            )

        body, body_err = await _parse_bounded_json(request)
        if body_err is not None:
            return body_err
        assert body is not None

        raw_redirects = body.get("redirect_uris")
        if not isinstance(raw_redirects, list) or not (1 <= len(raw_redirects) <= 5):
            return _oauth_error_json(
                "invalid_redirect_uri",
                "redirect_uris must be a list of 1 to 5 valid URIs.",
                400,
            )
        redirect_uris: list[str] = []
        for item in raw_redirects:
            if not isinstance(item, str) or not _is_valid_dcr_redirect_uri(item, config):
                return _oauth_error_json(
                    "invalid_redirect_uri",
                    "Each redirect_uri must be https:// (non-loopback to server) or http://localhost|127.0.0.1.",
                    400,
                )
            redirect_uris.append(item)

        raw_grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
        if not isinstance(raw_grant_types, list) or not raw_grant_types or any(
            not isinstance(g, str) or g not in ALLOWED_DCR_GRANT_TYPES for g in raw_grant_types
        ):
            return _oauth_error_json(
                "invalid_client_metadata",
                "grant_types must only include authorization_code and refresh_token.",
                400,
            )
        if "authorization_code" not in raw_grant_types:
            return _oauth_error_json(
                "invalid_client_metadata",
                "grant_types must include authorization_code.",
                400,
            )

        raw_response_types = body.get("response_types", ["code"])
        if raw_response_types != ["code"]:
            return _oauth_error_json("invalid_client_metadata", "response_types must be ['code'].", 400)

        auth_method = body.get("token_endpoint_auth_method", "none")
        if not isinstance(auth_method, str) or auth_method not in ALLOWED_DCR_AUTH_METHODS:
            return _oauth_error_json(
                "invalid_client_metadata",
                "token_endpoint_auth_method must be 'none', 'client_secret_post', or 'client_secret_basic'.",
                400,
            )

        raw_name = body.get("client_name", "MCP Client")
        if not isinstance(raw_name, str) or not raw_name.strip():
            client_name = "MCP Client"
        else:
            client_name = raw_name.strip()[:80]

        now_ts = int(time.time())
        client_id = f"dcr-{secrets.token_hex(12)}"
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if auth_method != "none":
            client_secret = secrets.token_urlsafe(32)
            client_secret_hash = _sha256_hex(client_secret)

        state.stage_pending_dcr_client(
            {
                "client_id": client_id,
                "client_name": client_name,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": auth_method,
                "grant_types": list(dict.fromkeys(raw_grant_types)),
                "client_secret_hash": client_secret_hash,
                "created_at": now_ts,
            },
            caller_key=caller,
        )
        _emit_audit("OAUTH_DCR_STAGED", client_id=client_id, auth_method=auth_method)

        resp_payload: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name,
            "client_id_issued_at": now_ts,
            "redirect_uris": redirect_uris,
            "grant_types": list(dict.fromkeys(raw_grant_types)),
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if client_secret is not None:
            resp_payload["client_secret"] = client_secret
            resp_payload["client_secret_expires_at"] = 0

        return JSONResponse(resp_payload, status_code=201, headers=NO_STORE_HEADERS)

    @mcp.custom_route("/oauth/authorize", methods=["GET", "POST"])
    async def oauth_authorize(request: Request) -> Response:
        caller = _caller_key(request)
        if request.method == "GET":
            params = request.query_params
            client_id = params.get("client_id", "")
            redirect_uri = params.get("redirect_uri", "")
            response_type = params.get("response_type", "")
            code_challenge = params.get("code_challenge", "")
            code_challenge_method = params.get("code_challenge_method", "")
            scope = params.get("scope", SUPPORTED_SCOPE).strip() or SUPPORTED_SCOPE
            req_state = params.get("state", "")
            resource = params.get("resource", "")

            client_name = "Gemini Connected App"
            if secrets.compare_digest(client_id, config.oauth_client_id):
                if not _is_allowed_static_redirect_uri(redirect_uri):
                    return _oauth_error_json("invalid_request", "redirect_uri is not allowlisted.", 400)
            else:
                dcr_client = store.get_registered_client(client_id) or state.get_pending_dcr_client(client_id)
                if dcr_client is None:
                    return _oauth_error_json("invalid_client", "Unknown client_id.", 400)
                if redirect_uri not in dcr_client.get("redirect_uris", []):
                    return _oauth_error_json(
                        "invalid_request",
                        "redirect_uri does not match registered client metadata.",
                        400,
                    )
                client_name = str(dcr_client.get("client_name") or client_id)

            if response_type != "code":
                return _oauth_error_json("unsupported_response_type", "response_type must be 'code'.", 400)
            if code_challenge_method != "S256" or not PKCE_CHALLENGE_RE.fullmatch(code_challenge):
                return _oauth_error_json("invalid_request", "Valid PKCE S256 code_challenge is required.", 400)
            requested_scopes = _parse_and_validate_scopes(scope)
            if requested_scopes is None:
                return _oauth_error_json(
                    "invalid_scope",
                    f"Supported scopes: {', '.join(SUPPORTED_SCOPES)}.",
                    400,
                )
            if resource and resource != config.resource_url:
                return _oauth_error_json("invalid_target", "Resource does not match this server.", 400)

            nonce = state.create_csrf_nonce(
                {
                    "client_id": client_id,
                    "client_name": client_name,
                    "redirect_uri": redirect_uri,
                    "code_challenge": code_challenge,
                    "scopes": requested_scopes,
                    "state": req_state,
                    "resource": config.resource_url,
                }
            )
            _emit_audit("OAUTH_AUTHORIZE_VIEW", client_id=client_id, requested_scope=requested_scopes[0])
            return _render_consent_html(
                nonce=nonce,
                client_id=client_id,
                client_name=client_name,
                redirect_uri=redirect_uri,
                scope=requested_scopes[0],
            )

        # POST /oauth/authorize
        if not state.allow_authorize_post(caller):
            _emit_audit("OAUTH_AUTHORIZE_RATE_LIMITED")
            return _oauth_error_json(
                "too_many_requests",
                "Too many authorization submissions.",
                429,
                extra_headers={"Retry-After": str(AUTHORIZE_POST_WINDOW_SECONDS)},
            )
        if state.is_locked_out(caller):
            _emit_audit("OAUTH_LOCKOUT")
            return _oauth_error_json(
                "too_many_requests",
                "Too many failed passphrase attempts.",
                429,
                extra_headers={"Retry-After": str(LOCKOUT_WINDOW_SECONDS)},
            )

        form, form_err = await _parse_bounded_form(request)
        if form_err is not None:
            return form_err
        assert form is not None
        nonce = form.get("csrf_nonce", "")
        ctx, cap_exceeded = state.consume_csrf_nonce(nonce)
        if cap_exceeded:
            _emit_audit("OAUTH_CSRF_CAPACITY_LIMITED")
            return _oauth_error_json(
                "too_many_requests",
                "Authorization service temporarily busy.",
                429,
                extra_headers={"Retry-After": str(CSRF_NONCE_TTL_SECONDS)},
            )
        if ctx is None:
            return _oauth_error_json("invalid_request", "Invalid or expired authorization session.", 400)

        decision = str(form.get("decision", ""))
        if decision != "approve":
            _emit_audit("OAUTH_AUTHORIZE_DENIED", client_id=ctx["client_id"])
            err_params = {"error": "access_denied", "iss": config.public_base_url}
            if ctx.get("state"):
                err_params["state"] = str(ctx["state"])
            return RedirectResponse(
                _append_query_params(str(ctx["redirect_uri"]), err_params),
                status_code=302,
                headers=NO_STORE_HEADERS,
            )

        passphrase = str(form.get("passphrase", ""))
        if not secrets.compare_digest(passphrase, config.owner_approval_passphrase):
            locked = state.record_failed_attempt(caller)
            _emit_audit("OAUTH_PASSPHRASE_FAILED", locked_out=locked)
            if locked:
                return _oauth_error_json("too_many_requests", "Too many failed passphrase attempts.", 429)
            retry_ctx = {
                "client_id": ctx["client_id"],
                "client_name": ctx.get("client_name", ctx["client_id"]),
                "redirect_uri": ctx["redirect_uri"],
                "code_challenge": ctx["code_challenge"],
                "scopes": ctx["scopes"],
                "state": ctx.get("state", ""),
                "resource": ctx["resource"],
            }
            retry_nonce = state.create_csrf_nonce(retry_ctx)
            return _render_consent_html(
                nonce=retry_nonce,
                client_id=str(ctx["client_id"]),
                client_name=str(ctx.get("client_name", ctx["client_id"])),
                redirect_uri=str(ctx["redirect_uri"]),
                scope=str(ctx["scopes"][0]) if ctx.get("scopes") else SUPPORTED_SCOPE,
                error_message="Invalid owner passphrase. Please try again.",
                status_code=401,
            )

        state.clear_failed_attempts(caller)
        requested_scopes = list(ctx.get("scopes") or [SUPPORTED_SCOPE])
        raw_granted = form.get("granted_scope", "").strip()
        if raw_granted:
            granted_scopes = _parse_and_validate_scopes(raw_granted)
            if granted_scopes is None:
                return _oauth_error_json("invalid_scope", "Invalid granted_scope selection.", 400)
            if SUPPORTED_SCOPE not in requested_scopes and SUPPORTED_SCOPE in granted_scopes:
                return _oauth_error_json(
                    "invalid_scope",
                    "Cannot grant write scope for a read-only authorization request.",
                    400,
                )
        else:
            granted_scopes = requested_scopes

        client_id = str(ctx["client_id"])
        if not secrets.compare_digest(client_id, config.oauth_client_id):
            if store.get_registered_client(client_id) is None:
                pending = state.pop_pending_dcr_client(client_id)
                if pending is None:
                    return _oauth_error_json("invalid_client", "Pending client registration expired.", 400)
                await store.persist_approved_client_async(pending)
                _emit_audit("OAUTH_DCR_APPROVED", client_id=client_id)

        code = state.create_auth_code(
            {
                "client_id": client_id,
                "redirect_uri": ctx["redirect_uri"],
                "code_challenge": ctx["code_challenge"],
                "scopes": granted_scopes,
                "resource": ctx["resource"],
            }
        )
        _emit_audit("OAUTH_CODE_ISSUED", client_id=client_id, scopes=granted_scopes)
        redirect_params = {"code": code, "iss": config.public_base_url}
        if ctx.get("state"):
            redirect_params["state"] = str(ctx["state"])
        return RedirectResponse(
            _append_query_params(str(ctx["redirect_uri"]), redirect_params),
            status_code=302,
            headers=NO_STORE_HEADERS,
        )

    @mcp.custom_route("/oauth/token", methods=["POST"])
    async def oauth_token(request: Request) -> Response:
        caller = _caller_key(request)
        form, form_err = await _parse_bounded_form(request)
        if form_err is not None:
            return form_err
        assert form is not None

        client_id = _authenticate_client(request.headers, form, config, store)
        if client_id is None:
            if state.is_invalid_client_token_limited(caller):
                _emit_audit("OAUTH_TOKEN_RATE_LIMITED", bucket="invalid_client")
                return _oauth_error_json(
                    "too_many_requests",
                    "Too many failed client authentication attempts.",
                    429,
                    extra_headers={"Retry-After": str(LOCKOUT_WINDOW_SECONDS)},
                )
            state.record_invalid_client_token_failure(caller)
            _emit_audit("OAUTH_TOKEN_REJECTED", reason="invalid_client")
            return _oauth_error_json(
                "invalid_client",
                "Client authentication failed.",
                401,
                extra_headers={"WWW-Authenticate": 'Basic realm="gemini-local-mcp"'},
            )

        is_public_dcr = _is_public_dcr_client(client_id, config, store)
        valid_bucket = f"valid:{client_id}:{caller}"
        if state.is_valid_client_token_limited(valid_bucket, is_public=is_public_dcr):
            _emit_audit("OAUTH_TOKEN_RATE_LIMITED", bucket="valid_client", client_id=client_id)
            return _oauth_error_json(
                "too_many_requests",
                "Too many failed token requests.",
                429,
                extra_headers={"Retry-After": str(LOCKOUT_WINDOW_SECONDS)},
            )

        allowed_grants = _allowed_grant_types_for_client(client_id, config, store)
        grant_type = form.get("grant_type", "")
        if grant_type == "authorization_code":
            if "authorization_code" not in allowed_grants:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json(
                    "unauthorized_client",
                    "Client is not authorized for authorization_code grant.",
                    400,
                )
            code = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier", "")
            resource = form.get("resource", "")

            rec = state.pop_auth_code(code)
            if rec is None:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                _emit_audit("OAUTH_TOKEN_REJECTED", reason="invalid_code")
                return _oauth_error_json("invalid_grant", "Invalid or expired authorization code.", 400)
            if not secrets.compare_digest(str(rec["client_id"]), client_id):
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json("invalid_grant", "Authorization code client mismatch.", 400)
            if rec["redirect_uri"] != redirect_uri:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json("invalid_grant", "redirect_uri mismatch.", 400)
            if resource and resource != rec["resource"]:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json("invalid_target", "Resource mismatch.", 400)
            if not PKCE_VERIFIER_RE.fullmatch(code_verifier):
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json("invalid_grant", "Invalid PKCE code_verifier.", 400)

            computed = (
                base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
                .rstrip(b"=")
                .decode("ascii")
            )
            if not secrets.compare_digest(computed, str(rec["code_challenge"])):
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                _emit_audit("OAUTH_TOKEN_REJECTED", reason="pkce_mismatch")
                return _oauth_error_json("invalid_grant", "PKCE verification failed.", 400)

            issue_refresh = "refresh_token" in allowed_grants
            access_token, refresh_token, expires_in = await store.issue_initial_tokens_async(
                client_id=client_id,
                scopes=list(rec["scopes"]),
                resource=str(rec["resource"]),
                issue_refresh_token=issue_refresh,
            )
            state.clear_valid_client_token_failures(valid_bucket, is_public=is_public_dcr)
            _emit_audit("OAUTH_TOKEN_ISSUED", client_id=client_id, grant_type="authorization_code")
            token_payload: dict[str, Any] = {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": " ".join(rec["scopes"]),
            }
            if refresh_token is not None:
                token_payload["refresh_token"] = refresh_token
            return JSONResponse(
                token_payload,
                status_code=200,
                headers=NO_STORE_HEADERS,
            )

        if grant_type == "refresh_token":
            if "refresh_token" not in allowed_grants:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                _emit_audit("OAUTH_TOKEN_REJECTED", reason="refresh_not_allowed", client_id=client_id)
                return _oauth_error_json(
                    "unauthorized_client",
                    "Client is not authorized for refresh_token grant.",
                    400,
                )
            refresh_tok = form.get("refresh_token", "")
            resource = form.get("resource", "")
            raw_scope = form.get("scope", "").strip()
            if not refresh_tok:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                return _oauth_error_json("invalid_request", "Missing refresh_token.", 400)
            requested_scopes: list[str] | None = None
            if raw_scope:
                requested_scopes = _parse_and_validate_scopes(raw_scope)
                if requested_scopes is None:
                    state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                    return _oauth_error_json(
                        "invalid_scope",
                        f"Supported scopes: {', '.join(SUPPORTED_SCOPES)}.",
                        400,
                    )
            try:
                refreshed = await store.refresh_access_token_async(
                    refresh_token=refresh_tok,
                    client_id=client_id,
                    requested_resource=resource or None,
                    requested_scopes=requested_scopes,
                )
            except ScopeEscalationError:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                _emit_audit("OAUTH_TOKEN_REJECTED", reason="scope_escalation", client_id=client_id)
                return _oauth_error_json(
                    "invalid_scope",
                    "Cannot escalate token scope on refresh.",
                    400,
                )
            if refreshed is None:
                state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
                _emit_audit("OAUTH_TOKEN_REJECTED", reason="invalid_refresh_token")
                return _oauth_error_json("invalid_grant", "Invalid or expired refresh_token.", 400)
            access_token, same_refresh_token, expires_in, scopes = refreshed
            state.clear_valid_client_token_failures(valid_bucket, is_public=is_public_dcr)
            _emit_audit("OAUTH_TOKEN_REFRESHED", client_id=client_id)
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": expires_in,
                    "refresh_token": same_refresh_token,
                    "scope": " ".join(scopes),
                },
                status_code=200,
                headers=NO_STORE_HEADERS,
            )

        state.record_valid_client_token_failure(valid_bucket, is_public=is_public_dcr)
        return _oauth_error_json("unsupported_grant_type", "Unsupported grant_type.", 400)

    @mcp.custom_route("/oauth/revoke", methods=["POST"])
    async def oauth_revoke(request: Request) -> Response:
        caller = _caller_key(request)
        form, form_err = await _parse_bounded_form(request)
        if form_err is not None:
            return form_err
        assert form is not None

        client_id = _authenticate_client(request.headers, form, config, store)
        if client_id is None:
            if state.is_invalid_client_revoke_limited(caller):
                _emit_audit("OAUTH_REVOKE_RATE_LIMITED", bucket="invalid_client")
                return _oauth_error_json(
                    "too_many_requests",
                    "Too many failed revocation authentication attempts.",
                    429,
                    extra_headers={"Retry-After": str(LOCKOUT_WINDOW_SECONDS)},
                )
            state.record_invalid_client_revoke_failure(caller)
            _emit_audit("OAUTH_REVOKE_REJECTED", reason="invalid_client")
            return _oauth_error_json(
                "invalid_client",
                "Client authentication failed.",
                401,
                extra_headers={"WWW-Authenticate": 'Basic realm="gemini-local-mcp"'},
            )

        is_public_dcr = _is_public_dcr_client(client_id, config, store)
        valid_bucket = f"valid:{client_id}:{caller}"
        if state.is_valid_client_revoke_limited(valid_bucket, is_public=is_public_dcr):
            _emit_audit("OAUTH_REVOKE_RATE_LIMITED", bucket="valid_client", client_id=client_id)
            return _oauth_error_json(
                "too_many_requests",
                "Too many revocation requests.",
                429,
                extra_headers={"Retry-After": str(LOCKOUT_WINDOW_SECONDS)},
            )

        token = form.get("token", "")
        if not token:
            state.record_valid_client_revoke_failure(valid_bucket, is_public=is_public_dcr)
            return _oauth_error_json("invalid_request", "Missing token parameter.", 400)

        revoked = await store.revoke_token_async(token=token, client_id=client_id)
        _emit_audit("OAUTH_TOKEN_REVOKED", client_id=client_id, revoked=revoked)
        return JSONResponse({}, status_code=200, headers=NO_STORE_HEADERS)
