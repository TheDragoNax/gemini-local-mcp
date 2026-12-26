from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.requests import Request

from gemini_local_mcp import audit as audit_mod
from gemini_local_mcp import auth as auth_mod
from gemini_local_mcp import server as server_mod
from gemini_local_mcp.audit import AuditLogger, _sanitize_audit_fields, set_active_audit_logger
from gemini_local_mcp.auth import (
    MAX_CONSUMED_JTIS,
    MAX_PENDING_DCR_PER_CALLER,
    PKCE_CHALLENGE_RE,
    PKCE_VERIFIER_RE,
    OAuthFlowState,
    SlidingWindowLimiter,
    TokenStore,
    _append_query_params,
    _caller_key,
    _is_allowed_static_redirect_uri,
    _is_valid_dcr_redirect_uri,
)
from gemini_local_mcp.config import ServerConfig, load_config_from_env, parse_dotenv_file
from gemini_local_mcp.server import (
    create_app,
    create_server,
    init_env_file,
    load_stdio_config_from_env,
    revoke_all_tokens,
)

TEST_PUBLIC_URL = "https://mcp-fix.example.com"
TEST_CLIENT_ID = "gemini-abcdef0123456789"
TEST_CLIENT_SECRET = "super-secret-client-credential-value"
TEST_PASSPHRASE = "owner-approval-passphrase-123"


def _pkce_pair(verifier: str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_chars") -> tuple[str, str]:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _extract_csrf_nonce(html_body: str) -> str:
    match = re.search(r'name="csrf_nonce"\s+value="([^"]+)"', html_body)
    assert match is not None
    return match.group(1)


@asynccontextmanager
async def _run_lifespan(app: Any):
    in_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    async def receive() -> dict[str, Any]:
        return await in_queue.get()

    async def send(message: dict[str, Any]) -> None:
        await out_queue.put(message)

    task = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
    await in_queue.put({"type": "lifespan.startup"})
    msg = await asyncio.wait_for(out_queue.get(), timeout=5.0)
    assert msg["type"] == "lifespan.startup.complete", msg
    try:
        yield
    finally:
        await in_queue.put({"type": "lifespan.shutdown"})
        msg = await asyncio.wait_for(out_queue.get(), timeout=5.0)
        assert msg["type"] == "lifespan.shutdown.complete", msg
        await asyncio.wait_for(task, timeout=5.0)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def target_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "target_repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "README.md").write_text("# Fix Repo\n", encoding="utf-8")
    return repo


@pytest.fixture
def permissions_file(tmp_path: Path) -> Path:
    perm_path = tmp_path / "permissions.json"
    perm_path.write_text(json.dumps({"permissions": {"deny": [".env*"]}}), encoding="utf-8")
    return perm_path


@pytest.fixture
def server_config(tmp_path: Path, target_repo: Path, permissions_file: Path) -> ServerConfig:
    return ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-fix.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=target_repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".mcp_tokens.json",
        permissions_path=permissions_file,
        audit_log_path=tmp_path / "mcp-audit.log",
    )


def _make_req(client_host: str | None, headers: list[tuple[str, str]] | None = None) -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or [])]
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/oauth/token",
        "headers": raw_headers,
        "client": (client_host, 50000) if client_host is not None else None,
    }
    return Request(scope)


def test_audit_sanitization_default_str_principal_retry_and_stdio_warning_suppression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sanitized = _sanitize_audit_fields(
        {
            "client_id": "gemini-123",
            "access_revoked": 2,
            "refresh_revoked": 1,
            "revoked": True,
            "auth_method": "client_secret_basic",
            "reason": "invalid_client",
            "scopes": ["mcp:local"],
            "requested_scope": "mcp:read",
            "token": "raw-tok",
            "access_token": "raw-acc",
            "refresh_token": "raw-ref",
            "client_secret": "raw-sec",
            "passphrase": "raw-pw",
            "authorization": "Bearer abc",
            "code": "auth-code",
            "code_verifier": "verifier",
            "csrf_nonce": "nonce",
            "hmac_secret": "hmac",
            "api_key": "k",
            "private_key": "pk",
            "custom_token": "ct",
            "nested": {"my_secret": "ns", "ok": tmp_path / "file.txt"},
            "items": [{"other_password": "np", "keep": "yes"}],
        }
    )
    assert sanitized["client_id"] == "gemini-123"
    assert sanitized["access_revoked"] == 2
    assert sanitized["refresh_revoked"] == 1
    assert sanitized["revoked"] is True
    assert sanitized["auth_method"] == "client_secret_basic"
    assert sanitized["reason"] == "invalid_client"
    assert sanitized["scopes"] == ["mcp:local"]
    assert sanitized["requested_scope"] == "mcp:read"
    for key in (
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "passphrase",
        "authorization",
        "code",
        "code_verifier",
        "csrf_nonce",
        "hmac_secret",
        "api_key",
        "private_key",
        "custom_token",
    ):
        assert sanitized[key] == "[REDACTED]"
    assert sanitized["nested"]["my_secret"] == "[REDACTED]"
    assert sanitized["items"][0]["other_password"] == "[REDACTED]"
    assert sanitized["items"][0]["keep"] == "yes"

    # AuditLogger handles non-JSON-serializable values via default=str and redacts secrets.
    log_path = tmp_path / "mcp-audit.log"
    logger = AuditLogger(log_path, transport_mode="http")
    try:
        logger.log("TEST_EVENT", path_obj=tmp_path / "x", client_secret="never-leak")
    finally:
        logger.close()
    rec = json.loads(log_path.read_text(encoding="utf-8").strip())
    assert rec["client_secret"] == "[REDACTED]"
    assert rec["path_obj"] == str(tmp_path / "x")

    # _resolve_windows_principal does not cache empty string on TimeoutExpired.
    monkeypatch.setattr(audit_mod, "_CACHED_WINDOWS_PRINCIPAL", None)
    monkeypatch.setattr(audit_mod, "_PRINCIPAL_RESOLVED", False)
    monkeypatch.delenv("USERDOMAIN", raising=False)
    monkeypatch.delenv("USERNAME", raising=False)

    def _timeout_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="whoami", timeout=5)

    monkeypatch.setattr(audit_mod.subprocess, "run", _timeout_run)
    assert audit_mod._resolve_windows_principal() == ""
    assert audit_mod._PRINCIPAL_RESOLVED is False

    # Next call recovers and caches non-empty principal.
    monkeypatch.setattr(
        audit_mod.subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(["whoami"], 0, stdout="BOX\\owner\n", stderr=""),
    )
    assert audit_mod._resolve_windows_principal() == "BOX\\owner"
    assert audit_mod._PRINCIPAL_RESOLVED is True

    # ACL warning is suppressed when active logger is in stdio mode.
    stdio_logger = AuditLogger(None, transport_mode="stdio")
    set_active_audit_logger(stdio_logger)
    try:
        audit_mod._emit_acl_warning(tmp_path / "secret.txt", returncode=5)
    finally:
        set_active_audit_logger(None)
    assert capsys.readouterr().err == ""


def test_config_dotenv_bom_inline_comments_and_public_base_url_normalization(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_bytes(
        (
            "\ufeffPUBLIC_BASE_URL=https://demo.ts.net:443 # trailing comment\n"
            'QUOTED="bar # keep" # inline comment\n'
            "SINGLE='baz' # single inline\n"
            "HASHVAL=abc#def\n"
            "SPACED=val # comment\n"
        ).encode("utf-8")
    )
    parsed = parse_dotenv_file(env_file)
    assert parsed["PUBLIC_BASE_URL"] == "https://demo.ts.net:443"
    assert parsed["QUOTED"] == "bar # keep"
    assert parsed["SINGLE"] == "baz"
    assert parsed["HASHVAL"] == "abc#def"
    assert parsed["SPACED"] == "val"

    srv = tmp_path / "srv"
    srv.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    base = {
        "ALLOWED_PROJECT_ROOT": str(repo),
        "OAUTH_CLIENT_ID": TEST_CLIENT_ID,
        "OAUTH_CLIENT_SECRET": TEST_CLIENT_SECRET,
        "OWNER_APPROVAL_PASSPHRASE": TEST_PASSPHRASE,
    }

    # Case-insensitive placeholder check
    with pytest.raises(ValueError, match="placeholder"):
        load_config_from_env(
            {**base, "PUBLIC_BASE_URL": "https://YOUR-MACHINE.your-tailnet.ts.net"},
            server_root=srv,
        )

    # Invalid/zero ports rejected cleanly
    for bad_url in (
        "https://demo.ts.net:abc",
        "https://demo.ts.net:99999",
        "https://demo.ts.net:0",
    ):
        with pytest.raises(ValueError, match="port"):
            load_config_from_env({**base, "PUBLIC_BASE_URL": bad_url}, server_root=srv)

    # Explicit :443 stripped from public_host, public_base_url, and resource_url
    cfg = load_config_from_env({**base, "PUBLIC_BASE_URL": "https://Demo.ts.net:443"}, server_root=srv)
    assert cfg.public_host == "demo.ts.net"
    assert cfg.public_base_url == "https://Demo.ts.net"
    assert cfg.resource_url == "https://Demo.ts.net/mcp"


def test_caller_key_multi_xff_trailing_comma_ts_user_and_ipv6_prefix() -> None:
    # Multi-header X-Forwarded-For uses rightmost token from last header.
    assert (
        _caller_key(
            _make_req(
                "127.0.0.1",
                [("X-Forwarded-For", "198.51.100.1"), ("X-Forwarded-For", "203.0.113.50")],
            )
        )
        == "203.0.113.50"
    )
    # Trailing comma does not fall back to attacker-controlled earlier entry.
    assert _caller_key(_make_req("127.0.0.1", [("X-Forwarded-For", "198.51.100.1, ")])) == "loopback"
    # Duplicate or DEL-containing Tailscale-User-Login headers are ignored.
    assert (
        _caller_key(
            _make_req(
                "127.0.0.1",
                [("Tailscale-User-Login", "a@example.com"), ("Tailscale-User-Login", "b@example.com")],
            )
        )
        == "loopback"
    )
    assert _caller_key(_make_req("127.0.0.1", [("Tailscale-User-Login", "a\x7fb")])) == "loopback"
    # Non-loopback IPv6 normalized to /64.
    assert (
        _caller_key(_make_req("127.0.0.1", [("X-Forwarded-For", "2001:db8:abcd:1234::1")]))
        == _caller_key(_make_req("127.0.0.1", [("X-Forwarded-For", "2001:db8:abcd:1234::9999")]))
    )


def test_sliding_window_limiter_record_cap_and_is_limited_lru() -> None:
    limiter = SlidingWindowLimiter(max_attempts=3, window_seconds=60.0, max_keys=2)
    for _ in range(10):
        limiter.record("hot")
    assert len(limiter._buckets["hot"]) == 3

    limiter.record("second")
    # Calling is_limited on "hot" refreshes it to MRU so "third" evicts "second".
    assert limiter.is_limited("hot") is True
    limiter.record("third")
    assert set(limiter._buckets.keys()) == {"hot", "third"}


def test_token_store_transient_oserror_corrupt_guard_and_save_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Missing store + revoke_all does not create .mcp_tokens.json or lock file.
    missing_path = tmp_path / "missing_tokens.json"
    empty_store = TokenStore(missing_path)
    assert empty_store.revoke_all() == (0, 0)
    assert not missing_path.exists()
    assert not empty_store._lock_path.exists()

    # Transient OSError on read_text does not cache sig; recovers on next read.
    store_path = tmp_path / ".mcp_tokens.json"
    writer = TokenStore(store_path)
    acc, ref, _ = writer.issue_initial_tokens(
        client_id=TEST_CLIENT_ID,
        scopes=["mcp:local"],
        resource=f"{TEST_PUBLIC_URL}/mcp",
    )
    assert ref is not None

    reader = TokenStore(store_path)
    reader._file_sig = None
    orig_read_text = Path.read_text

    def _flaky_read(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == store_path:
            raise PermissionError("simulated AV lock")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _flaky_read)
    assert reader.verify_access_token(acc) is None
    assert reader._file_sig is None

    monkeypatch.setattr(Path, "read_text", orig_read_text)
    assert reader.verify_access_token(acc) is not None
    assert reader._file_sig is not None and len(reader._file_sig) == 3

    # Failed os.replace leaves in-memory state matching disk.
    orig_replace = os.replace

    def _fail_replace(_src: Any, _dst: Any) -> None:
        raise PermissionError("simulated WinError 5")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(PermissionError):
        writer.revoke_token(token=acc, client_id=TEST_CLIENT_ID)
    monkeypatch.setattr(os, "replace", orig_replace)
    disk_data = json.loads(store_path.read_text(encoding="utf-8"))
    assert disk_data["access_tokens"]
    assert writer.verify_access_token(acc) is not None

    # Corrupt JSON on disk prevents silent overwrite until explicit revoke_all().
    store_path.write_text("{corrupt", encoding="utf-8")
    st = store_path.stat()
    os.utime(store_path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    assert writer.verify_access_token(acc) is None
    with pytest.raises(OSError, match="corrupt"):
        writer.issue_initial_tokens(
            client_id=TEST_CLIENT_ID,
            scopes=["mcp:local"],
            resource=f"{TEST_PUBLIC_URL}/mcp",
        )
    assert store_path.read_text(encoding="utf-8") == "{corrupt"
    assert writer.revoke_all() == (0, 0)
    assert json.loads(store_path.read_text(encoding="utf-8"))["access_tokens"] == {}


def test_redirect_uri_pkce_and_csrf_capacity_guards(server_config: ServerConfig) -> None:
    assert PKCE_CHALLENGE_RE.fullmatch("a" * 43 + "\n") is None
    assert PKCE_VERIFIER_RE.fullmatch("a" * 43 + "\n") is None

    assert _is_allowed_static_redirect_uri("https://oauth-redirect.googleusercontent.com:abc/cb") is False
    assert _is_allowed_static_redirect_uri("https://oauth-redirect.googleusercontent.com:99999/cb") is False
    assert _is_allowed_static_redirect_uri("https://oauth-redirect.googleusercontent.com:0/cb") is False
    assert _is_allowed_static_redirect_uri("https://oauth-redirect.googleusercontent.com/cb?iss=evil") is False

    assert _is_valid_dcr_redirect_uri("http://[::1]:5173/cb", server_config) is True
    assert _is_valid_dcr_redirect_uri(f"https://{server_config.public_host}:443/cb", server_config) is False
    assert _is_valid_dcr_redirect_uri("https://ok.example.com/cb\x07", server_config) is False
    assert _is_valid_dcr_redirect_uri("https://ok.example.com/cb?code=fake", server_config) is False

    appended = _append_query_params(
        "https://cb.example.com/r?keep=1&iss=https://evil.com&code=fake",
        {"code": "real", "iss": TEST_PUBLIC_URL},
    )
    query = parse_qs(urlsplit(appended).query)
    assert query["keep"] == ["1"]
    assert query["iss"] == [TEST_PUBLIC_URL]
    assert query["code"] == ["real"]

    # consumed_jtis refuses to evict unexpired JTIs (no replay).
    flow = OAuthFlowState()
    first_nonce = flow.create_csrf_nonce({"client_id": "c1"})
    first_ctx, first_cap = flow.consume_csrf_nonce(first_nonce)
    assert first_ctx is not None and first_cap is False
    for _ in range(MAX_CONSUMED_JTIS - 1):
        n = flow.create_csrf_nonce({"client_id": "flood"})
        ctx, cap = flow.consume_csrf_nonce(n)
        assert ctx is not None and cap is False

    overflow_nonce = flow.create_csrf_nonce({"client_id": "overflow"})
    over_ctx, over_cap = flow.consume_csrf_nonce(overflow_nonce)
    assert over_ctx is None and over_cap is True
    replay_ctx, replay_cap = flow.consume_csrf_nonce(first_nonce)
    assert replay_ctx is None and replay_cap is False

    # Per-caller DCR staging cap prevents one caller from evicting another caller's pending client.
    flow.stage_pending_dcr_client({"client_id": "owner-client"}, caller_key="owner")
    for idx in range(MAX_PENDING_DCR_PER_CALLER + 3):
        flow.stage_pending_dcr_client({"client_id": f"attacker-{idx}"}, caller_key="attacker")
    assert flow.get_pending_dcr_client("owner-client") is not None


@pytest.mark.anyio
async def test_oauth_routes_metadata_auth_method_binding_deny_rate_limit_and_origin(
    server_config: ServerConfig,
) -> None:
    app = create_app(server_config)
    verifier, challenge = _pkce_pair()

    async with _run_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 55555)),
            base_url=TEST_PUBLIC_URL,
        ) as client:
            # RFC 8414 includes revocation_endpoint_auth_methods_supported.
            meta = await client.get("/.well-known/oauth-authorization-server")
            assert meta.status_code == 200
            assert meta.json()["revocation_endpoint_auth_methods_supported"] == [
                "client_secret_post",
                "client_secret_basic",
                "none",
            ]

            # Malformed static redirect_uri port returns 400 (not 500).
            bad_port = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": "https://oauth-redirect.googleusercontent.com:abc/cb",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert bad_port.status_code == 400

            # Confidential DCR client registered with client_secret_basic rejects client_secret_post.
            reg = await client.post(
                "/oauth/register",
                headers={"X-Forwarded-For": "198.51.100.20"},
                json={
                    "client_name": "Basic Only",
                    "redirect_uris": ["http://[::1]:5173/cb"],
                    "token_endpoint_auth_method": "client_secret_basic",
                },
            )
            assert reg.status_code == 201
            reg_json = reg.json()
            dcr_id = reg_json["client_id"]
            dcr_secret = reg_json["client_secret"]

            auth_get = await client.get(
                "/oauth/authorize",
                headers={"X-Forwarded-For": "198.51.100.20"},
                params={
                    "client_id": dcr_id,
                    "redirect_uri": "http://[::1]:5173/cb",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert auth_get.status_code == 200
            nonce = _extract_csrf_nonce(auth_get.text)

            approve = await client.post(
                "/oauth/authorize",
                headers={"X-Forwarded-For": "198.51.100.20"},
                data={"csrf_nonce": nonce, "decision": "approve", "passphrase": TEST_PASSPHRASE},
                follow_redirects=False,
            )
            assert approve.status_code == 302
            code = parse_qs(urlsplit(approve.headers["location"]).query)["code"][0]

            wrong_method = await client.post(
                "/oauth/token",
                headers={"X-Forwarded-For": "198.51.100.20"},
                data={
                    "grant_type": "authorization_code",
                    "client_id": dcr_id,
                    "client_secret": dcr_secret,
                    "code": code,
                    "redirect_uri": "http://[::1]:5173/cb",
                    "code_verifier": verifier,
                },
            )
            assert wrong_method.status_code == 401

            # auth_code is still valid because client auth failed before pop_auth_code.
            basic_b64 = base64.b64encode(f"{dcr_id}:{dcr_secret}".encode("ascii")).decode("ascii")
            right_method = await client.post(
                "/oauth/token",
                headers={
                    "X-Forwarded-For": "198.51.100.20",
                    "Authorization": f"Basic {basic_b64}",
                },
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://[::1]:5173/cb",
                    "code_verifier": verifier,
                },
            )
            assert right_method.status_code == 200

            # POST /oauth/authorize decision=deny flood is rate limited at 20 -> 21st returns 429.
            for idx in range(auth_mod.MAX_AUTHORIZE_POST_ATTEMPTS + 1):
                resp = await client.post(
                    "/oauth/authorize",
                    headers={"X-Forwarded-For": "198.51.100.99"},
                    data={"csrf_nonce": f"bad.{idx}", "decision": "deny"},
                )
                if idx < auth_mod.MAX_AUTHORIZE_POST_ATTEMPTS:
                    assert resp.status_code == 400
                else:
                    assert resp.status_code == 429

            # Origin with trailing slash rejected with 403.
            bad_origin = await client.get("/health", headers={"Origin": f"{TEST_PUBLIC_URL}/"})
            assert bad_origin.status_code == 403


def test_server_stdio_create_server_init_env_revoke_all_and_cli_flags(
    tmp_path: Path, target_repo: Path, permissions_file: Path
) -> None:
    srv_root = tmp_path / "srv"
    srv_root.mkdir()
    (srv_root / ".env").write_text("\ufeff# comment-only env\n", encoding="utf-8")
    lengths = init_env_file(srv_root)
    assert set(lengths.keys()) == {"OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"}
    env_map = parse_dotenv_file(srv_root / ".env")
    for required in (
        "PUBLIC_BASE_URL",
        "MCP_PORT",
        "FUNNEL_PORT",
        "ALLOWED_PROJECT_ROOT",
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "OWNER_APPROVAL_PASSPHRASE",
    ):
        assert required in env_map

    # Copy permissions.json into srv_root first so load_stdio_config_from_env finds it.
    (srv_root / "permissions.json").write_text(
        permissions_file.read_text(encoding="utf-8"), encoding="utf-8"
    )
    stdio_cfg = load_stdio_config_from_env(
        {"ALLOWED_PROJECT_ROOT": str(target_repo)},
        server_root=srv_root,
    )
    mcp, store, state = create_server(stdio_cfg)
    assert mcp is not None
    assert store is None and state is None

    # revoke_all_tokens uses non-rotating AuditLogger (max_bytes=0) and handles missing store.
    assert revoke_all_tokens(srv_root) == (0, 0)
    assert not (srv_root / ".mcp_tokens.json").exists()

    # Mutually exclusive CLI flags and --project-root validation.
    with pytest.raises(SystemExit) as exc1:
        server_mod.main(["--check-config", "--revoke-all"])
    assert exc1.value.code == 2
    with pytest.raises(SystemExit) as exc2:
        server_mod.main(["--project-root", str(target_repo)])
    assert exc2.value.code == 2
