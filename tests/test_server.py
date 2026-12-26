from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedResourceError
from mcp.types import CallToolResult, TextContent

from gemini_local_mcp import sandbox as sandbox_mod
from gemini_local_mcp import server as server_mod
from gemini_local_mcp import tools as tools_mod
from gemini_local_mcp.audit import AuditLogger
from gemini_local_mcp.config import FileLockRegistry
from gemini_local_mcp.git_ops import _extract_diff_section_paths, _unquote_git_path
from gemini_local_mcp.server import (
    MAX_FILE_BYTES,
    MAX_SLICEABLE_FILE_BYTES,
    PACKAGE_VERSION,
    EditHunk,
    SandboxError,
    ServerConfig,
    TokenStore,
    _resolve_safe_path,
    check_server_config,
    create_app,
    create_server,
    init_env_file,
    load_config_from_env,
    load_permissions_deny,
    load_stdio_config_from_env,
    parse_dotenv_file,
    revoke_all_tokens,
)

TEST_PUBLIC_URL = "https://mcp-local.example.com"
TEST_CLIENT_ID = "gemini-0123456789abcdef"
TEST_CLIENT_SECRET = "super-secret-client-credential-value"
TEST_PASSPHRASE = "owner-approval-passphrase-123"


def _pkce_pair(verifier: str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_chars") -> tuple[str, str]:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _git_run(repo: Path, *args: str) -> None:
    git_exe = shutil.which("git")
    assert git_exe is not None, "git executable required for git tool tests"
    res = subprocess.run(
        [git_exe, *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr}"


@contextmanager
def _unit_test_auth_context():
    token = auth_context_var.set(
        AuthenticatedUser(
            AccessToken(
                token="unit-test-token",
                client_id=TEST_CLIENT_ID,
                scopes=["mcp:local"],
            )
        )
    )
    try:
        yield
    finally:
        auth_context_var.reset(token)


async def _call_text(mcp: MCPServer, name: str, arguments: dict[str, Any]) -> str:
    res = await mcp.call_tool(name, arguments)
    assert isinstance(res, CallToolResult)
    block = res.content[0]
    assert isinstance(block, TextContent)
    return block.text


@asynccontextmanager
async def _run_lifespan(app):
    """Run ASGI lifespan startup/shutdown for in-process httpx.ASGITransport tests."""
    in_queue: asyncio.Queue[dict] = asyncio.Queue()
    out_queue: asyncio.Queue[dict] = asyncio.Queue()

    async def receive():
        return await in_queue.get()

    async def send(message):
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
    (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (repo / ".gitignore").write_text("*.log\nignored_dir/\nscratch/\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_KEY=do_not_read\n", encoding="utf-8")
    (repo / "ignored.log").write_text("ignored log line\n", encoding="utf-8")
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "secret.txt").write_text("ignored\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def greet(name: str) -> str:\n    return f'Hello, {name}!'\n", encoding="utf-8")
    (repo / "README.md").write_text("# Target Repo\nLine 2\nLine 3\n", encoding="utf-8")
    return repo


@pytest.fixture
def default_permissions_file(tmp_path: Path) -> Path:
    perm_path = tmp_path / "permissions.json"
    perm_path.write_text(
        json.dumps(
            {
                "permissions": {
                    "deny": [
                        ".env*",
                        "secrets/",
                        "*.pem",
                        "*.key",
                        "*.p12",
                        "*.pfx",
                        "*.kdbx",
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    return perm_path


@pytest.fixture
def server_config(tmp_path: Path, target_repo: Path, default_permissions_file: Path) -> ServerConfig:
    return ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=target_repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".mcp_tokens.json",
        permissions_path=default_permissions_file,
    )


def test_startup_validation_rejects_unsafe_configs(tmp_path: Path, target_repo: Path) -> None:
    base_env = {
        "PUBLIC_BASE_URL": TEST_PUBLIC_URL,
        "MCP_PORT": "8765",
        "ALLOWED_PROJECT_ROOT": str(target_repo),
        "OAUTH_CLIENT_ID": TEST_CLIENT_ID,
        "OAUTH_CLIENT_SECRET": TEST_CLIENT_SECRET,
        "OWNER_APPROVAL_PASSPHRASE": TEST_PASSPHRASE,
    }
    fake_server_root = tmp_path / "gemini-local-mcp"
    fake_server_root.mkdir()

    # Valid config succeeds
    cfg = load_config_from_env(base_env, server_root=fake_server_root)
    assert cfg.allowed_project_root == target_repo.resolve()

    # Reject home directory
    with pytest.raises(ValueError, match="home"):
        load_config_from_env({**base_env, "ALLOWED_PROJECT_ROOT": str(Path.home())}, server_root=fake_server_root)

    # Reject filesystem / drive root
    drive_root = Path(target_repo.resolve().anchor)
    with pytest.raises(ValueError, match="root"):
        load_config_from_env({**base_env, "ALLOWED_PROJECT_ROOT": str(drive_root)}, server_root=fake_server_root)

    # Reject containing, equaling, or nested inside server directory
    (fake_server_root / ".git").mkdir()
    with pytest.raises(ValueError, match="gemini-local-mcp"):
        load_config_from_env({**base_env, "ALLOWED_PROJECT_ROOT": str(fake_server_root)}, server_root=fake_server_root)
    nested = fake_server_root / "subrepo"
    nested.mkdir()
    (nested / ".git").mkdir()
    with pytest.raises(ValueError, match="gemini-local-mcp"):
        load_config_from_env({**base_env, "ALLOWED_PROJECT_ROOT": str(nested)}, server_root=fake_server_root)

    # Reject missing .git
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    with pytest.raises(ValueError, match="\\.git"):
        load_config_from_env({**base_env, "ALLOWED_PROJECT_ROOT": str(non_git)}, server_root=fake_server_root)

    # Reject placeholder, http://, or trailing slash on PUBLIC_BASE_URL
    for placeholder in (
        "https://mcp-local.yourdomain.com",
        "https://your-machine.your-tailnet.ts.net",
    ):
        with pytest.raises(ValueError, match="placeholder"):
            load_config_from_env(
                {**base_env, "PUBLIC_BASE_URL": placeholder},
                server_root=fake_server_root,
            )
    with pytest.raises(ValueError, match="https"):
        load_config_from_env({**base_env, "PUBLIC_BASE_URL": "http://mcp-local.example.com"}, server_root=fake_server_root)
    with pytest.raises(ValueError, match="trailing slash"):
        load_config_from_env({**base_env, "PUBLIC_BASE_URL": f"{TEST_PUBLIC_URL}/"}, server_root=fake_server_root)

    # Reject short secrets
    with pytest.raises(ValueError, match="12 characters"):
        load_config_from_env({**base_env, "OWNER_APPROVAL_PASSPHRASE": "short"}, server_root=fake_server_root)


def test_permissions_json_fail_closed_validation(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="parse permissions.json"):
        load_permissions_deny(bad_json)

    wrong_type = tmp_path / "wrong_type.json"
    wrong_type.write_text(json.dumps({"permissions": {"deny": "secrets/"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="list of strings"):
        load_permissions_deny(wrong_type)

    negated = tmp_path / "negated.json"
    negated.write_text(json.dumps({"permissions": {"deny": ["secrets/", "!secrets/allow.json"]}}), encoding="utf-8")
    with pytest.raises(ValueError, match="Negation patterns"):
        load_permissions_deny(negated)


@pytest.mark.anyio
async def test_discovery_unauthenticated_401_and_dns_rebinding(server_config: ServerConfig) -> None:
    app = create_app(server_config)
    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}

            as_meta = await client.get("/.well-known/oauth-authorization-server")
            assert as_meta.status_code == 200
            as_json = as_meta.json()
            assert as_json["issuer"] == TEST_PUBLIC_URL
            assert as_json["authorization_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/authorize"
            assert as_json["token_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/token"
            assert as_json["revocation_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/revoke"
            assert as_json["registration_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/register"
            assert as_json["code_challenge_methods_supported"] == ["S256"]

            for pr_path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
                pr_meta = await client.get(pr_path)
                assert pr_meta.status_code == 200
                pr_json = pr_meta.json()
                assert pr_json["resource"] == f"{TEST_PUBLIC_URL}/mcp"
                assert [s.rstrip("/") for s in pr_json["authorization_servers"]] == [TEST_PUBLIC_URL]

            unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert unauth.status_code == 401
            assert "Bearer" in unauth.headers.get("www-authenticate", "")
            assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")

            # DNS rebinding protection rejects untrusted Host header
            for path in ("/health", "/.well-known/oauth-authorization-server", "/mcp"):
                bad_host = await client.get(path, headers={"Host": "evil.example.com"})
                assert bad_host.status_code == 421


@pytest.mark.anyio
async def test_full_oauth_pkce_refresh_revoke_and_mcp_call(server_config: ServerConfig) -> None:
    store = TokenStore(server_config.token_store_path)
    app = create_app(server_config, token_store=store)
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/project"

    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            bad_redir = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": "https://oauth-redirect.googleusercontent.com.evil.com/cb",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert bad_redir.status_code == 400

            auth_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:local",
                    "state": "xyz123",
                },
            )
            assert auth_get.status_code == 200
            assert auth_get.headers.get("referrer-policy") == "same-origin"
            csp = auth_get.headers.get("content-security-policy", "")
            assert "default-src 'none'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "form-action" not in csp
            nonce_match = re.search(r'name="csrf_nonce" value="([^"]+)"', auth_get.text)
            assert nonce_match is not None
            csrf_nonce = nonce_match.group(1)

            auth_post = await client.post(
                "/oauth/authorize",
                headers={"Origin": TEST_PUBLIC_URL},
                data={"csrf_nonce": csrf_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                follow_redirects=False,
            )
            assert auth_post.status_code == 302
            location = auth_post.headers["location"]
            assert location.startswith(redirect_uri)
            query = parse_qs(urlsplit(location).query)
            assert query["state"] == ["xyz123"]
            code = query["code"][0]

            basic_raw = f"{quote(TEST_CLIENT_ID, safe='')}:{quote(TEST_CLIENT_SECRET, safe='')}"
            basic_b64 = base64.b64encode(basic_raw.encode("ascii")).decode("ascii")
            tok_resp = await client.post(
                "/oauth/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            assert tok_resp.headers.get("cache-control") == "no-store"
            tokens = tok_resp.json()
            access_token = tokens["access_token"]
            refresh_token = tokens["refresh_token"]
            assert tokens["token_type"] == "Bearer"
            assert tokens["expires_in"] == 3600

            stored_before = json.loads(server_config.token_store_path.read_text(encoding="utf-8"))
            ref_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            exp_before = stored_before["refresh_tokens"][ref_hash]["expires_at"]

            ref_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                },
            )
            assert ref_resp.status_code == 200
            ref_json = ref_resp.json()
            assert ref_json["refresh_token"] == refresh_token
            assert ref_json["access_token"] != access_token
            new_access_token = ref_json["access_token"]

            stored_after = json.loads(server_config.token_store_path.read_text(encoding="utf-8"))
            exp_after = stored_after["refresh_tokens"][ref_hash]["expires_at"]
            assert exp_after >= exp_before

            mcp_headers = {
                "Authorization": f"Bearer {new_access_token}",
                "Accept": "application/json, text/event-stream",
            }
            init_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest-client", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            # Stateless HTTP omits Mcp-Session-Id and works across requests/restarts.
            assert "mcp-session-id" not in init_resp.headers

            notif_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert notif_resp.status_code in (200, 202)

            call_resp = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_project_file", "arguments": {"path": "src/app.py"}},
                },
            )
            assert call_resp.status_code == 200
            assert "def greet" in call_resp.text

            rev_resp = await client.post(
                "/oauth/revoke",
                data={
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                    "token": new_access_token,
                },
            )
            assert rev_resp.status_code == 200
            denied = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            )
            assert denied.status_code == 401

    # Fresh app instance (simulating server/tray restart) still honors tokens and ignores stale session IDs.
    fresh_access, _, _ = store.issue_initial_tokens(
        client_id=TEST_CLIENT_ID, scopes=["mcp:local"], resource=server_config.resource_url
    )
    app_restarted = create_app(server_config, token_store=TokenStore(server_config.token_store_path))
    async with _run_lifespan(app_restarted):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_restarted),
            base_url=TEST_PUBLIC_URL,
        ) as client2:
            restart_call = await client2.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {fresh_access}",
                    "Accept": "application/json, text/event-stream",
                    "mcp-session-id": "stale-session-id-before-restart",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "read_project_file", "arguments": {"path": "src/app.py"}},
                },
            )
            assert restart_call.status_code == 200
            assert "def greet" in restart_call.text


@pytest.mark.anyio
async def test_oauth_passphrase_retry_and_lockout(server_config: ServerConfig) -> None:
    app = create_app(server_config)
    _, challenge = _pkce_pair()
    redirect_uri = "http://127.0.0.1:6274/oauth/callback"

    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            get_resp = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            nonce_match = re.search(r'name="csrf_nonce" value="([^"]+)"', get_resp.text)
            assert nonce_match is not None
            nonce = nonce_match.group(1)

            for attempt in range(5):
                post_resp = await client.post(
                    "/oauth/authorize",
                    data={"csrf_nonce": nonce, "passphrase": "wrong-passphrase", "decision": "approve"},
                )
                if attempt < 4:
                    assert post_resp.status_code == 401
                    assert "Invalid owner passphrase" in post_resp.text
                    retry_match = re.search(r'name="csrf_nonce" value="([^"]+)"', post_resp.text)
                    assert retry_match is not None
                    nonce = retry_match.group(1)
                else:
                    assert post_resp.status_code == 429


def test_sandbox_path_traversal_and_symlink_escape(
    tmp_path: Path, target_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.txt").write_text("leak", encoding="utf-8")

    for bad_path in (
        "../../Windows/win.ini",
        "../.env",
        "/Windows/win.ini",
        "C:/Windows/System32",
        "D:\\Projects\\other",
        "README.md:ads",
        "README.md.",
        "NUL.txt",
        "CON",
        ".env",
        ".env.local",
        ".git/config",
        "node_modules/pkg/index.js",
        "id_rsa",
        "cert.pem",
        "",
    ):
        with pytest.raises(SandboxError):
            _resolve_safe_path(target_repo, bad_path, allow_missing_leaf=True)

    escape_link = target_repo / "escape_dir"
    created_real_link = False
    try:
        escape_link.symlink_to(outside_dir, target_is_directory=True)
        created_real_link = True
    except OSError:
        if os.name == "nt":
            res = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(escape_link), str(outside_dir)],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            created_real_link = res.returncode == 0

    if not created_real_link:
        escape_link.mkdir()
        (escape_link / "leak.txt").write_text("leak", encoding="utf-8")
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: True if self.name == "escape_dir" else orig_is_symlink(self),
        )

    with pytest.raises(SandboxError):
        _resolve_safe_path(target_repo, "escape_dir/leak.txt", allow_missing_leaf=False)


@pytest.mark.anyio
async def test_standard_mode_gitignore_crlf_search_and_tool_surface(
    server_config: ServerConfig, target_repo: Path
) -> None:
    mcp, _, _ = create_server(server_config)

    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "list_project_tree",
        "read_project_file",
        "search_codebase",
        "propose_or_edit_file",
        "delete_project_file",
        "git_status",
        "git_diff",
        "git_log",
        "get_project_context",
        "read_project_skill",
    }
    assert "run_command" not in tool_names

    # Standard Mode: scratch/ is in .gitignore -> list/search skip it, but read/edit/delete succeed
    with _unit_test_auth_context():
        create_res = await _call_text(
            mcp,
            "propose_or_edit_file",
            {"path": "scratch/notes.txt", "old_text": "", "new_text": "Scratch note\n", "dry_run": False},
        )
        assert "APPLIED:" in create_res
        read_scratch = await _call_text(mcp, "read_project_file", {"path": "scratch/notes.txt"})
        assert "Scratch note" in read_scratch

        tree_text = await _call_text(mcp, "list_project_tree", {"subpath": ".", "max_depth": 3})
        assert "src/app.py" in tree_text
        assert "README.md" in tree_text
        assert "ignored.log" not in tree_text
        assert "scratch" not in tree_text
        assert ".env" not in tree_text
        assert ".git/" not in tree_text.splitlines()

        del_scratch = await _call_text(mcp, "delete_project_file", {"path": "scratch/notes.txt", "dry_run": False})
        assert "DELETED: scratch/notes.txt" in del_scratch

        # CRLF line endings preserved on edit when LLM passes LF strings
        crlf_file = target_repo / "src" / "win.py"
        crlf_file.write_bytes(b"line_one = 1\r\nline_two = 2\r\n")
        await mcp.call_tool(
            "propose_or_edit_file",
            {
                "path": "src/win.py",
                "old_text": "line_one = 1\nline_two = 2",
                "new_text": "line_one = 10\nline_two = 20",
                "dry_run": False,
            },
        )
        assert crlf_file.read_bytes() == b"line_one = 10\r\nline_two = 20\r\n"

        # Write size cap enforced
        with pytest.raises(ToolError, match="byte limit"):
            await mcp.call_tool(
                "propose_or_edit_file",
                {"path": "src/too_big.txt", "old_text": "", "new_text": "x" * (MAX_FILE_BYTES + 1), "dry_run": True},
            )

        # Oversized single-line slice rejected (> MAX_FILE_BYTES slice cap)
        big_file = target_repo / "big.txt"
        big_file.write_bytes(b"a" * (MAX_FILE_BYTES + 1))
        with pytest.raises(ToolError, match="byte limit"):
            await mcp.call_tool("read_project_file", {"path": "big.txt"})

        # Oversized >5 MB file rejected cleanly
        huge_file = target_repo / "huge.txt"
        huge_file.write_bytes(b"x\n" * ((MAX_SLICEABLE_FILE_BYTES // 2) + 100))
        with pytest.raises(ToolError, match="byte limit"):
            await mcp.call_tool("read_project_file", {"path": "huge.txt", "start_line": 1, "max_lines": 5})

        # search_codebase: subpath scoping & case sensitivity (literal + regex)
        ci_res = await _call_text(
            mcp,
            "search_codebase",
            {"pattern": "HELLO", "subpath": "src/app.py", "is_regex": False, "case_sensitive": False},
        )
        assert "src/app.py:2:" in ci_res

        cs_res = await _call_text(
            mcp,
            "search_codebase",
            {"pattern": "HELLO", "subpath": "src", "is_regex": False, "case_sensitive": True},
        )
        assert cs_res == "No matches found."

        with pytest.raises(ToolError, match="Invalid regular expression"):
            await mcp.call_tool("search_codebase", {"pattern": "[unclosed", "is_regex": True})

        with pytest.raises(ToolError, match="Path traversal"):
            await mcp.call_tool("search_codebase", {"pattern": "def", "subpath": "../outside"})

        # Dotfile & .agents/ writes/deletes blocked
        for protected in (".hidden_file", ".agents/rules/r.md", ".agent/skills/s/SKILL.md"):
            with pytest.raises(ToolError, match="not allowed"):
                await mcp.call_tool(
                    "propose_or_edit_file",
                    {"path": protected, "old_text": "", "new_text": "x", "dry_run": False},
                )


@pytest.mark.anyio
async def test_permissions_deny_blocks_all_tools_and_no_baseline_bypass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "perm_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "test@example.com")
    _git_run(repo, "config", "user.name", "Test User")

    (repo / ".env").write_text("TOKEN=baseline\n", encoding="utf-8")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "api.json").write_text('{"api_key": "super-secret"}\n', encoding="utf-8")
    (repo / ".agents" / "skills" / "secret-skill").mkdir(parents=True)
    (repo / ".agents" / "skills" / "secret-skill" / "SKILL.md").write_text(
        "---\nname: secret-skill\ndescription: secret\n---\nbody\n", encoding="utf-8"
    )
    (repo / "ok.txt").write_text("public ok\n", encoding="utf-8")
    _git_run(repo, "add", "-f", "ok.txt", "secrets/api.json")
    _git_run(repo, "commit", "-m", "initial")

    # Modify both ok.txt and secrets/api.json so git_status & git_diff would see them if unfiltered
    (repo / "ok.txt").write_text("public ok modified\n", encoding="utf-8")
    (repo / "secrets" / "api.json").write_text('{"api_key": "changed"}\n', encoding="utf-8")

    # Even with empty permissions.deny, baseline (.env) stays blocked; with secrets/ & secret-skill, custom rules block all tools
    perm_empty = tmp_path / "perm_empty.json"
    perm_empty.write_text(json.dumps({"permissions": {"deny": []}}), encoding="utf-8")
    cfg_empty = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens1.json",
        permissions_path=perm_empty,
    )
    mcp_empty, _, _ = create_server(cfg_empty)
    with pytest.raises(ToolError, match="denied"):
        await mcp_empty.call_tool("read_project_file", {"path": ".env"})

    perm_custom = tmp_path / "perm_custom.json"
    perm_custom.write_text(
        json.dumps({"permissions": {"deny": ["secrets/", ".agents/skills/secret-skill/"]}}),
        encoding="utf-8",
    )
    cfg_custom = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens2.json",
        permissions_path=perm_custom,
    )
    mcp, _, _ = create_server(cfg_custom)

    tree_out = await _call_text(mcp, "list_project_tree", {})
    assert "secrets" not in tree_out

    search_out = await _call_text(mcp, "search_codebase", {"pattern": "changed"})
    assert search_out == "No matches found."

    with _unit_test_auth_context():
        for tool_name, args in (
            ("read_project_file", {"path": "secrets/api.json"}),
            ("propose_or_edit_file", {"path": "secrets/api.json", "old_text": "changed", "new_text": "x", "dry_run": True}),
            ("delete_project_file", {"path": "secrets/api.json", "dry_run": True}),
            ("git_diff", {"path": "secrets/api.json"}),
            ("git_log", {"path": "secrets/api.json"}),
            ("read_project_skill", {"skill_path": ".agents/skills/secret-skill/SKILL.md"}),
        ):
            with pytest.raises(ToolError, match="denied"):
                await mcp.call_tool(tool_name, args)

    status_out = await _call_text(mcp, "git_status", {})
    assert "ok.txt" in status_out
    assert "secrets/api.json" not in status_out

    diff_out = await _call_text(mcp, "git_diff", {})
    assert "ok.txt" in diff_out
    assert "secrets/api.json" not in diff_out
    assert "changed" not in diff_out

    ctx_out = await _call_text(mcp, "get_project_context", {})
    assert "secret-skill" not in ctx_out


@pytest.mark.anyio
async def test_git_tools_hardening_and_env_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, default_permissions_file: Path
) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")

    (repo / "main.py").write_text("print('v1')\n", encoding="utf-8")
    _git_run(repo, "add", "main.py")
    _git_run(repo, "commit", "-m", "init main")

    (repo / "main.py").write_text("print('v2')\n", encoding="utf-8")
    _git_run(repo, "add", "main.py")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    # Flag injection rejected
    with pytest.raises(ToolError, match="Invalid git ref"):
        await mcp.call_tool("git_diff", {"base_ref": "--output=evil"})
    with pytest.raises(ToolError, match="must not start with '-'"):
        await mcp.call_tool("git_log", {"path": "--help"})
    with pytest.raises(ToolError, match="max_commits"):
        await mcp.call_tool("git_log", {"max_commits": 31})

    # Staged diff and log work cleanly
    staged_diff = await _call_text(mcp, "git_diff", {"staged": True})
    assert "+print('v2')" in staged_diff

    log_out = await _call_text(mcp, "git_log", {"max_commits": 5, "path": "main.py"})
    assert "Dev User | init main" in log_out
    assert "print('v1')" not in log_out  # no patch body

    # Verify OAuth secrets in os.environ are NEVER passed to git subprocess env
    monkeypatch.setenv("OAUTH_CLIENT_SECRET", TEST_CLIENT_SECRET)
    monkeypatch.setenv("OWNER_APPROVAL_PASSPHRASE", TEST_PASSPHRASE)
    observed_envs: list[dict[str, str]] = []
    real_popen = subprocess.Popen

    def spy_popen(cmd, *args, **kwargs):
        if kwargs.get("env") is not None:
            observed_envs.append(dict(kwargs["env"]))
        return real_popen(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", spy_popen)
    await mcp.call_tool("git_status", {})
    assert observed_envs, "expected git subprocess call"
    for env_dict in observed_envs:
        assert "OAUTH_CLIENT_SECRET" not in env_dict
        assert "OWNER_APPROVAL_PASSPHRASE" not in env_dict
        assert env_dict.get("GIT_TERMINAL_PROMPT") == "0"


@pytest.mark.anyio
async def test_project_context_and_skill_discovery(tmp_path: Path, default_permissions_file: Path) -> None:
    repo = tmp_path / "ctx_repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    (repo / "GEMINI.md").write_text("# Gemini Instructions\nAlways write tests.\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("# Agents Instructions\nFollow style.\n", encoding="utf-8")
    (repo / ".agents" / "rules").mkdir(parents=True)
    (repo / ".agents" / "rules" / "python.md").write_text(
        "---\ndescription: Python conventions\nglobs: \"**/*.py\"\n---\nUse type hints.\n",
        encoding="utf-8",
    )
    (repo / ".agents" / "skills" / "deploy").mkdir(parents=True)
    (repo / ".agents" / "skills" / "deploy" / "SKILL.md").write_text(
        "---\nname: deploy-app\ndescription: Deploy workflow helper\n---\nFULL_SKILL_SECRET_BODY_DO_NOT_INLINE\n",
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    ctx_full = await _call_text(mcp, "get_project_context", {"include_rule_bodies": True})
    assert "Always write tests." in ctx_full
    assert "Follow style." in ctx_full
    assert "Use type hints." in ctx_full
    assert "deploy-app (.agents/skills/deploy/SKILL.md): Deploy workflow helper" in ctx_full
    assert "FULL_SKILL_SECRET_BODY_DO_NOT_INLINE" not in ctx_full  # progressive disclosure

    ctx_meta = await _call_text(mcp, "get_project_context", {"include_rule_bodies": False})
    assert ".agents/rules/python.md" in ctx_meta
    assert "Use type hints." not in ctx_meta

    skill_body = await _call_text(mcp, "read_project_skill", {"skill_path": ".agents/skills/deploy/SKILL.md"})
    assert "FULL_SKILL_SECRET_BODY_DO_NOT_INLINE" in skill_body

    with pytest.raises(ToolError, match="must be inside"):
        await mcp.call_tool("read_project_skill", {"skill_path": "src/app.py"})
    with pytest.raises(ToolError, match="Path traversal"):
        await mcp.call_tool("read_project_skill", {"skill_path": "../../outside.md"})


@pytest.mark.anyio
async def test_tailscale_funnel_host_allowed_and_other_hosts_rejected(
    tmp_path: Path, target_repo: Path, default_permissions_file: Path
) -> None:
    fake_server_root = tmp_path / "gemini-local-mcp"
    fake_server_root.mkdir()
    for ts_url, expected_host in (
        ("https://devbox.tail1234.ts.net", "devbox.tail1234.ts.net"),
        ("https://devbox.tail1234.ts.net:8443", "devbox.tail1234.ts.net:8443"),
    ):
        cfg = load_config_from_env(
            {
                "PUBLIC_BASE_URL": ts_url,
                "MCP_PORT": "8765",
                "ALLOWED_PROJECT_ROOT": str(target_repo),
                "OAUTH_CLIENT_ID": TEST_CLIENT_ID,
                "OAUTH_CLIENT_SECRET": TEST_CLIENT_SECRET,
                "OWNER_APPROVAL_PASSPHRASE": TEST_PASSPHRASE,
            },
            server_root=fake_server_root,
        )
        assert cfg.public_host == expected_host
        app = create_app(cfg)
        async with _run_lifespan(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url=ts_url) as client:
                ok_health = await client.get("/health", headers={"Host": expected_host})
                assert ok_health.status_code == 200
                ok_unauth = await client.post("/mcp", headers={"Host": expected_host}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert ok_unauth.status_code == 401
                bad_host = await client.get("/health", headers={"Host": "other.tail9999.ts.net"})
                assert bad_host.status_code == 421


@pytest.mark.anyio
async def test_oauth_authorize_origin_validation(
    tmp_path: Path, target_repo: Path, default_permissions_file: Path
) -> None:
    fake_server_root = tmp_path / "gemini-local-mcp"
    fake_server_root.mkdir()
    upper_url = "https://DevBox.Tail1234.ts.net"
    lower_origin = "https://devbox.tail1234.ts.net"
    cfg = load_config_from_env(
        {
            "PUBLIC_BASE_URL": upper_url,
            "MCP_PORT": "8765",
            "ALLOWED_PROJECT_ROOT": str(target_repo),
            "OAUTH_CLIENT_ID": TEST_CLIENT_ID,
            "OAUTH_CLIENT_SECRET": TEST_CLIENT_SECRET,
            "OWNER_APPROVAL_PASSPHRASE": TEST_PASSPHRASE,
        },
        server_root=fake_server_root,
    )
    _, challenge = _pkce_pair()
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/project"

    app = create_app(cfg)
    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=lower_origin) as client:
            auth_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert auth_get.status_code == 200
            assert auth_get.headers.get("referrer-policy") == "same-origin"
            csp = auth_get.headers.get("content-security-policy", "")
            assert "default-src 'none'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "form-action" not in csp
            nonce_match = re.search(r'name="csrf_nonce" value="([^"]+)"', auth_get.text)
            assert nonce_match is not None
            csrf_nonce = nonce_match.group(1)

            for bad_origin in ("null", "https://evil.example.com"):
                rejected = await client.post(
                    "/oauth/authorize",
                    headers={"Origin": bad_origin},
                    data={"csrf_nonce": csrf_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                    follow_redirects=False,
                )
                assert rejected.status_code == 403

            approved = await client.post(
                "/oauth/authorize",
                headers={"Origin": lower_origin},
                data={"csrf_nonce": csrf_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                follow_redirects=False,
            )
            assert approved.status_code == 302
            assert approved.headers["location"].startswith(redirect_uri)



@pytest.mark.anyio
async def test_guarded_dcr_flow_and_rate_limits(server_config: ServerConfig) -> None:
    store = TokenStore(server_config.token_store_path)
    app = create_app(server_config, token_store=store)
    verifier, challenge = _pkce_pair()
    redirect_uri = "http://127.0.0.1:5173/oauth/callback"

    async with _run_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=TEST_PUBLIC_URL,
        ) as client:
            bad_dcr = await client.post(
                "/oauth/register",
                json={"redirect_uris": [f"{TEST_PUBLIC_URL}/loopback"], "token_endpoint_auth_method": "none"},
            )
            assert bad_dcr.status_code == 400

            reg_resp = await client.post(
                "/oauth/register",
                json={
                    "client_name": "Claude Desktop Test",
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert reg_resp.status_code == 201
            reg_json = reg_resp.json()
            dcr_client_id = reg_json["client_id"]
            assert dcr_client_id.startswith("dcr-")
            assert "client_secret" not in reg_json
            # Unapproved DCR client must NOT be persisted to disk yet.
            assert store.get_registered_client(dcr_client_id) is None

            auth_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": dcr_client_id,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert auth_get.status_code == 200
            assert "Claude Desktop Test" in auth_get.text
            nonce_match = re.search(r'name="csrf_nonce" value="([^"]+)"', auth_get.text)
            assert nonce_match is not None
            csrf_nonce = nonce_match.group(1)

            auth_post = await client.post(
                "/oauth/authorize",
                headers={"Origin": TEST_PUBLIC_URL},
                data={"csrf_nonce": csrf_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                follow_redirects=False,
            )
            assert auth_post.status_code == 302
            code = parse_qs(urlsplit(auth_post.headers["location"]).query)["code"][0]
            # Approved DCR client is now persisted to .mcp_tokens.json.
            assert store.get_registered_client(dcr_client_id) is not None

            tok_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": dcr_client_id,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            tokens = tok_resp.json()
            assert tokens["token_type"] == "Bearer"

            mcp_resp = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {tokens['access_token']}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_project_file", "arguments": {"path": "README.md"}},
                },
            )
            assert mcp_resp.status_code == 200
            assert "# Target Repo" in mcp_resp.text

            # Rate-limit DCR registration (bad_dcr + reg_resp = 2; 8 more succeed -> total 10, 11th returns 429)
            for idx in range(8):
                ok_reg = await client.post(
                    "/oauth/register",
                    json={"redirect_uris": [f"http://localhost:{7000 + idx}/cb"]},
                )
                assert ok_reg.status_code == 201
            limited_reg = await client.post(
                "/oauth/register",
                json={"redirect_uris": ["http://localhost:7999/cb"]},
            )
            assert limited_reg.status_code == 429

            # Rate-limit failed /oauth/token calls (10 failures -> 11th returns 429)
            for _ in range(10):
                bad_tok = await client.post(
                    "/oauth/token",
                    data={"grant_type": "authorization_code", "client_id": TEST_CLIENT_ID, "client_secret": "wrong"},
                )
                assert bad_tok.status_code == 401
            limited_tok = await client.post(
                "/oauth/token",
                data={"grant_type": "authorization_code", "client_id": TEST_CLIENT_ID, "client_secret": "wrong"},
            )
            assert limited_tok.status_code == 429


@pytest.mark.anyio
async def test_stateless_csrf_nonce_resists_get_flood(server_config: ServerConfig) -> None:
    app = create_app(server_config)
    _, challenge = _pkce_pair()
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/project"

    async with _run_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=TEST_PUBLIC_URL,
        ) as client:
            first_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
            )
            assert first_get.status_code == 200
            nonce_match = re.search(r'name="csrf_nonce" value="([^"]+)"', first_get.text)
            assert nonce_match is not None
            early_nonce = nonce_match.group(1)

            for _ in range(50):
                flood = await client.get(
                    "/oauth/authorize",
                    params={
                        "client_id": TEST_CLIENT_ID,
                        "redirect_uri": redirect_uri,
                        "response_type": "code",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                    },
                )
                assert flood.status_code == 200

            approved = await client.post(
                "/oauth/authorize",
                headers={"Origin": TEST_PUBLIC_URL},
                data={"csrf_nonce": early_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                follow_redirects=False,
            )
            assert approved.status_code == 302

            replayed = await client.post(
                "/oauth/authorize",
                headers={"Origin": TEST_PUBLIC_URL},
                data={"csrf_nonce": early_nonce, "passphrase": TEST_PASSPHRASE, "decision": "approve"},
                follow_redirects=False,
            )
            assert replayed.status_code == 400


@pytest.mark.anyio
async def test_server_metadata_annotations_and_stdio_config(
    tmp_path: Path, server_config: ServerConfig, target_repo: Path
) -> None:
    mcp, _, _ = create_server(server_config)
    assert mcp.version == PACKAGE_VERSION
    assert mcp.instructions is not None
    assert "list_project_tree" not in mcp.instructions
    assert "propose_or_edit_file" not in mcp.instructions

    tools = await mcp.list_tools()
    assert len(tools) == 10
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.title
        assert tool.annotations.open_world_hint is False

    fake_server_root = tmp_path / "gemini-local-mcp"
    fake_server_root.mkdir()
    stdio_cfg = load_stdio_config_from_env(
        {"ALLOWED_PROJECT_ROOT": str(target_repo)},
        server_root=fake_server_root,
    )
    assert stdio_cfg.transport_mode == "stdio"
    assert stdio_cfg.allowed_project_root == target_repo.resolve()


@pytest.mark.anyio
async def test_nested_gitignore_untracked_deleted_and_rg_vs_python_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, default_permissions_file: Path
) -> None:
    repo = tmp_path / "mono_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")

    (repo / "src").mkdir()
    (repo / "src" / "keep.py").write_text("alpha = 1\nneedle_token = 'keep'\nomega = 2\n", encoding="utf-8")
    (repo / "deleted_in_wt.py").write_text("needle_token = 'deleted'\n", encoding="utf-8")
    (repo / "packages" / "web" / "dist").mkdir(parents=True)
    (repo / "packages" / "web" / ".gitignore").write_text("dist/\n*.map\n", encoding="utf-8")
    (repo / "packages" / "web" / "index.ts").write_text("export const tag = 'needle_token';\n", encoding="utf-8")
    (repo / "packages" / "web" / "dist" / "bundle.js").write_text("needle_token_dist\n", encoding="utf-8")
    (repo / ".agents" / "skills" / "demo").mkdir(parents=True)
    (repo / ".agents" / "skills" / "demo" / "SKILL.md").write_text(
        "---\nname: demo\ndescription: demo\n---\nneedle_token_skill\n",
        encoding="utf-8",
    )
    (repo / "secrets").mkdir()
    (repo / "secrets" / "key.txt").write_text("needle_token_secret\n", encoding="utf-8")
    _git_run(
        repo,
        "add",
        "-f",
        "src/keep.py",
        "deleted_in_wt.py",
        "packages/web/.gitignore",
        "packages/web/index.ts",
        ".agents/skills/demo/SKILL.md",
        "secrets/key.txt",
    )
    _git_run(repo, "commit", "-m", "initial monorepo")

    # Add untracked non-ignored file and delete deleted_in_wt.py in working tree
    (repo / "src" / "new_untracked.py").write_text("needle_token = 'untracked'\n", encoding="utf-8")
    (repo / "deleted_in_wt.py").unlink()

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    tree_out = await _call_text(mcp, "list_project_tree", {"max_depth": 5})
    assert "src/keep.py" in tree_out
    assert "src/new_untracked.py" in tree_out
    assert "packages/web/index.ts" in tree_out
    assert ".agents/skills/demo/SKILL.md" in tree_out
    assert "bundle.js" not in tree_out
    assert "deleted_in_wt.py" not in tree_out
    assert "secrets" not in tree_out

    async def _assert_search_behavior() -> None:
        all_hits = await _call_text(
            mcp,
            "search_codebase",
            {"pattern": "needle_token", "context_lines": 1},
        )
        assert "src/keep.py:2: needle_token = 'keep'" in all_hits
        assert "src/keep.py-1- alpha = 1" in all_hits
        assert "src/new_untracked.py:1:" in all_hits
        assert "packages/web/index.ts:1:" in all_hits
        assert "bundle.js" not in all_hits
        assert "deleted_in_wt.py" not in all_hits
        assert "secrets/key.txt" not in all_hits

        py_only = await _call_text(
            mcp,
            "search_codebase",
            {"pattern": "needle_token", "include_glob": "*.py"},
        )
        assert "src/keep.py:2:" in py_only
        assert "packages/web/index.ts" not in py_only

    # Run with rg if installed
    await _assert_search_behavior()

    # Force pure-Python fallback path
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "rg" else real_which(name))
    await _assert_search_behavior()


@pytest.mark.anyio
async def test_sliced_large_read_multi_hunk_edit_sha256_and_nested_dotdirs(
    server_config: ServerConfig, target_repo: Path
) -> None:
    large_file = target_repo / "large.txt"
    large_content = "".join(f"row_{i:05d}_padding_text\n" for i in range(1, 15001))  # ~330 KB
    large_file.write_text(large_content, encoding="utf-8")

    app_file = target_repo / "src" / "multi.py"
    app_content = "FIRST = 1\nSECOND = 2\nTHIRD = 3\n"
    app_file.write_bytes(app_content.encode("utf-8"))
    expected_sha = hashlib.sha256(app_content.encode("utf-8")).hexdigest()

    mcp, _, _ = create_server(server_config)

    slice_res = await _call_text(mcp, "read_project_file", {"path": "large.txt", "start_line": 50, "max_lines": 10})
    assert "sha256:" in slice_res
    assert "50: row_00050_padding_text" in slice_res
    assert "59: row_00059_padding_text" in slice_res

    # Atomic rollback if second hunk in multi-hunk edits fails
    with _unit_test_auth_context():
        with pytest.raises(ToolError, match="not found"):
            await mcp.call_tool(
                "propose_or_edit_file",
                {
                    "path": "src/multi.py",
                    "edits": [
                        EditHunk(old_text="FIRST = 1", new_text="FIRST = 10").model_dump(),
                        EditHunk(old_text="DOES_NOT_EXIST", new_text="X").model_dump(),
                    ],
                    "dry_run": False,
                },
            )
        assert app_file.read_bytes().decode("utf-8") == app_content

        # Wrong expected_sha256 rejected
        with pytest.raises(ToolError, match="expected_sha256 mismatch"):
            await mcp.call_tool(
                "propose_or_edit_file",
                {
                    "path": "src/multi.py",
                    "edits": [EditHunk(old_text="FIRST = 1", new_text="FIRST = 10").model_dump()],
                    "expected_sha256": "0" * 64,
                    "dry_run": False,
                },
            )

        # Multi-hunk edit succeeds with matching expected_sha256
        applied = await _call_text(
            mcp,
            "propose_or_edit_file",
            {
                "path": "src/multi.py",
                "edits": [
                    {"old_text": "FIRST = 1", "new_text": "FIRST = 10"},
                    {"old_text": "THIRD = 3", "new_text": "THIRD = 30"},
                ],
                "expected_sha256": expected_sha,
                "dry_run": False,
            },
        )
        assert "APPLIED:" in applied
        assert app_file.read_bytes().decode("utf-8") == "FIRST = 10\nSECOND = 2\nTHIRD = 30\n"

        # Nested hidden dot-directory segments blocked for both write and delete
        (target_repo / ".vscode").mkdir()
        (target_repo / ".vscode" / "tasks.json").write_text("{}\n", encoding="utf-8")
        for nested_dot_path in (".vscode/tasks.json", ".github/workflows/ci.yml"):
            with pytest.raises(ToolError, match="not allowed"):
                await mcp.call_tool(
                    "propose_or_edit_file",
                    {"path": nested_dot_path, "old_text": "", "new_text": "x", "dry_run": False},
                )
        with pytest.raises(ToolError, match="not allowed"):
            await mcp.call_tool("delete_project_file", {"path": ".vscode/tasks.json", "dry_run": False})


@pytest.mark.anyio
async def test_permissions_manager_hot_reload_and_fail_closed_no_stale_cache(
    tmp_path: Path, target_repo: Path
) -> None:
    (target_repo / "private_a").mkdir()
    (target_repo / "private_a" / "a.txt").write_text("secret a\n", encoding="utf-8")
    (target_repo / "private_b").mkdir()
    (target_repo / "private_b" / "b.txt").write_text("secret b\n", encoding="utf-8")

    perm_path = tmp_path / "permissions.json"
    perm_path.write_text(json.dumps({"permissions": {"deny": ["private_a/"]}}), encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=target_repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=perm_path,
    )
    mcp, _, _ = create_server(cfg)

    with pytest.raises(ToolError, match="denied"):
        await mcp.call_tool("read_project_file", {"path": "private_a/a.txt"})
    assert "secret b" in await _call_text(mcp, "read_project_file", {"path": "private_b/b.txt"})

    # Hot-reload without restarting MCPServer (ensure mtime/size changes noticeably)
    new_payload = json.dumps({"permissions": {"deny": ["private_b/", "extra_pattern/"]}})
    perm_path.write_text(new_payload, encoding="utf-8")
    st = perm_path.stat()
    os.utime(perm_path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))

    with pytest.raises(ToolError, match="denied"):
        await mcp.call_tool("read_project_file", {"path": "private_b/b.txt"})

    # Corrupt permissions.json -> must fail closed even on benign README.md (no stale cache fallback)
    perm_path.write_text("{corrupt", encoding="utf-8")
    st2 = perm_path.stat()
    os.utime(perm_path, ns=(st2.st_atime_ns, st2.st_mtime_ns + 2_000_000_000))
    with pytest.raises(ToolError, match="parse permissions.json"):
        await mcp.call_tool("read_project_file", {"path": "README.md"})

    # Invalid negation -> still fail closed
    perm_path.write_text(json.dumps({"permissions": {"deny": ["!README.md"]}}), encoding="utf-8")
    st3 = perm_path.stat()
    os.utime(perm_path, ns=(st3.st_atime_ns, st3.st_mtime_ns + 2_000_000_000))
    with pytest.raises(ToolError, match="Negation patterns"):
        await mcp.call_tool("read_project_file", {"path": "README.md"})

    # Runtime deletion -> fail closed
    perm_path.unlink()
    with pytest.raises(ToolError, match="removed at runtime"):
        await mcp.call_tool("read_project_file", {"path": "README.md"})

    # Restore valid permissions.json -> recovers cleanly
    perm_path.write_text(json.dumps({"permissions": {"deny": ["private_a/"]}}), encoding="utf-8")
    assert "# Target Repo" in await _call_text(mcp, "read_project_file", {"path": "README.md"})


@pytest.mark.anyio
async def test_audit_logger_rotation_and_duration_ms(
    tmp_path: Path, target_repo: Path, default_permissions_file: Path
) -> None:
    audit_path = tmp_path / "mcp-audit.log"
    audit = AuditLogger(audit_path, transport_mode="http", max_bytes=320, backup_count=2)
    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=target_repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
        audit_log_path=audit_path,
    )
    mcp, _, _ = create_server(cfg, audit_logger=audit)
    try:
        for _ in range(8):
            await mcp.call_tool("read_project_file", {"path": "README.md"})
    finally:
        audit.close()

    assert audit_path.exists()
    rotated = tmp_path / "mcp-audit.log.1"
    assert rotated.exists()
    lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert lines
    assert any("duration_ms" in rec and rec["event"] == "TOOL_READ" for rec in lines)



@pytest.mark.anyio
async def test_git_diff_untracked_500_line_default_and_search_pagination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, default_permissions_file: Path
) -> None:
    repo = tmp_path / "telemetry_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")

    # Initial tracked file + unborn -> initial commit so HEAD exists
    (repo / "tracked.py").write_bytes(b"base = 1\n")
    _git_run(repo, "add", "tracked.py")
    _git_run(repo, "commit", "-m", "init")

    # Untracked new file + denied untracked secret + 400-line TypeScript file (should read in 1 default call)
    (repo / "new_feature.ts").write_text("export const hello = 1;\n", encoding="utf-8")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "new_secret.txt").write_text("TOP_SECRET_VALUE\n", encoding="utf-8")
    ts_lines = "\n".join(f"export const line{i} = {i};" for i in range(1, 401)) + "\n"
    (repo / "src_big.ts").write_text(ts_lines, encoding="utf-8")

    # 120 matches in one file to verify offset pagination (> MAX_SEARCH_MATCHES = 80)
    many_lines = "\n".join(f"paginated_hit_{i:03d}" for i in range(1, 121)) + "\n"
    (repo / "hits.txt").write_text(many_lines, encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    # 1. Default read_project_file reads up to 500 lines in a single call
    big_read = await _call_text(mcp, "read_project_file", {"path": "src_big.ts"})
    assert "400: export const line400 = 400;" in big_read

    # 2. git_diff includes untracked files by default and omits denied untracked files
    diff_with_untracked = await _call_text(mcp, "git_diff", {})
    assert "new_feature.ts" in diff_with_untracked
    assert "+export const hello = 1;" in diff_with_untracked
    assert "new_secret.txt" not in diff_with_untracked
    assert "TOP_SECRET_VALUE" not in diff_with_untracked
    assert "protected file diff section(s) omitted" in diff_with_untracked

    diff_without_untracked = await _call_text(mcp, "git_diff", {"include_untracked": False})
    assert diff_without_untracked == "(no differences)"

    # 3. Single-subprocess git_status parses branch cleanly
    status_out = await _call_text(mcp, "git_status", {})
    assert status_out.startswith("Branch: ")
    assert "new_feature.ts" in status_out
    assert "new_secret.txt" not in status_out

    # 4. search_codebase offset pagination (test both rg if installed and Python fallback)
    async def _check_pagination() -> None:
        page1 = await _call_text(mcp, "search_codebase", {"pattern": "paginated_hit_", "offset": 0})
        assert "paginated_hit_001" in page1
        assert "paginated_hit_080" in page1
        assert "paginated_hit_081" not in page1
        assert "showing matches 1-80 of 120; pass offset=80" in page1

        page2 = await _call_text(mcp, "search_codebase", {"pattern": "paginated_hit_", "offset": 80})
        assert "paginated_hit_081" in page2
        assert "paginated_hit_120" in page2
        assert "showing matches" not in page2

        past_end = await _call_text(mcp, "search_codebase", {"pattern": "paginated_hit_", "offset": 500})
        assert "No matches at offset 500 (total matches: 120)" in past_end

    await _check_pagination()
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "rg" else real_which(name))
    await _check_pagination()


@pytest.mark.anyio
async def test_single_subprocess_git_status_unborn_branch(
    tmp_path: Path, default_permissions_file: Path
) -> None:
    repo = tmp_path / "unborn_repo"
    repo.mkdir()
    _git_run(repo, "init", "-b", "feature/unborn-check")
    (repo / "draft.txt").write_text("hello\n", encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)
    status_out = await _call_text(mcp, "git_status", {})
    assert "Branch: feature/unborn-check" in status_out
    assert "draft.txt" in status_out


def test_expanded_baseline_denylist_and_weak_file_locks(tmp_path: Path) -> None:
    import gc

    repo = tmp_path / "baseline_repo"
    repo.mkdir()
    (repo / ".git").mkdir()

    for denied_rel in (
        "terraform.tfstate",
        "infra/terraform.tfstate.backup",
        "infra/prod.tfvars",
        "certs/keystore.jks",
        "ssh/id_ecdsa",
        "ssh/id_dsa",
        "vpn/client.ovpn",
        ".htpasswd",
    ):
        with pytest.raises(SandboxError):
            _resolve_safe_path(repo, denied_rel, allow_missing_leaf=True)

    registry = FileLockRegistry()
    target = repo / "src" / "main.py"
    with registry.acquire(target):
        assert len(registry._locks) == 1
        active_ref = registry.get_lock(target)
        assert active_ref is not None
    del active_ref
    gc.collect()
    assert len(registry._locks) == 0


def test_cascading_revocation_live_token_reload_and_cli_helpers(
    tmp_path: Path, target_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server_root = tmp_path / "server_root"
    server_root.mkdir()
    (server_root / "permissions.json").write_text(
        json.dumps({"permissions": {"deny": [".env*"]}}), encoding="utf-8"
    )
    (server_root / ".env").write_text(
        f"PUBLIC_BASE_URL={TEST_PUBLIC_URL}\nMCP_PORT=8765\nALLOWED_PROJECT_ROOT={target_repo}\n",
        encoding="utf-8",
    )

    lengths = init_env_file(server_root)
    assert set(lengths.keys()) == {"OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"}
    assert all(v >= 12 for v in lengths.values())

    env_map = parse_dotenv_file(server_root / ".env")
    assert env_map["PUBLIC_BASE_URL"] == TEST_PUBLIC_URL
    assert env_map["ALLOWED_PROJECT_ROOT"] == str(target_repo)
    assert env_map["OAUTH_CLIENT_ID"].startswith("gemini-")

    cfg = check_server_config(server_root)
    assert cfg.allowed_project_root == target_repo.resolve()

    # Cross-instance TokenStore live reload + cascading refresh revocation + --revoke-all
    store_live = TokenStore(server_root / ".mcp_tokens.json")
    access1, refresh1, _ = store_live.issue_initial_tokens(
        client_id=cfg.oauth_client_id, scopes=["mcp:local"], resource=cfg.resource_url
    )
    assert refresh1 is not None
    refreshed = store_live.refresh_access_token(
        refresh_token=refresh1, client_id=cfg.oauth_client_id, requested_resource=cfg.resource_url
    )
    assert refreshed is not None
    access2 = refreshed[0]
    assert store_live.verify_access_token(access1) is not None
    assert store_live.verify_access_token(access2) is not None

    # Revoking the refresh token cascades to all access tokens minted from it
    assert store_live.revoke_token(token=refresh1, client_id=cfg.oauth_client_id) is True
    assert store_live.verify_access_token(access1) is None
    assert store_live.verify_access_token(access2) is None

    # Issue a new token, then run revoke_all_tokens (separate process/store) and confirm store_live drops it immediately
    access3, _refresh3, _ = store_live.issue_initial_tokens(
        client_id=cfg.oauth_client_id, scopes=["mcp:local"], resource=cfg.resource_url
    )
    assert store_live.verify_access_token(access3) is not None
    acc_n, ref_n = revoke_all_tokens(server_root)
    assert (acc_n, ref_n) == (1, 1)
    assert store_live.verify_access_token(access3) is None

    captured = capsys.readouterr()
    for secret_key in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"):
        assert env_map[secret_key] not in captured.out
        assert env_map[secret_key] not in captured.err


def _extract_csrf_nonce(html_body: str) -> str:
    match = re.search(r'name="csrf_nonce"\s+value="([^"]+)"', html_body)
    assert match is not None, f"csrf_nonce not found in:\n{html_body}"
    return match.group(1)


def test_caller_key_loopback_proxy_headers_and_bounded_limiter() -> None:
    from starlette.requests import Request

    from gemini_local_mcp.auth import SlidingWindowLimiter, _caller_key

    def _make_req(client_host: str | None, headers: dict[str, str] | None = None) -> Request:
        raw_headers = [
            (k.lower().encode("ascii"), v.encode("ascii")) for k, v in (headers or {}).items()
        ]
        scope: dict[str, Any] = {
            "type": "http",
            "method": "POST",
            "path": "/oauth/token",
            "headers": raw_headers,
            "client": (client_host, 12345) if client_host is not None else None,
        }
        return Request(scope)

    # Loopback peer trusts Tailscale-User-Login, else rightmost X-Forwarded-For (normalizing IPv4-mapped IPv6)
    assert _caller_key(_make_req("127.0.0.1", {"Tailscale-User-Login": "Alice@Example.com"})) == "ts:alice@example.com"
    assert _caller_key(_make_req("127.0.0.1", {"X-Forwarded-For": "1.2.3.4, 198.51.100.77"})) == "198.51.100.77"
    assert _caller_key(_make_req("::ffff:127.0.0.1", {"X-Forwarded-For": "::ffff:203.0.113.9"})) == "203.0.113.9"
    assert _caller_key(_make_req("127.0.0.1", {"X-Forwarded-For": "not-an-ip"})) == "loopback"
    assert _caller_key(_make_req("127.0.0.1")) == "loopback"

    # Non-loopback peer ignores X-Forwarded-For and Tailscale-User-Login
    assert (
        _caller_key(
            _make_req(
                "198.51.100.5",
                {"Tailscale-User-Login": "spoof@evil.com", "X-Forwarded-For": "203.0.113.1"},
            )
        )
        == "198.51.100.5"
    )
    assert _caller_key(_make_req(None)) == "unknown"

    # Bounded SlidingWindowLimiter prunes expired entries and evicts oldest idle keys
    limiter = SlidingWindowLimiter(max_attempts=3, window_seconds=0.05, max_keys=2)
    limiter.record("old-expired")
    time.sleep(0.06)
    limiter.record("active-1")
    limiter.record("active-2")
    assert set(limiter._buckets.keys()) == {"active-1", "active-2"}
    # Touch active-1 so active-2 is LRU when active-3 enters
    limiter.record("active-1")
    limiter.record("active-3")
    assert set(limiter._buckets.keys()) == {"active-1", "active-3"}


@pytest.mark.anyio
async def test_funnel_split_rate_limiting_isolates_invalid_client_floods(
    server_config: ServerConfig,
) -> None:
    store = TokenStore(server_config.token_store_path)
    access_tok, refresh_tok, _ = store.issue_initial_tokens(
        client_id=TEST_CLIENT_ID,
        scopes=["mcp:local"],
        resource=server_config.resource_url,
    )
    assert refresh_tok is not None
    app = create_app(server_config, token_store=store)

    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 55555))
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            # Spoofed static client_id with bad secret MUST count against invalid_client (never locking out valid_client)
            for _ in range(10):
                bad = await client.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": "bogus",
                        "client_id": TEST_CLIENT_ID,
                        "client_secret": "wrong-secret-value",
                    },
                )
                assert bad.status_code == 401

            locked_invalid = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "bogus",
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": "wrong-secret-value",
                },
            )
            assert locked_invalid.status_code == 429
            assert locked_invalid.headers.get("retry-after") == "300"

            # Same 127.0.0.1 peer: valid authenticated client refresh and Bearer /mcp MUST still succeed!
            refreshed = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_tok,
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                },
            )
            assert refreshed.status_code == 200
            new_access = refreshed.json()["access_token"]

            mcp_resp = await client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {new_access}",
                    "Accept": "application/json, text/event-stream",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "funnel-test", "version": "1.0"},
                    },
                },
            )
            assert mcp_resp.status_code == 200
            # Keep access_tok verified too
            assert store.verify_access_token(access_tok) is not None

            # Different X-Forwarded-For external scanner has an isolated invalid_client bucket
            other_ip = await client.post(
                "/oauth/token",
                headers={"X-Forwarded-For": "203.0.113.42"},
                data={"grant_type": "refresh_token", "refresh_token": "x", "client_id": "bad", "client_secret": "bad"},
            )
            assert other_ip.status_code == 401


@pytest.mark.anyio
async def test_oauth_body_limit_dcr_grant_enforcement_revoke_limit_and_cors(
    server_config: ServerConfig,
) -> None:
    app = create_app(server_config)
    verifier, challenge = _pkce_pair()

    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 55556))
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            # 1. Oversized /oauth/register body -> 413
            oversized = json.dumps({"redirect_uris": ["http://localhost:9000/cb"], "pad": "x" * 20000})
            big_reg = await client.post(
                "/oauth/register",
                content=oversized.encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            assert big_reg.status_code == 413

            # 2. DCR client requesting only grant_types=["authorization_code"] (no refresh_token)
            reg_resp = await client.post(
                "/oauth/register",
                json={
                    "client_name": "AuthCode Only Client",
                    "redirect_uris": ["http://127.0.0.1:9123/callback"],
                    "grant_types": ["authorization_code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert reg_resp.status_code == 201
            dcr_id = reg_resp.json()["client_id"]

            auth_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": dcr_id,
                    "redirect_uri": "http://127.0.0.1:9123/callback",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:local",
                },
            )
            assert auth_get.status_code == 200
            nonce = _extract_csrf_nonce(auth_get.text)

            approve = await client.post(
                "/oauth/authorize",
                data={
                    "csrf_nonce": nonce,
                    "decision": "approve",
                    "passphrase": TEST_PASSPHRASE,
                },
                follow_redirects=False,
            )
            assert approve.status_code == 302
            code = parse_qs(urlsplit(approve.headers["location"]).query)["code"][0]

            tok_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "http://127.0.0.1:9123/callback",
                    "client_id": dcr_id,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            tok_json = tok_resp.json()
            assert "access_token" in tok_json
            assert "refresh_token" not in tok_json

            # Attempting refresh_token grant on an auth-code-only DCR client is rejected
            refresh_denied = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": "anything",
                    "client_id": dcr_id,
                },
            )
            assert refresh_denied.status_code == 400
            assert refresh_denied.json()["error"] == "unauthorized_client"

            # 3. /oauth/revoke rate-limits repeated invalid client attempts -> 429
            for _ in range(10):
                bad_rev = await client.post(
                    "/oauth/revoke",
                    data={"token": "x", "client_id": TEST_CLIENT_ID, "client_secret": "wrong"},
                )
                assert bad_rev.status_code == 401
            rev_limited = await client.post(
                "/oauth/revoke",
                data={"token": "x", "client_id": TEST_CLIENT_ID, "client_secret": "wrong"},
            )
            assert rev_limited.status_code == 429

            # 4. Tight CORS preflight and metadata Origin headers
            preflight_ok = await client.options(
                "/mcp",
                headers={
                    "Origin": "http://localhost:6274",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization, Content-Type",
                },
            )
            assert preflight_ok.status_code == 204
            assert preflight_ok.headers.get("access-control-allow-origin") == "http://localhost:6274"
            assert "Mcp-Session-Id" in preflight_ok.headers.get("access-control-allow-headers", "")
            assert "Mcp-Session-Id" in preflight_ok.headers.get("access-control-expose-headers", "")

            preflight_bad = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert preflight_bad.status_code == 403
            assert "access-control-allow-origin" not in preflight_bad.headers

            meta_cors = await client.get(
                "/.well-known/oauth-authorization-server",
                headers={"Origin": "http://localhost:6274"},
            )
            assert meta_cors.status_code == 200
            assert meta_cors.headers.get("access-control-allow-origin") == "http://localhost:6274"
            assert "Origin" in meta_cors.headers.get("vary", "")


@pytest.mark.anyio
async def test_search_redos_validation_long_line_rg_flags_and_untracked_diff_budget(
    tmp_path: Path,
    default_permissions_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gemini_local_mcp.tools as tools_mod

    repo = tmp_path / "hardened_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")

    long_line = ("x" * 5000) + "target_token_after_4k\n"
    (repo / "src.py").write_text(
        "def foo():\n    return 'GET /oauth'\n\ndef bar():\n    return 'POST /oauth'\n",
        encoding="utf-8",
    )
    (repo / "minified.js").write_text("target_before_4k=1;\n" + long_line, encoding="utf-8")
    _git_run(repo, "add", "src.py")
    _git_run(repo, "commit", "-m", "initial")

    # Add several large untracked files totaling well over 200 KB
    for idx in range(5):
        (repo / f"untracked_{idx:02d}.txt").write_bytes((f"row {idx}: " + ("A" * 70) + "\n").encode("utf-8") * 1000)

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    # Verify rg never receives --pcre2 when called
    if shutil.which("rg"):
        seen_rg_cmds: list[list[str]] = []
        real_bounded = tools_mod._run_bounded_subprocess

        def _spy_bounded(cmd: list[str], **kwargs: Any) -> tuple[int, bytes, bytes, bool]:
            if cmd and "rg" in Path(cmd[0]).name.lower():
                seen_rg_cmds.append(list(cmd))
            return real_bounded(cmd, **kwargs)

        monkeypatch.setattr(tools_mod, "_run_bounded_subprocess", _spy_bounded)
        rg_alt = await _call_text(
            mcp,
            "search_codebase",
            {"pattern": r"(GET|POST)\s+/oauth", "is_regex": True, "case_sensitive": True},
        )
        assert "src.py" in rg_alt
        assert seen_rg_cmds and all("--pcre2" not in c for c in seen_rg_cmds)

    # Force Python fallback to test ReDoS filter, alternation allowance, and >4 KB line slicing
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "rg" else real_which(name))

    # Safe alternations succeed
    alt1 = await _call_text(mcp, "search_codebase", {"pattern": r"def foo|def bar", "is_regex": True})
    assert "def foo" in alt1 and "def bar" in alt1
    alt2 = await _call_text(mcp, "search_codebase", {"pattern": r"(GET|POST)\s+/oauth", "is_regex": True})
    assert "GET /oauth" in alt2

    # Catastrophic quantified alternation, nested quantifiers, and backreferences are rejected
    for evil_pat in (
        r"(a+)+",
        r"((a+))+",
        r"(a|aa)+",
        r"(foo|foobar){2,}",
        r"(foo)\1",
        r"(?P<x>foo)(?P=x)",
    ):
        with pytest.raises(ToolError, match="Backreferences|catastrophic"):
            await _call_text(mcp, "search_codebase", {"pattern": evil_pat, "is_regex": True})

    # >4 KB lines do not abort or crash Python fallback search
    long_hit = await _call_text(mcp, "search_codebase", {"pattern": r"target_before_4k", "is_regex": True})
    assert "minified.js:1:" in long_hit

    # git_diff(include_untracked=True) stops early before reading all untracked files past 200 KB
    diff_calls: list[str] = []
    real_builder = tools_mod._build_untracked_diff_section

    def _spy_builder(project_root: Path, rel_posix: str) -> str | None:
        diff_calls.append(rel_posix)
        return real_builder(project_root, rel_posix)

    monkeypatch.setattr(tools_mod, "_build_untracked_diff_section", _spy_builder)
    diff_out = await _call_text(mcp, "git_diff", {"include_untracked": True})
    assert "diff truncated at 200 KB" in diff_out
    assert len(diff_calls) < 5


def test_stdio_subprocess_handshake_and_stdout_purity(tmp_path: Path) -> None:
    repo = tmp_path / "stdio_e2e_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")
    (repo / "README.md").write_text("# Stdio Test\n", encoding="utf-8")
    _git_run(repo, "add", "README.md")
    _git_run(repo, "commit", "-m", "init")

    child_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("OAUTH_") and k not in ("OWNER_APPROVAL_PASSPHRASE", "PUBLIC_BASE_URL")
    }
    uv_exe = shutil.which("uv")
    if uv_exe:
        cmd = [
            uv_exe,
            "run",
            "--no-sync",
            "gemini-local-mcp",
            "--stdio",
            "--project-root",
            str(repo),
        ]
    else:
        cmd = [sys.executable, "-m", "gemini_local_mcp", "--stdio", "--project-root", str(repo)]

    proc = subprocess.Popen(
        cmd,
        cwd=str(Path(__file__).resolve().parent.parent),
        env=child_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    try:
        from concurrent.futures import ThreadPoolExecutor

        def _read_line_with_timeout(stream: Any, timeout: float = 15.0) -> str:
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(stream.readline)
                return fut.result(timeout=timeout)

        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "stdio-e2e", "version": "0.1"},
            },
        }
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.flush()

        init_line = _read_line_with_timeout(proc.stdout)
        init_msg = json.loads(init_line)
        assert init_msg["id"] == 1
        assert init_msg["result"]["serverInfo"]["name"] == "gemini-local-mcp"

        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n"
        )
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        proc.stdin.flush()

        tools_line = _read_line_with_timeout(proc.stdout)
        tools_msg = json.loads(tools_line)
        assert tools_msg["id"] == 2
        tool_names = {tool["name"] for tool in tools_msg["result"]["tools"]}
        assert tool_names == {
            "list_project_tree",
            "read_project_file",
            "search_codebase",
            "propose_or_edit_file",
            "delete_project_file",
            "git_status",
            "git_diff",
            "git_log",
            "get_project_context",
            "read_project_skill",
        }

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}}) + "\n")
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "resources/templates/list", "params": {}}) + "\n"
        )
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 5, "method": "prompts/list", "params": {}}) + "\n")
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "resources/read",
                    "params": {"uri": "repo://file/.env"},
                }
            )
            + "\n"
        )
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "propose_or_edit_file",
                        "arguments": {
                            "path": "stdio_created.txt",
                            "old_text": "",
                            "new_text": "hello stdio\n",
                            "dry_run": False,
                        },
                    },
                }
            )
            + "\n"
        )
        proc.stdin.flush()

        responses_by_id: dict[int, dict[str, Any]] = {}
        for _ in range(5):
            raw_line = _read_line_with_timeout(proc.stdout)
            parsed_msg = json.loads(raw_line)
            responses_by_id[int(parsed_msg["id"])] = parsed_msg

        res_uris = {r["uri"] for r in responses_by_id[3]["result"]["resources"]}
        assert {"repo://context", "repo://git/status"} <= res_uris

        tmpl_uris = {t["uriTemplate"] for t in responses_by_id[4]["result"]["resourceTemplates"]}
        assert "repo://file/{+path}" in tmpl_uris

        prompt_names = {p["name"] for p in responses_by_id[5]["result"]["prompts"]}
        assert {"orient_repo", "review_changes"} <= prompt_names

        # Denied resource read returns JSON-RPC error
        assert "error" in responses_by_id[6]

        # --stdio mode runs unconstrained (mcp:local), so writes succeed
        assert "APPLIED:" in responses_by_id[7]["result"]["content"][0]["text"]
        assert (repo / "stdio_created.txt").read_text(encoding="utf-8") == "hello stdio\n"

        proc.stdin.close()
        trailing_stdout = proc.stdout.read()
        assert trailing_stdout.strip() == ""
        proc.wait(timeout=10)
        assert proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()


@pytest.mark.anyio
async def test_granular_oauth_scopes_and_read_only_enforcement(server_config: ServerConfig) -> None:
    store = TokenStore(server_config.token_store_path)
    app = create_app(server_config, token_store=store)
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/project"

    async with _run_lifespan(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=TEST_PUBLIC_URL) as client:
            # 1. Discovery metadata advertises both mcp:local and mcp:read
            as_meta = await client.get("/.well-known/oauth-authorization-server")
            assert as_meta.status_code == 200
            assert as_meta.json()["scopes_supported"] == ["mcp:local", "mcp:read"]

            for pr_path in (
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
            ):
                pr_meta = await client.get(pr_path)
                assert pr_meta.status_code == 200
                assert pr_meta.json()["scopes_supported"] == ["mcp:local", "mcp:read"]

            # 2. Unknown scope rejected fail-closed
            bad_scope = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:admin",
                },
            )
            assert bad_scope.status_code == 400
            assert bad_scope.json()["error"] == "invalid_scope"

            # 3. Request mcp:local, owner downgrades to mcp:read on consent
            auth_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:local",
                },
            )
            assert auth_get.status_code == 200
            assert "granted_scope" in auth_get.text
            nonce = _extract_csrf_nonce(auth_get.text)

            approve = await client.post(
                "/oauth/authorize",
                data={
                    "csrf_nonce": nonce,
                    "decision": "approve",
                    "granted_scope": "mcp:read",
                    "passphrase": TEST_PASSPHRASE,
                },
                follow_redirects=False,
            )
            assert approve.status_code == 302
            code = parse_qs(urlsplit(approve.headers["location"]).query)["code"][0]

            tok_resp = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                    "code_verifier": verifier,
                },
            )
            assert tok_resp.status_code == 200
            tok_json = tok_resp.json()
            assert tok_json["scope"] == "mcp:read"
            read_access = tok_json["access_token"]
            read_refresh = tok_json["refresh_token"]

            # Escalation via POST granted_scope when requesting mcp:read fails closed
            ro_get = await client.get(
                "/oauth/authorize",
                params={
                    "client_id": TEST_CLIENT_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:read",
                },
            )
            assert ro_get.status_code == 200
            ro_nonce = _extract_csrf_nonce(ro_get.text)
            ro_escalate = await client.post(
                "/oauth/authorize",
                data={
                    "csrf_nonce": ro_nonce,
                    "decision": "approve",
                    "granted_scope": "mcp:local",
                    "passphrase": TEST_PASSPHRASE,
                },
            )
            assert ro_escalate.status_code == 400
            assert ro_escalate.json()["error"] == "invalid_scope"

            # Escalation on refresh_token (mcp:read -> mcp:local) is rejected with invalid_scope
            esc_refresh = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": read_refresh,
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                    "scope": "mcp:local",
                },
            )
            assert esc_refresh.status_code == 400
            assert esc_refresh.json()["error"] == "invalid_scope"

            # Full mcp:local token can narrow to mcp:read on refresh
            _, full_refresh, _ = store.issue_initial_tokens(
                client_id=TEST_CLIENT_ID,
                scopes=["mcp:local"],
                resource=server_config.resource_url,
            )
            assert full_refresh is not None
            narrowed = await client.post(
                "/oauth/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": full_refresh,
                    "client_id": TEST_CLIENT_ID,
                    "client_secret": TEST_CLIENT_SECRET,
                    "scope": "mcp:read",
                },
            )
            assert narrowed.status_code == 200
            assert narrowed.json()["scope"] == "mcp:read"

            # Read-only Bearer token allows read tools & resources, blocks both dry_run=True and False writes/deletes
            mcp_headers = {
                "Authorization": f"Bearer {read_access}",
                "Accept": "application/json, text/event-stream",
            }
            read_call = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "read_project_file", "arguments": {"path": "README.md"}},
                },
            )
            assert read_call.status_code == 200
            assert "# Target Repo" in read_call.text

            res_call = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "resources/read",
                    "params": {"uri": "repo://file/README.md"},
                },
            )
            assert res_call.status_code == 200
            assert "# Target Repo" in res_call.text

            for req_id, tool_name, args in (
                (12, "propose_or_edit_file", {"path": "README.md", "old_text": "Line 2", "new_text": "X", "dry_run": True}),
                (13, "propose_or_edit_file", {"path": "new.txt", "old_text": "", "new_text": "X", "dry_run": False}),
                (14, "delete_project_file", {"path": "README.md", "dry_run": True}),
                (15, "delete_project_file", {"path": "README.md", "dry_run": False}),
            ):
                blocked = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": args},
                    },
                )
                assert blocked.status_code == 200
                assert "requires 'mcp:local' scope" in blocked.text

            assert not (server_config.allowed_project_root / "new.txt").exists()
            assert (server_config.allowed_project_root / "README.md").exists()

    # Legacy token record missing "scopes" key defaults to ["mcp:local"]
    raw_tokens = json.loads(server_config.token_store_path.read_text(encoding="utf-8"))
    read_access_hash = hashlib.sha256(read_access.encode("utf-8")).hexdigest()
    assert read_access_hash in raw_tokens["access_tokens"]
    del raw_tokens["access_tokens"][read_access_hash]["scopes"]
    server_config.token_store_path.write_text(json.dumps(raw_tokens), encoding="utf-8")
    # Force reload via fresh TokenStore
    reloaded = TokenStore(server_config.token_store_path)
    verified = reloaded.verify_access_token(read_access)
    assert verified is not None and verified.scopes == ["mcp:local"]


@pytest.mark.anyio
async def test_tool_schemas_resources_prompts_and_sandbox(
    tmp_path: Path, default_permissions_file: Path
) -> None:
    repo = tmp_path / "proto_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")
    (repo / "GEMINI.md").write_text("# Conventions\nUse typed schemas.\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET=blocked\n", encoding="utf-8")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "api.json").write_text('{"k":"blocked"}\n', encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    _git_run(repo, "add", "GEMINI.md", "src/app.py")
    _git_run(repo, "commit", "-m", "initial")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)

    from mcp.server.lowlevel.helper_types import ReadResourceContents
    from mcp.server.mcpserver.exceptions import ResourceError
    from mcp.types import GetPromptResult

    tools = await mcp.list_tools()
    assert len(tools) == 10
    tools_by_name = {t.name: t for t in tools}

    read_schema = tools_by_name["read_project_file"].input_schema
    assert read_schema["properties"]["start_line"]["minimum"] == 1
    assert read_schema["properties"]["max_lines"]["minimum"] == 1
    assert read_schema["properties"]["max_lines"]["maximum"] == 1000
    assert read_schema["properties"]["path"]["description"]

    edit_schema = tools_by_name["propose_or_edit_file"].input_schema
    assert "$defs" in edit_schema and "EditHunk" in edit_schema["$defs"]
    hunk_props = edit_schema["$defs"]["EditHunk"]["properties"]
    assert {"old_text", "new_text"} <= set(hunk_props.keys())

    search_schema = tools_by_name["search_codebase"].input_schema
    assert search_schema["properties"]["context_lines"]["minimum"] == 0
    assert search_schema["properties"]["context_lines"]["maximum"] == 5
    assert search_schema["properties"]["offset"]["minimum"] == 0

    resources = await mcp.list_resources()
    assert {str(r.uri) for r in resources} == {"repo://context", "repo://git/status"}
    templates = await mcp.list_resource_templates()
    assert {t.uri_template for t in templates} == {"repo://file/{+path}"}

    ctx_contents = list(await mcp.read_resource("repo://context"))
    assert isinstance(ctx_contents[0], ReadResourceContents)
    assert "Use typed schemas." in str(ctx_contents[0].content)
    status_contents = list(await mcp.read_resource("repo://git/status"))
    assert isinstance(status_contents[0], ReadResourceContents)
    assert "Branch:" in str(status_contents[0].content)
    assert "secrets/api.json" not in str(status_contents[0].content)
    file_contents = list(await mcp.read_resource("repo://file/src/app.py"))
    assert isinstance(file_contents[0], ReadResourceContents)
    assert "print('hi')" in str(file_contents[0].content)

    for denied_uri in (
        "repo://file/.env",
        "repo://file/secrets/api.json",
    ):
        with pytest.raises(SandboxError) as exc_info:
            await mcp.read_resource(denied_uri)
        assert not isinstance(exc_info.value, UnexpectedResourceError)

    with pytest.raises(ResourceError) as exc_info:
        await mcp.read_resource("repo://file/../outside.txt")
    assert not isinstance(exc_info.value, UnexpectedResourceError)

    prompts = await mcp.list_prompts()
    assert {p.name for p in prompts} == {"orient_repo", "review_changes"}
    orient = await mcp.get_prompt("orient_repo")
    assert isinstance(orient, GetPromptResult)
    assert "get_project_context" in str(orient.messages[0].content)
    review = await mcp.get_prompt("review_changes", {"focus": "auth"})
    assert isinstance(review, GetPromptResult)
    assert "Focus specifically on: auth" in str(review.messages[0].content)


@pytest.mark.anyio
async def test_live_socket_streamable_http_client_e2e(server_config: ServerConfig) -> None:
    import importlib.metadata
    import socket

    import httpx2
    import uvicorn
    from mcp import ClientSession
    from mcp.client.oauth import BearerAuth
    from mcp.client.streamable_http import streamable_http_client

    mcp_version_parts = tuple(int(part) for part in importlib.metadata.version("mcp").split(".")[:2])
    assert mcp_version_parts >= (2, 4)

    store = TokenStore(server_config.token_store_path)
    access_tok, _, _ = store.issue_initial_tokens(
        client_id=TEST_CLIENT_ID,
        scopes=["mcp:local"],
        resource=server_config.resource_url,
    )
    app = create_app(server_config, token_store=store)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = int(sock.getsockname()[1])

    uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(uv_config)
    serve_task = asyncio.create_task(server.serve(sockets=[sock]))

    try:
        deadline = time.monotonic() + 5.0
        while not server.started:
            if serve_task.done():
                await serve_task
                pytest.fail("uvicorn server exited before starting")
            assert time.monotonic() < deadline, "Timed out waiting for uvicorn startup"
            await asyncio.sleep(0.02)

        async with httpx2.AsyncClient(
            auth=BearerAuth(access_tok, allow_insecure_http=True)
        ) as auth_http_client:
            async with streamable_http_client(
                f"http://127.0.0.1:{port}/mcp",
                http_client=auth_http_client,
                terminate_on_close=False,
            ) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init_res = await session.initialize()
                    assert init_res.server_info.name == "gemini-local-mcp"

                    tools_res = await session.list_tools()
                    assert len(tools_res.tools) == 10

                    resources_res = await session.list_resources()
                    assert {str(r.uri) for r in resources_res.resources} == {
                        "repo://context",
                        "repo://git/status",
                    }

                    prompts_res = await session.list_prompts()
                    assert {p.name for p in prompts_res.prompts} == {"orient_repo", "review_changes"}

                    read_res = await session.call_tool("read_project_file", {"path": "README.md"})
                    assert not read_res.is_error
                    assert "# Target Repo" in str(read_res.content[0])
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(serve_task, timeout=5.0)
        finally:
            sock.close()


@pytest.mark.anyio
async def test_concurrent_file_locks_with_gc_and_parallel_token_store(
    tmp_path: Path, default_permissions_file: Path
) -> None:
    import gc

    repo = tmp_path / "stress_repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    counter_file = repo / "counter.txt"
    counter_file.write_text("value=0\n", encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".stress_tokens.json",
        permissions_path=default_permissions_file,
    )
    registry = FileLockRegistry()

    def _lock_worker(_worker_idx: int) -> None:
        with registry.acquire(counter_file):
            current = int(counter_file.read_text(encoding="utf-8").strip().split("=")[1])
            time.sleep(0.002)
            gc.collect()
            counter_file.write_text(f"value={current + 1}\n", encoding="utf-8")
        gc.collect()

    await asyncio.gather(*(asyncio.to_thread(_lock_worker, i) for i in range(12)))
    assert counter_file.read_text(encoding="utf-8").strip() == "value=12"
    gc.collect()
    assert len(registry._locks) == 0

    # Parallel TokenStore refreshes, verifications, and revocations against .mcp_tokens.json
    store = TokenStore(cfg.token_store_path)
    initial_acc, refresh_tok, _ = store.issue_initial_tokens(
        client_id=TEST_CLIENT_ID,
        scopes=["mcp:local"],
        resource=cfg.resource_url,
    )
    assert refresh_tok is not None

    async def _refresh_worker(i: int) -> str | None:
        res = await store.refresh_access_token_async(
            refresh_token=refresh_tok,
            client_id=TEST_CLIENT_ID,
            requested_resource=cfg.resource_url,
        )
        assert res is not None
        acc = res[0]
        verified = await store.verify_access_token_async(acc)
        assert verified is not None
        if i % 3 == 0:
            await store.revoke_token_async(token=acc, client_id=TEST_CLIENT_ID)
            return None
        return acc

    results = await asyncio.gather(*(_refresh_worker(i) for i in range(12)))
    assert store.verify_access_token(initial_acc) is not None or len(results) == 12
    # Store JSON must remain valid and readable across concurrent os.replace calls
    persisted = json.loads(cfg.token_store_path.read_text(encoding="utf-8"))
    assert persisted["version"] == 1
    assert persisted["rev"] >= 13


@pytest.mark.anyio
async def test_version_sync_and_atomic_write_posix_mode_preservation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    default_permissions_file: Path,
) -> None:
    pyproject_data = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert PACKAGE_VERSION == pyproject_data["project"]["version"]

    with pytest.raises(SystemExit) as exc_info:
        server_mod.main(["--version"])
    assert exc_info.value.code == 0
    assert PACKAGE_VERSION in capsys.readouterr().out

    # Verify _atomic_write_bytes mode selection across secret vs repo-file modes
    recorded_modes: list[int] = []

    def _fake_fchmod(_fd: int, mode: int) -> None:
        recorded_modes.append(mode)

    monkeypatch.setattr(sandbox_mod.os, "fchmod", _fake_fchmod, raising=False)
    monkeypatch.setattr(sandbox_mod.os, "umask", lambda _new: 0o022, raising=False)

    secret_file = tmp_path / ".env"
    sandbox_mod._atomic_write_bytes(secret_file, b"SECRET=1\n")
    assert recorded_modes[-1] == 0o600

    new_repo_file = tmp_path / "new.py"
    sandbox_mod._atomic_write_bytes(new_repo_file, b"print('new')\n", mode=None, preserve_mode=True)
    assert recorded_modes[-1] == 0o644

    existing_repo_file = tmp_path / "run.sh"
    existing_repo_file.write_text("#!/bin/sh\necho old\n", encoding="utf-8")
    expected_existing_mode = stat.S_IMODE(existing_repo_file.stat().st_mode)
    sandbox_mod._atomic_write_bytes(existing_repo_file, b"#!/bin/sh\necho new\n", mode=None, preserve_mode=True)
    assert recorded_modes[-1] == expected_existing_mode

    if sys.platform != "win32":
        monkeypatch.undo()
        repo = tmp_path / "posix_repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        script = repo / "deploy.sh"
        script.write_text("#!/bin/sh\necho v1\n", encoding="utf-8")
        os.chmod(script, 0o755)
        fresh = repo / "notes.txt"

        cfg = ServerConfig(
            public_base_url=TEST_PUBLIC_URL,
            public_host="mcp-local.example.com",
            resource_url=f"{TEST_PUBLIC_URL}/mcp",
            mcp_port=8765,
            allowed_project_root=repo.resolve(),
            oauth_client_id=TEST_CLIENT_ID,
            oauth_client_secret=TEST_CLIENT_SECRET,
            owner_approval_passphrase=TEST_PASSPHRASE,
            token_store_path=tmp_path / ".posix_tokens.json",
            permissions_path=default_permissions_file,
        )
        mcp, _, _ = create_server(cfg)
        with _unit_test_auth_context():
            await mcp.call_tool(
                "propose_or_edit_file",
                {
                    "path": "deploy.sh",
                    "old_text": "echo v1",
                    "new_text": "echo v2",
                    "dry_run": False,
                },
            )
            assert stat.S_IMODE(script.stat().st_mode) == 0o755

            await mcp.call_tool(
                "propose_or_edit_file",
                {
                    "path": "notes.txt",
                    "old_text": "",
                    "new_text": "hello\n",
                    "dry_run": False,
                },
            )
            assert stat.S_IMODE(fresh.stat().st_mode) != 0o600 or (sandbox_mod._current_umask() & 0o077) == 0o077


@pytest.mark.anyio
@pytest.mark.parametrize("backend_mode", ["default", "python_only"])
@pytest.mark.parametrize("bad_glob", ["!*.py", " !*.py", "-g", "--hidden"])
async def test_search_rejects_negation_and_flag_globs_both_backends(
    backend_mode: str,
    bad_glob: str,
    monkeypatch: pytest.MonkeyPatch,
    server_config: ServerConfig,
    target_repo: Path,
) -> None:
    if backend_mode == "python_only":
        real_which = shutil.which
        monkeypatch.setattr(
            tools_mod.shutil,
            "which",
            lambda name: None if name == "rg" else real_which(name),
        )
    mcp, _, _ = create_server(server_config)
    with pytest.raises((ToolError, ValueError), match="Invalid include_glob pattern"):
        await mcp.call_tool(
            "search_codebase",
            {"pattern": "alpha", "include_glob": bad_glob},
        )


@pytest.mark.anyio
async def test_search_rg_passes_no_pcre2_no_config_and_equals_glob(
    monkeypatch: pytest.MonkeyPatch,
    server_config: ServerConfig,
    target_repo: Path,
) -> None:
    captured_cmds: list[list[str]] = []
    real_bounded = tools_mod._run_bounded_subprocess

    def _fake_bounded(cmd: list[str], **kw: Any) -> tuple[int, bytes, bytes, bool]:
        if cmd and cmd[0] == "rg":
            captured_cmds.append(list(cmd))
            return 1, b"", b"", False
        return real_bounded(cmd, **kw)

    _git_run(target_repo, "init")
    real_which = shutil.which
    monkeypatch.setattr(tools_mod.shutil, "which", lambda name: "rg" if name == "rg" else real_which(name))
    monkeypatch.setattr(tools_mod, "_run_bounded_subprocess", _fake_bounded)

    mcp, _, _ = create_server(server_config)
    await mcp.call_tool("search_codebase", {"pattern": "hello", "include_glob": "*.py"})
    assert captured_cmds
    rg_cmd = captured_cmds[0]
    assert "--no-config" in rg_cmd
    assert "--no-pcre2" in rg_cmd
    assert "--glob=*.py" in rg_cmd


def test_git_unquote_and_extract_diff_section_paths() -> None:
    q = chr(34)
    bs = chr(92)
    assert _unquote_git_path(f"{q}secrets/foo{bs}{q}bar.pem{q}") == 'secrets/foo"bar.pem'
    assert _unquote_git_path(f"{q}a{bs}{bs}{bs}{q}b{q}") == 'a/"b'
    assert _unquote_git_path(f"{q}dir{bs}tfile.txt{q}") == "dir\tfile.txt"
    assert _unquote_git_path(f"{q}caf{bs}303{bs}251.py{q}") == "café.py"

    assert _extract_diff_section_paths(
        "diff --git a/secrets/my key.pem b/secrets/my key.pem\nnew file mode 100644\n"
    ) == ["secrets/my key.pem"]
    assert _extract_diff_section_paths(
        "diff --git a/foo b/key.pem b/foo b/key.pem\nnew file mode 100644\n"
    ) == ["foo b/key.pem"]
    assert _extract_diff_section_paths(
        f"diff --git {q}a/secrets/foo{bs}{q}bar.pem{q} {q}b/secrets/foo{bs}{q}bar.pem{q}\nnew file mode 100644\n"
    ) == ['secrets/foo"bar.pem', 'secrets/foo"bar.pem']
    assert _extract_diff_section_paths(
        f"diff --git unparseable-header\nBinary files {q}a/secrets/foo{bs}{q}bar.pem{q} and {q}b/secrets/foo{bs}{q}bar.pem{q} differ\n"
    ) == ['secrets/foo"bar.pem', 'secrets/foo"bar.pem']


@pytest.mark.anyio
async def test_git_diff_redacts_spaced_denied_path_and_fails_closed_on_unparseable_header(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    default_permissions_file: Path,
) -> None:
    repo = tmp_path / "diff_redact_repo"
    repo.mkdir()
    _git_run(repo, "init")
    _git_run(repo, "config", "user.email", "dev@example.com")
    _git_run(repo, "config", "user.name", "Dev User")
    (repo / "secrets").mkdir()
    spaced = repo / "secrets" / "my key.pem"
    spaced.write_text("secret-v1\n", encoding="utf-8")
    _git_run(repo, "add", "secrets/my key.pem")
    _git_run(repo, "commit", "-m", "init")
    spaced.write_text("secret-v2\n", encoding="utf-8")

    cfg = ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".diff_redact_tokens.json",
        permissions_path=default_permissions_file,
    )
    mcp, _, _ = create_server(cfg)
    diff_out = await _call_text(mcp, "git_diff", {"include_untracked": False})
    assert "secret-v2" not in diff_out
    assert diff_out == "(no viewable differences; protected paths omitted)"

    # Simulate an unparseable diff header -> must fail closed and omit the section
    monkeypatch.setattr(
        tools_mod,
        "_run_git",
        lambda *_args, **_kw: subprocess.CompletedProcess(
            ["git", "diff"],
            0,
            stdout="diff --git garbage-header-without-paths\n+LEAKED_SECRET\n",
            stderr="",
        ),
    )
    fail_closed_out = await _call_text(mcp, "git_diff", {"include_untracked": False})
    assert "LEAKED_SECRET" not in fail_closed_out
    assert fail_closed_out == "(no viewable differences; protected paths omitted)"


def test_token_store_lru_eviction_preserves_active_refresh_token_and_dcr_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gemini_local_mcp.auth import _sha256_hex

    store_path = tmp_path / ".lru_tokens.json"
    clock = [1_800_000_000]
    monkeypatch.setattr("gemini_local_mcp.auth.time.time", lambda: float(clock[0]))

    store = TokenStore(store_path)
    refresh_tokens: list[str] = []
    for idx in range(5):
        clock[0] += 10
        store.persist_approved_client(
            {
                "client_id": f"dcr-{idx}",
                "client_name": f"Client {idx}",
                "redirect_uris": ["http://127.0.0.1:9999/cb"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "created_at": clock[0],
            }
        )
        _, rt, _ = store.issue_initial_tokens(
            client_id=f"dcr-{idx}",
            scopes=["mcp:local"],
            resource=f"{TEST_PUBLIC_URL}/mcp",
        )
        assert rt is not None
        refresh_tokens.append(rt)

    # Refresh the oldest token (dcr-0) so its last_used_at is newest
    clock[0] += 100
    refreshed = store.refresh_access_token(
        refresh_token=refresh_tokens[0],
        client_id="dcr-0",
        requested_resource=f"{TEST_PUBLIC_URL}/mcp",
    )
    assert refreshed is not None
    t0_last_used = clock[0]

    # Issue a 6th refresh token -> idle dcr-1 must be evicted, active dcr-0 kept
    clock[0] += 10
    store.issue_initial_tokens(
        client_id="dcr-5",
        scopes=["mcp:local"],
        resource=f"{TEST_PUBLIC_URL}/mcp",
    )
    raw = json.loads(store_path.read_text(encoding="utf-8"))
    assert len(raw["refresh_tokens"]) == 5
    assert _sha256_hex(refresh_tokens[0]) in raw["refresh_tokens"]
    assert _sha256_hex(refresh_tokens[1]) not in raw["refresh_tokens"]
    assert raw["registered_clients"]["dcr-0"]["last_used_at"] == t0_last_used


@pytest.mark.anyio
async def test_propose_or_edit_file_skips_write_on_noop(
    server_config: ServerConfig, target_repo: Path
) -> None:
    target = target_repo / "noop.txt"
    target.write_text("unchanged line\n", encoding="utf-8")
    old_ts = time.time() - 10.0
    os.utime(target, (old_ts, old_ts))
    before_mtime_ns = target.stat().st_mtime_ns

    mcp, _, _ = create_server(server_config)
    with _unit_test_auth_context():
        result = await _call_text(
            mcp,
            "propose_or_edit_file",
            {
                "path": "noop.txt",
                "old_text": "unchanged line",
                "new_text": "unchanged line",
                "dry_run": False,
            },
        )
    assert result.startswith("APPLIED:\n(no changes)")
    assert target.stat().st_mtime_ns == before_mtime_ns


@pytest.mark.anyio
async def test_stricter_host_origin_duplicate_headers_forwarded_host_and_cors_method(
    server_config: ServerConfig,
) -> None:
    from collections.abc import MutableMapping

    app = create_app(server_config)

    async def _raw_asgi_request(
        method: str,
        path: str,
        headers: list[tuple[bytes, bytes]],
    ) -> tuple[int, dict[str, str]]:
        sent = False
        status_code = 0
        resp_headers: dict[str, str] = {}

        async def receive() -> MutableMapping[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: MutableMapping[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                for k, v in message.get("headers", []):
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": headers,
            "client": ("127.0.0.1", 55000),
            "server": ("127.0.0.1", 8765),
        }
        await app(scope, receive, send)
        return status_code, resp_headers

    async with _run_lifespan(app):
        # 1. Duplicate Host headers -> 421
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [(b"host", b"mcp-local.example.com"), (b"host", b"evil.example.com")],
        )
        assert st == 421

        # 2. Untrusted X-Forwarded-Host -> 421; allowlisted X-Forwarded-Host -> 200
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [(b"host", b"127.0.0.1:8765"), (b"x-forwarded-host", b"evil.example.com")],
        )
        assert st == 421
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [
                (b"host", b"127.0.0.1:8765"),
                (b"x-forwarded-host", b"mcp-local.example.com, evil.example.com"),
            ],
        )
        assert st == 421
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [
                (b"host", b"127.0.0.1:8765"),
                (b"x-forwarded-host", b"upstream-proxy.internal, mcp-local.example.com"),
            ],
        )
        assert st == 200
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [(b"host", b"127.0.0.1:8765"), (b"x-forwarded-host", b"mcp-local.example.com")],
        )
        assert st == 200

        # 3. Duplicate Origin headers, Origin: null, and Origin with path/userinfo -> 403
        st, _ = await _raw_asgi_request(
            "GET",
            "/health",
            [
                (b"host", b"mcp-local.example.com"),
                (b"origin", b"http://localhost:6274"),
                (b"origin", b"https://evil.example"),
            ],
        )
        assert st == 403
        for bad_origin in (
            b"null",
            b"http://localhost:6274/path",
            b"http://user:pass@localhost:6274",
        ):
            st, _ = await _raw_asgi_request(
                "GET",
                "/health",
                [(b"host", b"mcp-local.example.com"), (b"origin", bad_origin)],
            )
            assert st == 403

        # 4. IPv6 loopback Host and Origin are accepted
        st, hdrs = await _raw_asgi_request(
            "GET",
            "/health",
            [(b"host", b"[::1]:8765"), (b"origin", b"http://[::1]:6274")],
        )
        assert st == 200
        assert hdrs.get("access-control-allow-origin") == "http://[::1]:6274"

        # 5. Disallowed CORS preflight Access-Control-Request-Method -> 405
        for bad_method in (b"TRACE", b"PUT"):
            st, hdrs = await _raw_asgi_request(
                "OPTIONS",
                "/mcp",
                [
                    (b"host", b"mcp-local.example.com"),
                    (b"origin", b"http://localhost:6274"),
                    (b"access-control-request-method", bad_method),
                ],
            )
            assert st == 405
            assert "access-control-allow-origin" not in hdrs


@pytest.mark.anyio
async def test_mcp_client_oauth_app_dcr_file_store_and_rfc9207_e2e(
    server_config: ServerConfig,
    tmp_path: Path,
) -> None:
    import secrets

    import httpx2
    from mcp import ClientSession
    from mcp.client.oauth import FileOAuthStore, OAuthApp
    from mcp.client.streamable_http import streamable_http_client

    app = create_app(server_config)
    store_dir = tmp_path / "client_oauth_store"
    store_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    oauth_store = FileOAuthStore(
        store_dir,
        encryption_key=secrets.token_hex(32),
    )

    def _http_factory() -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app))

    seen_iss: list[str] = []
    denied_checked = False

    async def _approve_handler(user_auth: Any, challenge: Any) -> None:
        nonlocal denied_checked
        if not denied_checked:
            denied_checked = True
            deny_req = await user_auth.start_authorization(challenge, session_id="test-session-deny")
            async with _http_factory() as browser_client:
                deny_get = await browser_client.get(deny_req.url)
                assert deny_get.status_code == 200
                deny_nonce = _extract_csrf_nonce(deny_get.text)
                deny_post = await browser_client.post(
                    f"{TEST_PUBLIC_URL}/oauth/authorize",
                    data={
                        "csrf_nonce": deny_nonce,
                        "decision": "deny",
                    },
                    follow_redirects=False,
                )
                assert deny_post.status_code == 302
                deny_query = parse_qs(urlsplit(deny_post.headers["location"]).query)
                assert deny_query.get("error") == ["access_denied"]
                assert deny_query.get("iss") == [TEST_PUBLIC_URL]

        session_id = "test-session-1"
        auth_req = await user_auth.start_authorization(challenge, session_id=session_id)
        async with _http_factory() as browser_client:
            get_resp = await browser_client.get(auth_req.url)
            assert get_resp.status_code == 200
            nonce = _extract_csrf_nonce(get_resp.text)
            post_resp = await browser_client.post(
                f"{TEST_PUBLIC_URL}/oauth/authorize",
                data={
                    "csrf_nonce": nonce,
                    "decision": "approve",
                    "passphrase": TEST_PASSPHRASE,
                },
                follow_redirects=False,
            )
            assert post_resp.status_code == 302
            callback_url = post_resp.headers["location"]
            seen_iss.extend(parse_qs(urlsplit(callback_url).query).get("iss", []))
        await oauth_app.finish_authorization(callback_url, user_id="owner", session_id=session_id)

    oauth_app = OAuthApp(
        "gemini-local-mcp-test-client",
        store=oauth_store,
        redirect_uri="http://127.0.0.1:9911/{issuer_hash}/callback",
        authorization_handler=_approve_handler,
        http_client_factory=_http_factory,
    )
    user_auth = oauth_app.auth(f"{TEST_PUBLIC_URL}/mcp", user_id="owner")

    async with _run_lifespan(app):
        # Verify discovery advertises RFC 9207 issuer parameter support
        async with _http_factory() as meta_client:
            meta = await meta_client.get(f"{TEST_PUBLIC_URL}/.well-known/oauth-authorization-server")
            assert meta.status_code == 200
            assert meta.json()["authorization_response_iss_parameter_supported"] is True

        # Drive full DCR + PKCE S256 + RFC 9207 iss + encrypted FileOAuthStore via mcp.client.oauth
        await user_auth.authorize()
        assert denied_checked is True
        assert seen_iss == [TEST_PUBLIC_URL]
        assert (store_dir / "oauth.sqlite3").is_file()

        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            auth=user_auth,
        ) as authed_http:
            async with streamable_http_client(
                f"{TEST_PUBLIC_URL}/mcp",
                http_client=authed_http,
                terminate_on_close=False,
            ) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init_res = await session.initialize()
                    assert init_res.server_info.name == "gemini-local-mcp"
                    read_res = await session.call_tool("read_project_file", {"path": "README.md"})
                    assert not read_res.is_error
                    assert "# Target Repo" in str(read_res.content[0])
