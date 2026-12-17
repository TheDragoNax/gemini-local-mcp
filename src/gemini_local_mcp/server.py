from __future__ import annotations

import argparse
import logging
import secrets
import shutil
import sys
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version
from pathlib import Path

import uvicorn
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.types import ASGIApp, Receive, Scope, Send

from .audit import AuditLogger, _restrict_file_permissions, audit_log, set_active_audit_logger
from .auth import (
    HostSecurityASGIWrapper,
    LocalTokenVerifier,
    OAuthFlowState,
    TokenStore,
    register_oauth_routes,
)
from .config import (
    DOTENV_LINE_RE,
    MAX_FILE_BYTES,
    MAX_GIT_COMMITS,
    MAX_READ_BYTES,
    MAX_SEARCH_MATCHES,
    MAX_SLICEABLE_FILE_BYTES,
    MAX_TREE_ENTRIES,
    PLACEHOLDER_PUBLIC_URLS,
    READ_ONLY_SCOPE,
    SERVER_REPO_ROOT,
    SUPPORTED_SCOPE,
    SUPPORTED_SCOPES,
    FileLockRegistry,
    ServerConfig,
    ServerRuntime,
    load_config_from_env,
    load_stdio_config_from_env,
    parse_dotenv_file,
)
from .sandbox import (
    PermissionsManager,
    PermissionsPolicy,
    SandboxError,
    ScopeDeniedError,
    _atomic_write_bytes,
    _is_reparse_or_symlink,
    _resolve_safe_path,
    has_hidden_or_agent_segment,
    load_permissions_deny,
)
from .tools import EditHunk, register_tools

try:
    PACKAGE_VERSION = _package_version("gemini-local-mcp")
except PackageNotFoundError:
    PACKAGE_VERSION = "0.1.0"


def _configure_mcp_logging() -> None:
    """Silence verbose stateless transport session-teardown INFO logs ('Terminating session: None')."""
    for logger_name in ("mcp.server.streamable_http", "mcp.server.streamable_http_manager"):
        logging.getLogger(logger_name).setLevel(logging.WARNING)

# Concise scope & safety constraints only (avoid relisting tool names or prescriptive chains).
SERVER_INSTRUCTIONS = (
    "Sandboxed access to a single local Git repository using repository-relative POSIX paths. "
    "Protected secrets, hidden dot-paths, symlinks, and shell execution are blocked by server policy. "
    "File write and delete operations default to preview mode (dry_run=True) unless dry_run=False is specified."
)


class _AuditLifecycleWrapper:
    """Close owned audit log handlers cleanly when ASGI lifespan exits."""

    def __init__(self, app: ASGIApp, audit: AuditLogger) -> None:
        self.app = app
        self.audit = audit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.app(scope, receive, send)
        finally:
            if scope["type"] == "lifespan":
                self.audit.close()


def _create_server_with_runtime(
    config: ServerConfig,
    *,
    token_store: TokenStore | None = None,
    flow_state: OAuthFlowState | None = None,
    audit_logger: AuditLogger | None = None,
) -> tuple[MCPServer, TokenStore | None, OAuthFlowState | None, ServerRuntime]:
    permissions = PermissionsManager(config.permissions_path)
    audit = audit_logger or AuditLogger(config.audit_log_path, transport_mode=config.transport_mode)
    set_active_audit_logger(audit)

    store: TokenStore | None = None
    state: OAuthFlowState | None = None
    auth_settings: AuthSettings | None = None
    verifier: LocalTokenVerifier | None = None

    if config.transport_mode != "stdio":
        store = token_store or TokenStore(config.token_store_path)
        state = flow_state or OAuthFlowState()
        verifier = LocalTokenVerifier(store, audit=audit)
        auth_settings = AuthSettings(
            issuer_url=AnyHttpUrl(config.public_base_url),
            resource_server_url=AnyHttpUrl(config.resource_url),
            # Both mcp:local and mcp:read are accepted on /mcp; write tools enforce mcp:local.
            required_scopes=None,
            validate_token_resource=True,
        )

    mcp = MCPServer(
        name="gemini-local-mcp",
        title="Gemini Local MCP",
        version=PACKAGE_VERSION,
        description="Single-user OAuth 2.1 + sandboxed Streamable HTTP & stdio MCP server for a local Git repository.",
        instructions=SERVER_INSTRUCTIONS,
        auth=auth_settings,
        token_verifier=verifier,
    )

    runtime = ServerRuntime(
        config=config,
        permissions=permissions,
        audit=audit,
        file_locks=FileLockRegistry(),
        token_store=store,
        flow_state=state,
    )

    if config.transport_mode != "stdio" and store is not None and state is not None:
        register_oauth_routes(mcp, config, store, state, audit=audit)

    register_tools(mcp, runtime)
    return mcp, store, state, runtime


def create_server(
    config: ServerConfig,
    *,
    token_store: TokenStore | None = None,
    flow_state: OAuthFlowState | None = None,
    audit_logger: AuditLogger | None = None,
) -> tuple[MCPServer, TokenStore, OAuthFlowState]:
    """Create and configure MCPServer with OAuth 2.1 routes (HTTP mode) and 10 sandboxed tools."""
    mcp, store, state, _ = _create_server_with_runtime(
        config,
        token_store=token_store,
        flow_state=flow_state,
        audit_logger=audit_logger,
    )
    assert store is not None and state is not None
    return mcp, store, state


def create_app(
    config: ServerConfig,
    *,
    token_store: TokenStore | None = None,
    flow_state: OAuthFlowState | None = None,
    audit_logger: AuditLogger | None = None,
) -> ASGIApp:
    """Build the stateless Streamable HTTP ASGI application with DNS rebinding protection."""
    _configure_mcp_logging()
    mcp, _, _, runtime = _create_server_with_runtime(
        config,
        token_store=token_store,
        flow_state=flow_state,
        audit_logger=audit_logger,
    )
    normalized_public_origin = f"https://{config.public_host}"
    allowed_origins = [config.public_base_url]
    if normalized_public_origin not in allowed_origins:
        allowed_origins.append(normalized_public_origin)
    allowed_origins.extend(
        [
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://127.0.0.1",
            "http://localhost",
        ]
    )
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            config.public_host,
            "127.0.0.1:*",
            "localhost:*",
            "127.0.0.1",
            "localhost",
        ],
        allowed_origins=allowed_origins,
    )
    starlette_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=transport_security,
        host="127.0.0.1",
    )
    starlette_app.router.routes[:] = [
        r
        for r in starlette_app.router.routes
        if getattr(r, "path", None) != "/.well-known/oauth-protected-resource/mcp"
    ]
    starlette_app.router.routes.extend(
        create_protected_resource_routes(
            resource_url=AnyHttpUrl(config.resource_url),
            authorization_servers=[AnyHttpUrl(config.public_base_url)],
            scopes_supported=list(SUPPORTED_SCOPES),
        )
    )
    secured_app = HostSecurityASGIWrapper(starlette_app, transport_security)
    return _AuditLifecycleWrapper(secured_app, runtime.audit)


def init_env_file(server_root: Path = SERVER_REPO_ROOT) -> dict[str, int]:
    """Initialize or fill missing/short OAuth secrets in .env without ever exposing secret values."""
    env_path = server_root.resolve() / ".env"
    existing_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
    parsed = parse_dotenv_file(env_path)

    generators = {
        "OAUTH_CLIENT_ID": lambda: f"gemini-{secrets.token_hex(8)}",
        "OAUTH_CLIENT_SECRET": lambda: secrets.token_urlsafe(32),
        "OWNER_APPROVAL_PASSPHRASE": lambda: secrets.token_urlsafe(18),
    }

    updates: dict[str, str] = {}
    lengths: dict[str, int] = {}
    for key, gen in generators.items():
        current = parsed.get(key, "").strip()
        if len(current) < 12:
            val = gen()
            updates[key] = val
            lengths[key] = len(val)
        else:
            lengths[key] = len(current)

    if not existing_lines:
        new_lines = [
            "PUBLIC_BASE_URL=https://your-machine.your-tailnet.ts.net",
            "MCP_PORT=8765",
            "FUNNEL_PORT=443",
            "ALLOWED_PROJECT_ROOT=/path/to/your-target-git-repo",
            f"OAUTH_CLIENT_ID={updates.get('OAUTH_CLIENT_ID', parsed.get('OAUTH_CLIENT_ID', ''))}",
            f"OAUTH_CLIENT_SECRET={updates.get('OAUTH_CLIENT_SECRET', parsed.get('OAUTH_CLIENT_SECRET', ''))}",
            f"OWNER_APPROVAL_PASSPHRASE={updates.get('OWNER_APPROVAL_PASSPHRASE', parsed.get('OWNER_APPROVAL_PASSPHRASE', ''))}",
        ]
    else:
        seen_keys: set[str] = set()
        new_lines = []
        for raw_line in existing_lines:
            match = DOTENV_LINE_RE.match(raw_line)
            if match and match.group(1) in updates:
                k = match.group(1)
                seen_keys.add(k)
                new_lines.append(f"{k}={updates[k]}")
            else:
                if match:
                    seen_keys.add(match.group(1))
                new_lines.append(raw_line)
        for k, v in updates.items():
            if k not in seen_keys:
                new_lines.append(f"{k}={v}")

    payload = ("\n".join(new_lines) + "\n").encode("utf-8")
    _atomic_write_bytes(env_path, payload)
    _restrict_file_permissions(env_path)
    return lengths


def check_server_config(server_root: Path = SERVER_REPO_ROOT) -> ServerConfig:
    """Validate .env, target Git repo, permissions.json, and git CLI availability."""
    config = load_config_from_env(server_root=server_root)
    if not shutil.which("git"):
        raise ValueError("git executable is not available on PATH.")
    return config


def revoke_all_tokens(server_root: Path = SERVER_REPO_ROOT) -> tuple[int, int]:
    """Revoke all persisted OAuth access and refresh tokens and emit an audit log entry."""
    root = server_root.resolve()
    store = TokenStore(root / ".mcp_tokens.json")
    access_count, refresh_count = store.revoke_all()
    audit = AuditLogger(root / "mcp-audit.log", transport_mode="http")
    try:
        audit.log("OAUTH_REVOKE_ALL", access_revoked=access_count, refresh_revoked=refresh_count)
    finally:
        audit.close()
    return access_count, refresh_count


def main(argv: list[str] | None = None) -> None:
    """CLI entry point supporting Streamable HTTP (default), --stdio, and admin flags."""
    _configure_mcp_logging()
    parser = argparse.ArgumentParser(description="gemini-local-mcp server")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {PACKAGE_VERSION}",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run stateful MCP over stdio for local desktop IDEs (no OAuth HTTP server).",
    )
    parser.add_argument(
        "--project-root",
        default=None,
        help="Optional Git repository path override when running with --stdio.",
    )
    parser.add_argument(
        "--init-env",
        action="store_true",
        help="Initialize or populate missing OAuth secrets in .env (redacted output).",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate .env, permissions.json, ALLOWED_PROJECT_ROOT, and git availability, then exit.",
    )
    parser.add_argument(
        "--revoke-all",
        action="store_true",
        help="Revoke all persisted access and refresh tokens in .mcp_tokens.json, then exit.",
    )
    args = parser.parse_args(argv)

    if args.init_env:
        lengths = init_env_file()
        summary = ", ".join(f"{k}(len={v})" for k, v in sorted(lengths.items()))
        print(f"Initialized .env safely: {summary}")
        return

    if args.check_config:
        try:
            cfg = check_server_config()
        except ValueError as exc:
            print(f"Configuration check failed: {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"Configuration OK: repo={cfg.allowed_project_root.name}, port={cfg.mcp_port}")
        return

    if args.revoke_all:
        access_n, refresh_n = revoke_all_tokens()
        print(f"Revoked tokens: access={access_n}, refresh={refresh_n}")
        return

    if args.stdio:
        try:
            config = load_stdio_config_from_env(project_root_override=args.project_root)
        except ValueError as exc:
            print(f"Startup configuration error: {exc}", file=sys.stderr)
            sys.exit(1)

        mcp, _, _, runtime = _create_server_with_runtime(config)
        try:
            mcp.run(transport="stdio")
        finally:
            runtime.audit.close()
        return

    try:
        config = load_config_from_env()
    except ValueError as exc:
        print(f"Startup configuration error: {exc}", file=sys.stderr)
        sys.exit(1)

    app = create_app(config)
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=config.mcp_port,
        access_log=False,
        server_header=False,
    )


__all__: list[str] = [
    "EditHunk",
    "MAX_FILE_BYTES",
    "MAX_GIT_COMMITS",
    "MAX_READ_BYTES",
    "MAX_SEARCH_MATCHES",
    "MAX_SLICEABLE_FILE_BYTES",
    "MAX_TREE_ENTRIES",
    "OAuthFlowState",
    "PACKAGE_VERSION",
    "PLACEHOLDER_PUBLIC_URLS",
    "PermissionsManager",
    "PermissionsPolicy",
    "READ_ONLY_SCOPE",
    "SERVER_INSTRUCTIONS",
    "SERVER_REPO_ROOT",
    "SUPPORTED_SCOPE",
    "SUPPORTED_SCOPES",
    "SandboxError",
    "ScopeDeniedError",
    "ServerConfig",
    "TokenStore",
    "_atomic_write_bytes",
    "_is_reparse_or_symlink",
    "_resolve_safe_path",
    "_restrict_file_permissions",
    "audit_log",
    "check_server_config",
    "create_app",
    "create_server",
    "has_hidden_or_agent_segment",
    "init_env_file",
    "load_config_from_env",
    "load_permissions_deny",
    "load_stdio_config_from_env",
    "main",
    "parse_dotenv_file",
    "revoke_all_tokens",
]
