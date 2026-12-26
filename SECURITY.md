# Security Policy

## Threat Model & Architecture

`gemini-local-mcp` is designed for **single-user, local-machine operation** where one operator exposes a single configured local Git repository over Tailscale Funnel (HTTPS) or local `--stdio`.

Key defense-in-depth controls:

- **Transport & Proxy Isolation**: Uvicorn binds strictly to `127.0.0.1:${MCP_PORT}` behind Tailscale Funnel TLS. `HostSecurityASGIWrapper` delegates to `TransportSecurityMiddleware.validate_request` (rejecting duplicate/malformed `Host` and `Origin` headers, validating the rightmost `X-Forwarded-Host` token from loopback proxies or all tokens from non-loopback peers, and allowing `[::1]` loopback with `421`/`403`) plus tight CORS headers (rejecting disallowed preflight methods with `405`). Proxy headers (`Tailscale-User-Login`, `X-Forwarded-For`) are trusted only from loopback socket peers.
- **OAuth 2.1 + PKCE (`S256`) & Scopes**: Enforces PKCE `S256`, RFC 9207 `iss` redirect identification, owner passphrase consent (`OWNER_APPROVAL_PASSPHRASE`) with stateless HMAC-SHA256 CSRF nonces, single-use `consumed_jtis`, bounded LRU rate limiters (`429`), cross-process `.tokens_*.lock` file locking for `.mcp_tokens.json`, and selectable consent scopes (`mcp:local` full read+write or `mcp:read` read-only with non-escalating refresh tokens and fail-closed missing-token write denial in HTTP mode).
- **Two-Layer Fail-Closed Sandbox**: Built-in baseline deny rules (`src/gemini_local_mcp/sandbox.py`) and hot-reloaded `permissions.json` are evaluated independently across all 10 tools and all 3 `repo://` resources (`!` negations or invalid `permissions.json` fail closed). Symlinks/junctions, path traversal, Windows ADS/reserved names, and hidden dot-segments / `.agents` / `.agent` writes & deletes are blocked.
- **Zero Shell Execution & Secret Isolation**: No `run_command` or arbitrary subprocess execution tools are exposed. `git` and `rg` subprocesses run with stripped environments (no OAuth secrets) and strict timeouts. `start.ps1` and `start.sh` do not export `.env` secrets to `tailscale`, and `AuditLogger` applies defensive key-name redaction in addition to caller discipline.

### Intentional Non-Goals

- **Multi-tenancy / shared public hosting**: File-backed `.env` and `.mcp_tokens.json` assume single-owner machine control.
- **Arbitrary shell execution**: Permanently excluded to eliminate remote RCE and persistence vectors from prompt injection.

## Operational Safety Guidance

- **Keep destructive tools on human approval**: In Gemini Web (`gemini.google.com`), keep `propose_or_edit_file` and `delete_project_file` set to **Ask every time** so writes and deletions always require explicit operator confirmation.
- **Never commit secrets, token files, or logs**: Keep `.env`, `.mcp_tokens.json`, `.tokens_*.lock`, `mcp-audit.log` (and rotated `.1`–`.3` backups), and `mcp-stderr.log` (and `.1` backup) local and untracked. All are restricted to user-only permissions (`icacls` on Windows, `0o600` on POSIX). Note that `mcp-stderr.log` may capture raw runtime tracebacks, so treat it as sensitive local diagnostic data.
- **Immediate token revocation**: Run `uv run gemini-local-mcp --revoke-all` at any time to immediately revoke all active access and refresh tokens (running HTTP instances live-reload `.mcp_tokens.json` without restart).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Private Vulnerability Reporting:
<https://github.com/TheDragoNax/gemini-local-mcp/security/advisories/new>

Include a clear description of the issue, affected version/commit, reproduction steps or proof of concept, and potential impact.
