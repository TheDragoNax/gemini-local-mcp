# Security Policy

## Threat Model & Architecture

`gemini-local-mcp` is designed for **single-user, local-machine operation** where one operator exposes a single configured local Git repository over Tailscale Funnel (HTTPS) or local `--stdio`.

Key defense-in-depth controls:

- **Transport & Proxy Isolation**: Uvicorn binds strictly to `127.0.0.1:${MCP_PORT}` behind Tailscale Funnel TLS. `HostSecurityASGIWrapper` enforces `Host` (`421`) and `Origin` (`403`) validation and tight CORS headers. Proxy headers (`Tailscale-User-Login`, `X-Forwarded-For`) are trusted only from loopback socket peers.
- **OAuth 2.1 + PKCE (`S256`) & Scopes**: Enforces PKCE `S256`, owner passphrase consent (`OWNER_APPROVAL_PASSPHRASE`) with stateless HMAC-SHA256 CSRF nonces, single-use `consumed_jtis`, bounded LRU rate limiters (`429`), and selectable consent scopes (`mcp:local` full read+write or `mcp:read` read-only with non-escalating refresh tokens).
- **Two-Layer Fail-Closed Sandbox**: Built-in baseline deny rules (`src/gemini_local_mcp/sandbox.py`) and hot-reloaded `permissions.json` are evaluated independently across all 10 tools and all 3 MCP resources (`!` negations or invalid `permissions.json` fail closed). Symlinks/junctions, path traversal, Windows ADS/reserved names, and hidden dot-segments / `.agents` / `.agent` writes & deletes are blocked.
- **Zero Shell Execution**: No `run_command` or arbitrary subprocess execution tools are exposed. `git` and `rg` subprocesses run with stripped environments (no OAuth secrets) and strict timeouts.

### Intentional Non-Goals

- **Multi-tenancy / shared public hosting**: File-backed `.env` and `.mcp_tokens.json` assume single-owner machine control.
- **Arbitrary shell execution**: Permanently excluded to eliminate remote RCE and persistence vectors from prompt injection.

## Operational Safety Guidance

- **Keep destructive tools on human approval**: In Gemini Web (`gemini.google.com`), keep `propose_or_edit_file` and `delete_project_file` set to **Ask every time** so writes and deletions always require explicit operator confirmation.
- **Never commit secrets or token files**: Keep `.env`, `.mcp_tokens.json`, `mcp-audit.log`, and `mcp-stderr.log` local and untracked.
- **Immediate token revocation**: Run `uv run gemini-local-mcp --revoke-all` at any time to immediately revoke all active access and refresh tokens (running HTTP instances live-reload `.mcp_tokens.json` without restart).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Private Vulnerability Reporting:
<https://github.com/TheDragoNax/gemini-local-mcp/security/advisories/new>

Include a clear description of the issue, affected version/commit, reproduction steps or proof of concept, and potential impact.
