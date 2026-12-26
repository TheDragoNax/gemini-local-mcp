# Repository Guidelines (`gemini-local-mcp`)

This repository implements a single-user OAuth 2.1 + PKCE (`S256`) + sandboxed Streamable HTTP and `--stdio` MCP server in Python (`uv`, `requires-python >= 3.12`) exposing one configured local Git repository over Tailscale Funnel or local stdio.

## Architecture & Module Map

- [server.py](src/gemini_local_mcp/server.py): `MCPServer` wiring (`stateless_http=True`), concise `SERVER_INSTRUCTIONS`, CLI entry point (`--version`, `--stdio`, `--project-root`, `--init-env`, `--check-config`, `--revoke-all`), and compatibility re-exports.
- [config.py](src/gemini_local_mcp/config.py): Environment validation (`load_config_from_env`, `load_stdio_config_from_env`), `ServerConfig`, shared `ServerRuntime`, and weak-referenced `FileLockRegistry` (`acquire()` holds a strong local lock reference).
- [sandbox.py](src/gemini_local_mcp/sandbox.py): `_resolve_safe_path` (path traversal, drive letters, Windows ADS/reserved names, symlink/junction checks), `has_hidden_or_agent_segment`, `ScopeDeniedError`, and fail-closed `(st_mtime_ns, st_size)` `PermissionsManager`.
- [auth.py](src/gemini_local_mcp/auth.py): `TokenStore` (live `(st_mtime_ns, st_size)` reload, cross-process `.tokens_*.lock` file locking, async verification off the event loop, non-rotating persistent refresh tokens, `mcp:local` / `mcp:read` scopes with non-escalating refresh, cascading refresh revocation, `revoke_all`), `OAuthFlowState` (stateless HMAC consent tokens, single-use `consumed_jtis`, bounded LRU split `invalid_client` vs `valid_client` `429` limiters), loopback-only proxy caller resolution (`Tailscale-User-Login` / rightmost normalized `X-Forwarded-For`), RFC 9207 `iss` authorization responses, guarded RFC 7591 DCR (`/oauth/register` with `grant_types` enforcement and 16 KB body caps), and `HostSecurityASGIWrapper` (`validate_request` duplicate/malformed `Host`/`Origin`, rightmost loopback `X-Forwarded-Host` validation, `[::1]` loopback support, and tight CORS with `405` preflight rejection).
- [git_ops.py](src/gemini_local_mcp/git_ops.py): Hardened read-only `git` execution (`--no-optional-locks`, stripped env without OAuth secrets), single-subprocess `enumerate_non_ignored_files`, `list_untracked_files`, and `parse_git_branch_header`.
- [tools.py](src/gemini_local_mcp/tools.py): The 10 Antigravity Standard Mode MCP tools (`list_project_tree`, `read_project_file`, `search_codebase`, `propose_or_edit_file`, `delete_project_file`, `git_status`, `git_diff`, `git_log`, `get_project_context`, `read_project_skill`) with `Field(...)` JSON-Schema metadata, typed `EditHunk`, `_validate_safe_regex` ReDoS guard + 4 KB Python line slice, early-stop 200 KB untracked `git_diff` cap, symlink re-verification inside `FileLockRegistry`, `mcp:local` write scope enforcement, plus 3 read-only MCP Resources (`repo://context`, `repo://git/status`, `repo://file/{+path}`) and 2 MCP Prompts (`orient_repo`, `review_changes`).
- [audit.py](src/gemini_local_mcp/audit.py): `AuditLogger` + `AclRotatingFileHandler` (exclusive owner of `mcp-audit.log`, 5 MB × 3 `.1..3` backups, defensive key-name redaction, cached Windows principal `icacls` / POSIX `0o600` ACLs, never writing to `stdout`).
- [tray.py](src/gemini_local_mcp/tray.py): Windows System Tray lifecycle controller (`BridgeController`, thread-safe native `pywin32` `win32job` Job Object suspend-assign-resume process-tree cleanup with unassigned fallback tracking, `mcp-stderr.log` rotation, `"Switch Target Repo..."`, `"Copy MCP Endpoint URL"` with Win32 `GlobalFree` cleanup & `OpenClipboard` retry).
- Launchers: [start.ps1](start.ps1) (PowerShell 5.1+, CRLF, detached CIM watchdog, non-exported `.env` secrets), [start.sh](start.sh) (POSIX bash, LF, idempotent signal cleanup with escalation, non-exported `.env` secrets), and [install-tray-shortcut.ps1](install-tray-shortcut.ps1) (CRLF, shortcut `.ico` in `%LOCALAPPDATA%\gemini-local-mcp`).
- [ci.yml](.github/workflows/ci.yml): Cross-platform GitHub Actions CI (`ubuntu-latest`, `windows-latest`, `macos-latest` across Python 3.12 & 3.14, with `ripgrep` installed and PowerShell 5.1 AST + line-ending checks).

## Non-Negotiable Security Invariants

1. **Never read, print, log, or commit `.env` or secret values** (`OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `OWNER_APPROVAL_PASSPHRASE`, or raw tokens). Tests modifying `.env` or `.mcp_tokens.json` must operate exclusively inside `tmp_path`.
2. **Exact 10-tool footprint & zero shell execution**: Do not add `run_command` or arbitrary subprocess execution tools. Preserve the single-file `propose_or_edit_file` schema.
3. **Two-layer fail-closed deny policy**: Built-in baseline rules in [sandbox.py](src/gemini_local_mcp/sandbox.py) AND server-side [permissions.json](permissions.json) are evaluated independently across all 10 tools and all 3 MCP resources (`!` negations are rejected fail-closed; corrupt or deleted `permissions.json` never falls back to a stale cache).
4. **All path segments checked on writes/deletes & granular scope isolation**: `has_hidden_or_agent_segment` blocks writes/deletes across all segments starting with `.` or entering `.agents`/`.agent`. In HTTP mode, missing auth context or read-only tokens (`mcp:read`) are blocked fail-closed before file-lock acquisition on both `dry_run=True` and `dry_run=False`, and `refresh_token` grants cannot escalate `mcp:read` to `mcp:local`.
5. **Log file separation on Windows & non-exported launcher secrets**: `server.py` exclusively owns `mcp-audit.log` (`AclRotatingFileHandler`, 5 MB × 3 `.1..3` backups); launchers redirect child stderr separately to `mcp-stderr.log` (5 MB × 1 `.1` backup) to avoid `WinError 32` rollover failures and do not export `.env` secrets into `tailscale`'s environment.

## Verification Commands

```powershell
uv run --no-sync ruff check src tests
uv run --no-sync pyright
uv run --no-sync pytest -v -W default -W error::ResourceWarning
```
