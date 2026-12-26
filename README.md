# gemini-local-mcp

[![CI](https://github.com/TheDragoNax/gemini-local-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/TheDragoNax/gemini-local-mcp/actions/workflows/ci.yml)

> *Independent open-source project; not affiliated with, endorsed by, or sponsored by Google.*

A single-user, sandboxed MCP server (OAuth 2.1 over **Streamable HTTP** or local **`--stdio`**) that lets `gemini.google.com` and standard MCP clients (Claude, Cursor, VS Code, Inspector) safely inspect and propose edits to one local Git repository over **Tailscale Funnel** or local stdio—with **zero shell execution**.

## Prerequisites

- **Python `>=3.12`** and **[`uv`](https://docs.astral.sh/uv/)**
- **`git` (`>= 2.42`)** on `PATH` *(this repository uses Git's SHA-256 object format)*
- **Tailscale** with **Tailscale Funnel** enabled *(required for remote Streamable HTTP mode; not needed for `--stdio`)*
- *(Optional)* **`ripgrep` (`rg`)** for faster codebase search

## Quick Start

1. Clone and install dependencies:
   ```powershell
   git clone https://github.com/TheDragoNax/gemini-local-mcp.git
   cd gemini-local-mcp
   uv sync
   ```
2. Generate `.env` with OAuth credentials and an approval passphrase:
   ```powershell
   uv run gemini-local-mcp --init-env
   ```
   Open `.env` and set:
   - `PUBLIC_BASE_URL` — your Tailscale Funnel HTTPS origin (no trailing slash), e.g. `https://your-machine.your-tailnet.ts.net`
   - `ALLOWED_PROJECT_ROOT` — absolute path to a separate local Git repository
   - *(Optional)* `FUNNEL_PORT` (`443`, `8443`, or `10000`) and `MCP_PORT` (`8765`)
3. Validate your configuration:
   ```powershell
   uv run gemini-local-mcp --check-config
   ```

## Running the Server

### Remote (Streamable HTTP + Tailscale Funnel)

- **Windows (PowerShell)**: `.\start.ps1` *(optional: `-FunnelPort 8443` or `10000`)*
- **Windows System Tray**: Run `.\install-tray-shortcut.ps1` once to add **Gemini Local MCP** to the Start Menu *(optional flags: `-Desktop`, `-AutoStart`, `-Uninstall`)*.
- **macOS / Linux**: `./start.sh` *(optional: `--funnel-port <443|8443|10000>`)*

### Local IDE (`--stdio`)

Run directly:

```powershell
uv run gemini-local-mcp --stdio --project-root /path/to/your-target-git-repo
```

Or add to your IDE's MCP config (`mcp.json` / `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "gemini-local-mcp": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/gemini-local-mcp",
        "run",
        "gemini-local-mcp",
        "--stdio",
        "--project-root",
        "/path/to/your-target-git-repo"
      ]
    }
  }
}
```

## Connecting Gemini Web

1. Start the server (`.\start.ps1`, `./start.sh`, or the Windows System Tray app).
2. Copy `OWNER_APPROVAL_PASSPHRASE` from `.env`.
3. In Gemini Web (`gemini.google.com`) or another remote MCP client, add a custom MCP server pointing to:
   `https://<your-machine>.<your-tailnet>.ts.net/mcp` *(include `:8443` or `:10000` if using a non-443 `FUNNEL_PORT`)*.
   - Clients supporting Dynamic Client Registration register automatically; clients requiring static OAuth credentials can use `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET` from `.env`.
4. Approve the browser OAuth consent prompt with your passphrase and choose either `mcp:local` (read + write) or `mcp:read` (read-only).
5. **Safety tip**: Keep file-editing and deletion tools set to **Ask every time** in Gemini Web so changes always require your explicit confirmation.

See [gemini-notebook-instructions.md](gemini-notebook-instructions.md) for ready-to-paste Notebook custom instructions.

## Capabilities & Safety

- **Browse, read & search** repository files while respecting `.gitignore` and deny rules.
- **Preview and apply** targeted file edits and deletions (blocked on dotfiles, `.agents`/`.agent`, symlinks, and read-only tokens).
- **Inspect Git history** with read-only status, diffs, and commit logs.
- **Load project context** (`GEMINI.md`, `AGENTS.md`, rules, and skills) with **zero shell or command execution**.
- **RFC 9207 `iss` & stricter transport guards** (`Host`/`Origin`/`X-Forwarded-Host` validation, `[::1]` loopback support, `405` CORS preflight rejection, fail-closed HTTP write-scope checks), cross-process `.tokens_*.lock` synchronization, and native `pywin32` `win32job` suspend-assign-resume process-tree cleanup on Windows.
- **Separated, user-only logs & safe launchers**: Structured audit logs go exclusively to `mcp-audit.log` (5 MB × 3 rotated `.1..3` backups) with defensive key-name redaction; child stderr goes to `mcp-stderr.log` (`.1` backup). `start.ps1` and `start.sh` never export `.env` secrets into `tailscale`'s environment. Check the installed version anytime with `uv run --no-sync gemini-local-mcp --version`.

Customize blocked file patterns anytime in [permissions.json](permissions.json) (changes apply automatically), or revoke all active tokens immediately with:

```powershell
uv run gemini-local-mcp --revoke-all
```

See [SECURITY.md](SECURITY.md) for the security policy and threat model, and [AGENTS.md](AGENTS.md) for maintainer and contributor documentation.

## License

Licensed under the [MIT License](LICENSE).
