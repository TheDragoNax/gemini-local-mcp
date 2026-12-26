#!/usr/bin/env bash
set -euo pipefail
umask 077

CLI_FUNNEL_PORT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --funnel-port)
      if [[ $# -lt 2 ]]; then
        echo "--funnel-port requires a value (443, 8443, or 10000)." >&2
        exit 1
      fi
      CLI_FUNNEL_PORT="$2"
      shift 2
      ;;
    --funnel-port=*)
      CLI_FUNNEL_PORT="${1#*=}"
      shift
      ;;
    *)
      echo "Unknown argument: $1 (supported: --funnel-port <443|8443|10000>)" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ENV_FILE="${SCRIPT_DIR}/.env"
AUDIT_LOG="${SCRIPT_DIR}/mcp-audit.log"
STDERR_LOG="${SCRIPT_DIR}/mcp-stderr.log"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Missing .env file at $ENV_FILE" >&2
  exit 1
fi

# Parse .env safely line-by-line without eval/source and WITHOUT exporting secrets
# into child environments (e.g. tailscale). Respect pre-existing environment variables.
DOTENV_PUBLIC_BASE_URL=""
DOTENV_ALLOWED_PROJECT_ROOT=""
DOTENV_MCP_PORT=""
DOTENV_FUNNEL_PORT=""
DOTENV_OAUTH_CLIENT_ID=""
DOTENV_OAUTH_CLIENT_SECRET=""
DOTENV_OWNER_APPROVAL_PASSPHRASE=""

while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
  raw_line="${raw_line%$'\r'}"
  trimmed="${raw_line#"${raw_line%%[![:space:]]*}"}"
  trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
  if [[ -z "$trimmed" || "$trimmed" == \#* ]]; then
    continue
  fi
  if [[ "$raw_line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ ${#val} -ge 2 && (( "$val" == \"*\" ) || ( "$val" == \'*\' )) ]]; then
      val="${val:1:${#val}-2}"
    fi
    case "$key" in
      PUBLIC_BASE_URL) DOTENV_PUBLIC_BASE_URL="$val" ;;
      ALLOWED_PROJECT_ROOT) DOTENV_ALLOWED_PROJECT_ROOT="$val" ;;
      MCP_PORT) DOTENV_MCP_PORT="$val" ;;
      FUNNEL_PORT) DOTENV_FUNNEL_PORT="$val" ;;
      OAUTH_CLIENT_ID) DOTENV_OAUTH_CLIENT_ID="$val" ;;
      OAUTH_CLIENT_SECRET) DOTENV_OAUTH_CLIENT_SECRET="$val" ;;
      OWNER_APPROVAL_PASSPHRASE) DOTENV_OWNER_APPROVAL_PASSPHRASE="$val" ;;
    esac
  fi
done < "$ENV_FILE"

CFG_PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-$DOTENV_PUBLIC_BASE_URL}"
CFG_ALLOWED_PROJECT_ROOT="${ALLOWED_PROJECT_ROOT:-$DOTENV_ALLOWED_PROJECT_ROOT}"
CFG_MCP_PORT="${MCP_PORT:-${DOTENV_MCP_PORT:-8765}}"
CFG_FUNNEL_PORT="${CLI_FUNNEL_PORT:-${FUNNEL_PORT:-${DOTENV_FUNNEL_PORT:-443}}}"
CFG_OAUTH_CLIENT_ID="${OAUTH_CLIENT_ID:-$DOTENV_OAUTH_CLIENT_ID}"
CFG_OAUTH_CLIENT_SECRET="${OAUTH_CLIENT_SECRET:-$DOTENV_OAUTH_CLIENT_SECRET}"
CFG_OWNER_APPROVAL_PASSPHRASE="${OWNER_APPROVAL_PASSPHRASE:-$DOTENV_OWNER_APPROVAL_PASSPHRASE}"

if ! command -v tailscale >/dev/null 2>&1; then
  echo "tailscale CLI was not found in PATH." >&2
  exit 1
fi
if ! command -v uv >/dev/null 2>&1; then
  echo "uv CLI was not found in PATH." >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl was not found in PATH." >&2
  exit 1
fi

run_python() {
  if command -v python3 >/dev/null 2>&1; then
    python3 "$@"
  else
    (cd "$SCRIPT_DIR" && uv run --no-sync python "$@")
  fi
}

CFG_PUBLIC_BASE_URL_LC="$(printf '%s' "$CFG_PUBLIC_BASE_URL" | tr '[:upper:]' '[:lower:]')"
if [[ -z "$CFG_PUBLIC_BASE_URL" || "$CFG_PUBLIC_BASE_URL_LC" == "https://your-machine.your-tailnet.ts.net" || "$CFG_PUBLIC_BASE_URL_LC" == "https://mcp-local.yourdomain.com" ]]; then
  echo "Set PUBLIC_BASE_URL in .env to your real https://<machine>.<tailnet>.ts.net URL before starting." >&2
  exit 1
fi
if ! run_python -c '
import sys
from urllib.parse import urlsplit
raw = sys.argv[1].strip()
if not raw or raw.endswith("/") or any(c.isspace() for c in raw):
    sys.exit(1)
p = urlsplit(raw)
if p.scheme != "https" or not p.hostname or p.username is not None or p.password is not None or p.path != "" or p.query != "" or p.fragment != "":
    sys.exit(1)
try:
    port = p.port
except ValueError:
    sys.exit(1)
if port is not None and not (1 <= port <= 65535):
    sys.exit(1)
' "$CFG_PUBLIC_BASE_URL"; then
  echo "PUBLIC_BASE_URL must be a valid https:// origin without userinfo, path, query, fragment, or trailing slash." >&2
  exit 1
fi

if [[ -z "$CFG_ALLOWED_PROJECT_ROOT" || "$CFG_ALLOWED_PROJECT_ROOT" == "/path/to/your-target-git-repo" ]]; then
  echo "Set ALLOWED_PROJECT_ROOT in .env to your target Git repository path before starting." >&2
  exit 1
fi
if [[ ! -d "$CFG_ALLOWED_PROJECT_ROOT" ]]; then
  echo "ALLOWED_PROJECT_ROOT does not exist: $CFG_ALLOWED_PROJECT_ROOT" >&2
  exit 1
fi

RESOLVED_ROOT="$(cd "$CFG_ALLOWED_PROJECT_ROOT" && pwd -P)"
RESOLVED_HOME="$(cd "$HOME" && pwd -P)"
if [[ "$RESOLVED_ROOT" == "$RESOLVED_HOME" || "$RESOLVED_ROOT" == "/" ]]; then
  echo "ALLOWED_PROJECT_ROOT must not be HOME or /." >&2
  exit 1
fi
if [[ "$RESOLVED_ROOT" == "$SCRIPT_DIR" || "$SCRIPT_DIR" == "$RESOLVED_ROOT/"* || "$RESOLVED_ROOT" == "$SCRIPT_DIR/"* ]]; then
  echo "ALLOWED_PROJECT_ROOT must not equal, contain, or reside inside gemini-local-mcp." >&2
  exit 1
fi
if [[ ! -e "${RESOLVED_ROOT}/.git" ]]; then
  echo "ALLOWED_PROJECT_ROOT must be a Git repository or worktree (missing .git)." >&2
  exit 1
fi

if ! [[ "$CFG_MCP_PORT" =~ ^[0-9]+$ ]] || (( CFG_MCP_PORT < 1 || CFG_MCP_PORT > 65535 )); then
  echo "MCP_PORT must be an integer between 1 and 65535 (got $CFG_MCP_PORT)." >&2
  exit 1
fi

case "$CFG_FUNNEL_PORT" in
  443|8443|10000) ;;
  *)
    echo "FUNNEL_PORT / --funnel-port must be 443, 8443, or 10000 (got $CFG_FUNNEL_PORT)." >&2
    exit 1
    ;;
esac

if ! TS_STATUS_JSON="$(tailscale status --json)"; then
  echo "tailscale status --json failed. Ensure Tailscale is signed in." >&2
  exit 1
fi
if ! run_python -c 'import json, sys; d=json.loads(sys.stdin.read()); sys.exit(0 if d.get("BackendState") == "Running" else 1)' <<<"$TS_STATUS_JSON"; then
  echo "Tailscale BackendState is not Running. Connect Tailscale first." >&2
  exit 1
fi

for secret_name in OAUTH_CLIENT_ID OAUTH_CLIENT_SECRET OWNER_APPROVAL_PASSPHRASE; do
  case "$secret_name" in
    OAUTH_CLIENT_ID) secret_val="$CFG_OAUTH_CLIENT_ID" ;;
    OAUTH_CLIENT_SECRET) secret_val="$CFG_OAUTH_CLIENT_SECRET" ;;
    OWNER_APPROVAL_PASSPHRASE) secret_val="$CFG_OWNER_APPROVAL_PASSPHRASE" ;;
  esac
  if [[ ${#secret_val} -lt 12 ]]; then
    echo "$secret_name in .env must be at least 12 characters long." >&2
    exit 1
  fi
done

TS_DNS_NAME="$(run_python -c 'import json, sys; d=json.loads(sys.stdin.read()); print((d.get("Self") or {}).get("DNSName", "").strip().rstrip("."))' <<<"$TS_STATUS_JSON" || true)"
if [[ -n "$TS_DNS_NAME" ]]; then
  if [[ "$CFG_FUNNEL_PORT" == "443" ]]; then
    EXPECTED_URL="https://${TS_DNS_NAME}"
  else
    EXPECTED_URL="https://${TS_DNS_NAME}:${CFG_FUNNEL_PORT}"
  fi
  EXPECTED_URL_LC="$(printf '%s' "$EXPECTED_URL" | tr '[:upper:]' '[:lower:]')"
  if [[ "$CFG_PUBLIC_BASE_URL_LC" != "$EXPECTED_URL_LC" ]]; then
    echo "WARNING: PUBLIC_BASE_URL ($CFG_PUBLIC_BASE_URL) does not match Tailscale DNSName ($EXPECTED_URL)." >&2
  fi
fi

if [[ -f "$STDERR_LOG" ]] && [[ $(wc -c < "$STDERR_LOG") -ge 5242880 ]]; then
  mv -f "$STDERR_LOG" "${STDERR_LOG}.1"
  chmod 600 "${STDERR_LOG}.1"
fi

touch "$AUDIT_LOG" "$STDERR_LOG"
chmod 600 "$ENV_FILE" "$AUDIT_LOG" "$STDERR_LOG"

if ! (cd "$SCRIPT_DIR" && uv run gemini-local-mcp --check-config); then
  echo "gemini-local-mcp --check-config failed. Fix .env or permissions.json before starting." >&2
  exit 1
fi

check_health() {
  local timeout_s="$1"
  local body
  if ! body="$(curl -fsS --max-time "$timeout_s" "http://127.0.0.1:${CFG_MCP_PORT}/health" 2>/dev/null)"; then
    return 1
  fi
  run_python -c 'import json, sys; d=json.loads(sys.stdin.read()); sys.exit(0 if isinstance(d, dict) and d.get("status") == "ok" else 1)' <<<"$body" 2>/dev/null
}

if check_health 1; then
  echo "Port $CFG_MCP_PORT is already responding (another server instance may be running)." >&2
  exit 1
fi

SERVER_PID=""
FUNNEL_PID=""
FUNNEL_STARTED=0
CLEANUP_DONE=0

stop_pid_with_escalation() {
  local pid="$1"
  local wait_ticks="$2"
  if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  kill "$pid" 2>/dev/null || true
  local i
  for i in $(seq 1 "$wait_ticks"); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null || true
      return 0
    fi
    sleep 0.2
  done
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

cleanup() {
  if [[ "$CLEANUP_DONE" -eq 1 ]]; then
    return 0
  fi
  CLEANUP_DONE=1
  trap - EXIT INT TERM HUP
  echo "Shutting down Tailscale Funnel and MCP server..."
  stop_pid_with_escalation "$FUNNEL_PID" 10
  if [[ "$FUNNEL_STARTED" -eq 1 ]]; then
    tailscale funnel --https="${CFG_FUNNEL_PORT}" off >/dev/null 2>&1 || true
  fi
  stop_pid_with_escalation "$SERVER_PID" 15
}
trap cleanup EXIT INT TERM HUP

echo "Starting gemini-local-mcp on http://127.0.0.1:${CFG_MCP_PORT} (audit log: ${AUDIT_LOG}, stderr: ${STDERR_LOG})..."
(cd "$SCRIPT_DIR" && exec uv run gemini-local-mcp 2>>"$STDERR_LOG") &
SERVER_PID=$!

READY=0
for _ in $(seq 1 30); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "gemini-local-mcp exited prematurely. Check $AUDIT_LOG / $STDERR_LOG." >&2
    exit 1
  fi
  if check_health 2; then
    READY=1
    break
  fi
  sleep 0.5
done

if [[ "$READY" -ne 1 ]]; then
  echo "Timed out waiting for /health." >&2
  exit 1
fi

echo "Health check passed. Launching Tailscale Funnel on https port ${CFG_FUNNEL_PORT} -> http://127.0.0.1:${CFG_MCP_PORT} ..."
FUNNEL_STARTED=1
tailscale funnel --https="${CFG_FUNNEL_PORT}" "http://127.0.0.1:${CFG_MCP_PORT}" &
FUNNEL_PID=$!

while kill -0 "$SERVER_PID" 2>/dev/null && kill -0 "$FUNNEL_PID" 2>/dev/null; do
  sleep 1
done

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "gemini-local-mcp exited unexpectedly. Check $AUDIT_LOG / $STDERR_LOG." >&2
elif ! kill -0 "$FUNNEL_PID" 2>/dev/null; then
  echo "Tailscale Funnel exited unexpectedly." >&2
fi
