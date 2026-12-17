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

# Parse .env safely line-by-line without eval/source.
while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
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
    export "${key}=${val}"
  fi
done < "$ENV_FILE"

if [[ -z "${PUBLIC_BASE_URL:-}" || "$PUBLIC_BASE_URL" == "https://your-machine.your-tailnet.ts.net" || "$PUBLIC_BASE_URL" == "https://mcp-local.yourdomain.com" ]]; then
  echo "Set PUBLIC_BASE_URL in .env to your real https://<machine>.<tailnet>.ts.net URL before starting." >&2
  exit 1
fi
if [[ "$PUBLIC_BASE_URL" == */ || ! "$PUBLIC_BASE_URL" =~ ^https://[^/[:space:]]+$ ]]; then
  echo "PUBLIC_BASE_URL must be a valid https:// origin without a trailing slash." >&2
  exit 1
fi

if [[ -z "${ALLOWED_PROJECT_ROOT:-}" || "$ALLOWED_PROJECT_ROOT" == "/path/to/your-target-git-repo" ]]; then
  echo "Set ALLOWED_PROJECT_ROOT in .env to your target Git repository path before starting." >&2
  exit 1
fi
if [[ ! -d "$ALLOWED_PROJECT_ROOT" ]]; then
  echo "ALLOWED_PROJECT_ROOT does not exist: $ALLOWED_PROJECT_ROOT" >&2
  exit 1
fi

RESOLVED_ROOT="$(cd "$ALLOWED_PROJECT_ROOT" && pwd -P)"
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

TS_STATUS_JSON="$(tailscale status --json)"
if ! run_python -c 'import json, sys; d=json.loads(sys.stdin.read()); sys.exit(0 if d.get("BackendState") == "Running" else 1)' <<<"$TS_STATUS_JSON"; then
  echo "Tailscale BackendState is not Running. Connect Tailscale first." >&2
  exit 1
fi

for secret_key in OAUTH_CLIENT_ID OAUTH_CLIENT_SECRET OWNER_APPROVAL_PASSPHRASE; do
  val="${!secret_key:-}"
  if [[ ${#val} -lt 12 ]]; then
    echo "$secret_key in .env must be at least 12 characters long." >&2
    exit 1
  fi
done

MCP_PORT="${MCP_PORT:-8765}"
FUNNEL_PORT="${CLI_FUNNEL_PORT:-${FUNNEL_PORT:-443}}"
case "$FUNNEL_PORT" in
  443|8443|10000) ;;
  *)
    echo "FUNNEL_PORT / --funnel-port must be 443, 8443, or 10000 (got $FUNNEL_PORT)." >&2
    exit 1
    ;;
esac

TS_DNS_NAME="$(run_python -c 'import json, sys; d=json.loads(sys.stdin.read()); print((d.get("Self") or {}).get("DNSName", "").strip().rstrip("."))' <<<"$TS_STATUS_JSON" || true)"
if [[ -n "$TS_DNS_NAME" ]]; then
  if [[ "$FUNNEL_PORT" == "443" ]]; then
    EXPECTED_URL="https://${TS_DNS_NAME}"
  else
    EXPECTED_URL="https://${TS_DNS_NAME}:${FUNNEL_PORT}"
  fi
  PUBLIC_BASE_URL_LC="$(printf '%s' "$PUBLIC_BASE_URL" | tr '[:upper:]' '[:lower:]')"
  EXPECTED_URL_LC="$(printf '%s' "$EXPECTED_URL" | tr '[:upper:]' '[:lower:]')"
  if [[ "$PUBLIC_BASE_URL_LC" != "$EXPECTED_URL_LC" ]]; then
    echo "WARNING: PUBLIC_BASE_URL ($PUBLIC_BASE_URL) does not match Tailscale DNSName ($EXPECTED_URL)." >&2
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

if health_body="$(curl -fsS --max-time 1 "http://127.0.0.1:${MCP_PORT}/health" 2>/dev/null)" && [[ "$health_body" == *'"ok"'* ]]; then
  echo "Port $MCP_PORT is already responding (another server instance may be running)." >&2
  exit 1
fi

SERVER_PID=""
FUNNEL_PID=""
FUNNEL_STARTED=0

cleanup() {
  echo "Shutting down Tailscale Funnel and MCP server..."
  if [[ -n "$FUNNEL_PID" ]] && kill -0 "$FUNNEL_PID" 2>/dev/null; then
    kill "$FUNNEL_PID" 2>/dev/null || true
    wait "$FUNNEL_PID" 2>/dev/null || true
  fi
  if [[ "$FUNNEL_STARTED" -eq 1 ]]; then
    tailscale funnel --https="${FUNNEL_PORT}" off >/dev/null 2>&1 || true
  fi
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM HUP

echo "Starting gemini-local-mcp on http://127.0.0.1:${MCP_PORT} (audit log: ${AUDIT_LOG}, stderr: ${STDERR_LOG})..."
(cd "$SCRIPT_DIR" && exec uv run gemini-local-mcp 2>>"$STDERR_LOG") &
SERVER_PID=$!

READY=0
for _ in $(seq 1 30); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "gemini-local-mcp exited prematurely. Check $AUDIT_LOG / $STDERR_LOG." >&2
    exit 1
  fi
  if health_body="$(curl -fsS --max-time 2 "http://127.0.0.1:${MCP_PORT}/health" 2>/dev/null)" && [[ "$health_body" == *'"ok"'* ]]; then
    READY=1
    break
  fi
  sleep 0.5
done

if [[ "$READY" -ne 1 ]]; then
  echo "Timed out waiting for /health." >&2
  exit 1
fi

echo "Health check passed. Launching Tailscale Funnel on https port ${FUNNEL_PORT} -> http://127.0.0.1:${MCP_PORT} ..."
FUNNEL_STARTED=1
tailscale funnel --https="${FUNNEL_PORT}" "http://127.0.0.1:${MCP_PORT}" &
FUNNEL_PID=$!

while kill -0 "$SERVER_PID" 2>/dev/null && kill -0 "$FUNNEL_PID" 2>/dev/null; do
  sleep 1
done

if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "gemini-local-mcp exited unexpectedly. Check $AUDIT_LOG / $STDERR_LOG." >&2
elif ! kill -0 "$FUNNEL_PID" 2>/dev/null; then
  echo "Tailscale Funnel exited unexpectedly." >&2
fi
