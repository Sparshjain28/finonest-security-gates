#!/usr/bin/env bash
# Try the dashboard on YOUR computer with sample data. No login, no GitHub, nothing leaves your machine.
#   bash dashboard/run-demo.sh        then open  http://localhost:8000   (Ctrl+C to stop)
# Needs Python 3.10 or newer. This is for looking only: never use these demo settings on a real server.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
  echo "Python 3.10 or newer is needed. Found: $("$PY" --version 2>&1 || echo none)."
  echo "Install a newer Python (python.org) and run:  PYTHON=python3.12 bash dashboard/run-demo.sh"
  exit 1
fi

# Use PORT if given, else the first free port from 8000 (something else on your Mac may already use 8000).
PORT="${PORT:-$("$PY" -c '
import socket
for p in range(8000, 8100):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p)); print(p); break
    except OSError:
        pass
    finally:
        s.close()
')}"
WORK="$(mktemp -d)"
"$PY" -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install --quiet -r requirements.txt

export DEV_NO_LOGIN=1 BASE_URL="http://localhost:$PORT" DASHBOARD_DB="$WORK/demo.db"
export GITHUB_WEBHOOK_SECRET="demo-webhook-secret-demo-webhook"
export INGEST_TOKEN="demo-ingest-token-demo-ingest-token"
export SESSION_SECRET="demo-session-secret-demo-session-secret-1234"

"$WORK/venv/bin/uvicorn" app.main:app_from_env --factory --host 127.0.0.1 --port "$PORT" --log-level warning &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$WORK"' EXIT

for _ in $(seq 1 50); do
  curl -fs "http://localhost:$PORT/api/me" >/dev/null 2>&1 && break
  sleep 0.2
done
"$WORK/venv/bin/python" scripts/demo_events.py "http://localhost:$PORT" "$GITHUB_WEBHOOK_SECRET" "$INGEST_TOKEN"

echo
echo "Dashboard is running with sample data:  http://localhost:$PORT"
echo "Press Ctrl+C to stop."
( command -v open >/dev/null && open "http://localhost:$PORT" ) || ( command -v xdg-open >/dev/null && xdg-open "http://localhost:$PORT" ) || true
wait $SERVER
