#!/usr/bin/env sh
set -eu

export PORT="${PORT:-8080}"
export HOST="${HOST:-127.0.0.1}"
export BACKEND_PORT="${BACKEND_PORT:-8000}"

# Render cloud Nginx config from /etc/nginx/nginx.conf dynamically for $PORT and local uvicorn
python3 - <<'PY'
import os
from pathlib import Path

port = os.environ.get("PORT", "8080")
host = os.environ.get("HOST", "127.0.0.1")
backend_port = os.environ.get("BACKEND_PORT", "8000")

src = Path("/etc/nginx/nginx.conf").read_text(encoding="utf-8")
rendered = src.replace("listen 8080;", f"listen {port};", 1)
rendered = rendered.replace("server backend:8000;", f"server {host}:{backend_port};", 1)
rendered = rendered.replace(
    "server_tokens off;",
    "server_tokens off;\n    error_log /dev/stderr warn;\n    access_log /dev/stdout;",
    1,
)
Path("/tmp/nginx.cloud.conf").write_text(rendered, encoding="utf-8")
PY

nginx -t -c /tmp/nginx.cloud.conf

uvicorn app.main:app --host "$HOST" --port "$BACKEND_PORT" --workers 1 --no-server-header &
UVICORN_PID=$!

cleanup() {
    kill -TERM "$UVICORN_PID" 2>/dev/null || true
}
trap cleanup INT TERM

# Wait briefly for backend readiness before opening Nginx listener
python3 - <<'PY'
import os, sys, time, urllib.request

host = os.environ.get("HOST", "127.0.0.1")
port = os.environ.get("BACKEND_PORT", "8000")
url = f"http://{host}:{port}/health"
for _ in range(40):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            if r.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.25)
sys.exit(1)
PY

nginx -c /tmp/nginx.cloud.conf -g "daemon off;" &
NGINX_PID=$!

wait "$NGINX_PID"
EXIT_CODE=$?
cleanup
wait "$UVICORN_PID" 2>/dev/null || true
exit "$EXIT_CODE"
