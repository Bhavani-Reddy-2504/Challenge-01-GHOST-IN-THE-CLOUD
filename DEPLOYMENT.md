# Deployment & Operations Guide — Challenge 01: GHOST IN THE CLOUD

## Architecture Overview

- **`frontend-proxy`** (`nginxinc/nginx-unprivileged:1.27-alpine`): Serves compiled React + TypeScript static assets (source maps disabled) and reverse-proxies `/api/*` and `/health` to the backend over an isolated bridge network.
- **`backend`** (`python:3.12-slim` non-root UID `10001`): Serves read-only evidence queries from immutable `/app/data/evidence.db` (`0444`, `?mode=ro&immutable=1`) and stores per-session progress in `/app/runtime/state.db` (SQLite WAL mode).

---

## Environment Configuration (`.env`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `HOST_PORT` | `8080` | Host port mapped to Nginx (`8080`) |
| `FLAG_MODE` | `per_instance` | `per_instance` (Mode A) or `per_session` (Mode B) |
| `FLAG_PREFIX` | `CTF` | Outer flag wrapper prefix (`CTF{...}`) |
| `CHALLENGE_FLAG` | *(empty)* | Optional static flag override (used only in `per_instance` mode) |
| `INSTANCE_SECRET` | *(empty)* | Optional server-side HMAC key; auto-generated via CSPRNG if empty |
| `COOKIE_SECURE` | `false` | Set `true` when deploying behind an HTTPS terminator |
| `COOKIE_SAMESITE` | `lax` | Session cookie `SameSite` policy (`lax` or `strict`) |

### Flag Compatibility Modes

- **Mode A (`per_instance`, default)**: Derives one deterministic flag per container instance from `INSTANCE_SECRET` (or returns `CHALLENGE_FLAG` if explicitly set). Compatible with standard static-flag or per-container instanced CTF platforms.
- **Mode B (`per_session`)**: Derives a unique `HMAC-SHA256(INSTANCE_SECRET, session_hash)` flag per player session. Requires scoreboard platform support for dynamic per-player validation.

---

## Rate Limiting Policy

Configured in `nginx/nginx.conf` and `backend/app/verification.py` to support shared institutional NAT IPs while preventing automated brute-forcing:

- **Evidence & IAM Browsing (`/api/evidence/*`, `/api/iam/*`)**: `600 req/min` per IP (`burst=100 nodelay`), zero backend DB writes.
- **Session Bootstrap (`/api/investigation/session`)**: `30 req/min` per IP (`burst=15`).
- **Stage Verification (`/api/investigation/verify`)**: `60 req/min` per IP (`burst=20`) + per-session exponential backoff (`15s -> 60s -> 300s`) after 5 consecutive failed attempts.
- **Session Reset (`/api/investigation/reset`)**: `20 req/min` per IP (`burst=5`), scoped strictly to caller's session cookie.

---

## Clean Lifecycle Operations

```bash
# Build and start
docker compose up --build -d

# Inspect health and resource limits
docker compose ps

# Full container reset (wipes runtime session state volume)
docker compose down -v
docker compose up --build -d
```
