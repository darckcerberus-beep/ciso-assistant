# Caddy Reverse Proxy Guide (Same Hostname & Port as Live CISO Assistant)

This guide documents how the **CISO Assistant Orchestrator Web UI** is exposed under the **same hostname and port** as the live CISO Assistant instance (`https://localhost:8443/orchestrator/` by default, following `CISO_ASSISTANT_URL`), and provides step-by-step instructions to **reapply the Caddy changes** after upgrading or pulling updates in `../ciso-assistant-community`.

---

## Quick Prompt to Reapply After a CISO Assistant Upgrade

If you update `ciso-assistant-community` and its `docker-compose.yml` is reset or overwritten, ask the assistant:

> Reapply the Caddy reverse proxy settings from `docs/caddy_reverse_proxy_guide.md` to `../ciso-assistant-community/docker-compose.yml`, reload the `caddy` container, and verify both CISO Assistant and `/orchestrator/` routing.

---

## Architecture Overview

| URL | Matched Rule in Caddy | Target Upstream |
| :--- | :--- | :--- |
| `https://localhost:8443/orchestrator` | `redir /orchestrator /orchestrator/ 308` | Redirects to `/orchestrator/` |
| `https://localhost:8443/orchestrator/*` | `handle_path /orchestrator/*` (strips `/orchestrator`) | Host orchestrator (`host.docker.internal:5000`) with `X-Forwarded-Prefix: /orchestrator` and `flush_interval -1` |
| `https://localhost:8443/api/*` | `handle { reverse_proxy /api/* backend:8000 }` | CISO Assistant Django backend |
| `https://localhost:8443/mcp*` | `handle { reverse_proxy /mcp* mcp:8001 { ... } }` | CISO Assistant MCP server (if enabled) |
| `https://localhost:8443/*` | `handle { reverse_proxy /* frontend:3000 }` | CISO Assistant SvelteKit frontend |

### Why Both Caddy and the Orchestrator Need Subpath Handling
- CISO Assistant already owns `/api/*` on `https://localhost:8443`.
- Caddy strips `/orchestrator` via `handle_path /orchestrator/*` and forwards `X-Forwarded-Prefix: /orchestrator` to Flask.
- The orchestrator injects that prefix into `index.html` (`API_PREFIX`) so all browser requests (`fetch`, SSE `EventSource`, and backup downloads) go to `/orchestrator/api/...` instead of colliding with CISO Assistant's `/api/*`.
- Direct access at `http://127.0.0.1:5000/` continues to work unchanged (`API_PREFIX = ""`).

---

## Step 1 — Modifications to Apply in `../ciso-assistant-community/docker-compose.yml`

Locate the `caddy:` service in `../ciso-assistant-community/docker-compose.yml` and make the following changes:

1. Add `extra_hosts` so the `caddy` container can reach the host machine:
   ```yaml
   extra_hosts:
     - "host.docker.internal:host-gateway"
   ```
2. Add `ORCHESTRATOR_UPSTREAM=host.docker.internal:5000` under `environment:`.
3. In the inline `command:` that generates `Caddyfile`:
   - Add `redir /orchestrator /orchestrator/ 308` and the `handle_path /orchestrator/*` block **before** the existing routes.
   - Wrap the existing CISO Assistant `reverse_proxy` directives inside a `handle { ... }` block.
   - **Important when upgrading:** Preserve any new upstream routes, headers, or `CISO_ASSISTANT_URL` settings introduced by newer versions of `ciso-assistant-community` inside that `handle { ... }` block.
   - Keep `$$` escaping for `$CISO_ASSISTANT_URL` and `$ORCHESTRATOR_UPSTREAM` so Docker Compose passes literal `$VAR` into `sh -c`.

### Reference `caddy` Service Block

```yaml
  caddy:
    networks: [default, mcp]
    container_name: caddy
    image: caddy:2.11.4
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      - CISO_ASSISTANT_URL=https://localhost:8443
      - ORCHESTRATOR_UPSTREAM=host.docker.internal:5000
    depends_on:
      backend:
        condition: service_healthy
    restart: unless-stopped
    ports:
      - 127.0.0.1:8443:8443
    volumes:
      - ./db/caddy:/data/caddy
    command: |
      sh -c 'echo $$CISO_ASSISTANT_URL "{
      redir /orchestrator /orchestrator/ 308
      handle_path /orchestrator/* {
        reverse_proxy $$ORCHESTRATOR_UPSTREAM {
          header_up X-Forwarded-Prefix /orchestrator
          flush_interval -1
        }
      }
      handle {
        reverse_proxy /api/* backend:8000
        reverse_proxy /mcp* mcp:8001 {
          header_up -Cookie
          header_down -Set-Cookie
          header_down -Service-Worker-Allowed
          header_down Content-Security-Policy sandbox
          header_down X-Content-Type-Options nosniff
        }
        reverse_proxy /* frontend:3000
      }
      tls internal
      }" > Caddyfile && caddy run'
```

*(Keep whatever `image:`, `ports:`, `CISO_ASSISTANT_URL`, and `handle { ... }` upstream routes match your current `ciso-assistant-community` version.)*

---

## Step 2 — Reload the Caddy Container

Recreate only the `caddy` container so the backend and frontend stay up without interruption:

```bash
cd ../ciso-assistant-community
docker compose up -d --force-recreate --no-deps caddy
```

Confirm the generated `Caddyfile` inside the container:

```bash
docker exec caddy cat Caddyfile
docker logs --tail 25 caddy
```

---

## Step 3 — Start the Orchestrator

The orchestrator is already configured in this repository to work behind Caddy:
- `web/app.py`: reads and validates `X-Forwarded-Prefix` (ignoring unsafe values like `//...` or schemes) and sets `X-Accel-Buffering: no` on the SSE task stream.
- `web/templates/index.html`: prefixes all orchestrator API, SSE, and backup download URLs through `apiUrl(...)` using `API_PREFIX`. *(When adding new endpoints to `index.html`, always route them through `apiUrl(...)` or `startTaskPost(...)`.)*
- `web_app.py` and `main.py`: bind to `0.0.0.0:5000` by default so the containerized Caddy instance can reach the host on port `5000`.

Launch the orchestrator as usual:

```bash
python3 main.py --web
# or
python3 web_app.py
```

> **Optional stricter binding:** If you enable a host firewall or want to avoid binding on LAN interfaces, bind only to the Docker host-gateway interface (typically `172.17.0.1`):
> ```bash
> python3 web_app.py --host 172.17.0.1 --port 5000
> ```
> (Note: direct `http://127.0.0.1:5000` will not listen when bound solely to `172.17.0.1`, but `https://localhost:8443/orchestrator/` will work.)

---

## Per-User Authentication & RBAC (Local Accounts & Entra ID SSO)

Because Caddy serves `/orchestrator/` on the **same origin** as CISO Assistant, the browser automatically sends CISO Assistant's `token` session cookie (`Path=/`) to the orchestrator — identically for **local accounts** (test instance) and **Microsoft Entra ID SSO** (production instance).

### How It Works
1. Unauthenticated visits to `/orchestrator/` redirect (`302`) to `/login?next=%2Forchestrator%2F`, letting CISO Assistant complete local login or Entra ID SSO (with your existing MFA & Conditional Access) and redirect right back to `/orchestrator/`.
2. The orchestrator validates the user's `token` cookie (or `Authorization: Token <...>` header) via `GET /api/iam/current-user/` and runs **all CISO Assistant API calls and background tasks** under **that authenticated user's exact CISO Assistant permissions and audit identity**.
3. Caches (`/api/status`, paginated API reads) and background tasks (`/api/tasks`, SSE log streams, queue actions) are strictly **isolated per user** so users never see another user's data or tasks.
4. Local-server / global-admin endpoints (Backups, Framework Snapshots, Framework Load/Unload, global SbD governance mode changes) enforce `is_admin == true` (`403 Forbidden` for non-admin users).
5. Clicking **Sign Out** in the orchestrator header evicts local caches and submits `POST /logout` to CISO Assistant, triggering full local or Entra ID IdP logout.

### Authentication Modes (`ORCHESTRATOR_AUTH_MODE` / `--auth-mode`)

| Mode | Behavior | Recommended For |
| :--- | :--- | :--- |
| `auto` *(default)* | Enforces per-user CISO Assistant session whenever proxied (`X-Forwarded-Prefix`), on non-loopback requests, or whenever a `token` cookie / `Authorization` header is present. Falls back to `keys.py` `API_TOKEN` only for direct loopback dev (`http://127.0.0.1:5000`). | Local test instance (supports both Caddy per-user session and direct dev). |
| `session` | **Strictly** requires a valid CISO Assistant user session on every request. Never uses `keys.py` `API_TOKEN` (in production, `keys.py` is not even needed — set `CISO_ASSISTANT_URL=https://ciso.company.com`). | **Production (Entra ID SSO)**. |
| `api_key` | Legacy single-key mode using `keys.py` `API_TOKEN`. | Isolated offline debugging only. |

**Production launch example (Entra ID SSO, no static admin API key required):**
```bash
export CISO_ASSISTANT_URL="https://ciso.company.com"
export ORCHESTRATOR_AUTH_MODE="session"
python3 web_app.py --host 172.17.0.1 --port 5000 --auth-mode session
# or:
python3 main.py --web --web-host 172.17.0.1 --web-port 5000 --web-auth-mode session
```

---

## Step 4 — Verification Checklist

With both `ciso-assistant-community` and the orchestrator running, verify every route:

```bash
# 1. CISO Assistant frontend (expect 200)
curl -sk -o /dev/null -w "%{http_code}\n" https://localhost:8443/

# 2. CISO Assistant backend health (expect 200 + {"status":"ok"})
curl -sk https://localhost:8443/api/health/

# 3. Trailing-slash redirect (expect 308 -> /orchestrator/)
curl -sk -I https://localhost:8443/orchestrator | grep -iE "^(HTTP/|location:)"

# 4. Unauthenticated orchestrator access redirects to CISO Assistant login (expect 302 -> /login?next=%2Forchestrator%2F)
curl -sk -I https://localhost:8443/orchestrator/ | grep -iE "^(HTTP/|location:)"

# 5. Authenticated orchestrator UI with injected prefix (pass a valid CISO Assistant user token cookie)
curl -sk -b "token=<YOUR_USER_TOKEN>" https://localhost:8443/orchestrator/ | grep "const API_PREFIX"

# 6. Authenticated orchestrator identity & status through Caddy
curl -sk -b "token=<YOUR_USER_TOKEN>" https://localhost:8443/orchestrator/api/auth/me
curl -sk -b "token=<YOUR_USER_TOKEN>" https://localhost:8443/orchestrator/api/status | head -c 200
```

Run the Web UI unit tests (including `X-Forwarded-Prefix` coverage):

```bash
python3 -m unittest tests.test_web_ui -v
```

---

## Troubleshooting

- **`502 Bad Gateway` on `/orchestrator/`**
  1. Confirm the orchestrator is running (`ss -tlnp | grep 5000`).
  2. Confirm it is **not** bound exclusively to `127.0.0.1:5000` (a Docker container cannot reach host loopback `127.0.0.1`; bind to `0.0.0.0` or `172.17.0.1`).
  3. If `ufw` or another firewall is enabled on the host, allow TCP port `5000` from the Docker bridge subnet (e.g., `sudo ufw allow in on br-+ to any port 5000 proto tcp` / `docker0`).
  4. Verify `host.docker.internal` resolves inside Caddy: `docker exec caddy getent hosts host.docker.internal`.
- **Orchestrator UI loads, but API requests fail with `404` or `401`**
  - Check `curl -sk https://localhost:8443/orchestrator/ | grep API_PREFIX`. It must output `const API_PREFIX = "/orchestrator";`. If it is `""`, confirm `header_up X-Forwarded-Prefix /orchestrator` is present in the Caddyfile.
- **Live task logs hang or appear in bursts instead of streaming**
  - Confirm `flush_interval -1` is set inside `reverse_proxy $ORCHESTRATOR_UPSTREAM { ... }` in Caddy.
