# Caddy Reverse Proxy Guide (Same Hostname & Port as Live CISO Assistant)

This guide documents how the **CISO Assistant Orchestrator Web UI** runs alongside a live CISO Assistant instance under the **same hostname and port** (`/orchestrator/`), either:
- **Docker Compose Sidecar (Recommended):** Built from `Dockerfile` and run as an `orchestrator` container on the same Docker network as `backend`, `frontend`, and `caddy` (communicating with `http://backend:8000` internally while exposing public HTTPS links via `CISO_ASSISTANT_PUBLIC_URL`).
- **Host Process Behind Caddy:** Run directly via `python3 web_app.py` on the Docker host (`host.docker.internal:5000`).

---

## Docker Compose Sidecar Deployment (Recommended)

The repository includes `Dockerfile`, `.dockerignore`, `requirements.txt`, and `wsgi.py` (Gunicorn with `--workers 1 --threads 8 --timeout 0` so in-memory task state and SSE log streams work cleanly under a read-only non-root container).

### Key Environment Variables (Sidecar Mode)

| Variable | Prod (Entra ID SSO) Example | Non-Prod (No Entra ID) Example | Purpose |
| :--- | :--- | :--- | :--- |
| `CISO_ASSISTANT_INTERNAL_URL` | `http://backend:8000` | `http://backend:8000` | **Same on both.** Internal Docker URL for orchestrator-to-Django API calls (avoids hairpin NAT/TLS). |
| `CISO_ASSISTANT_PUBLIC_URL` | `https://ciso-assistant.laredoute.io` | `https://<nonprod-host>` *(or `https://localhost:8443`)* | **Must differ.** Browser-facing URL used for UI links, login/logout fallbacks, and status display. |
| `CISO_ASSISTANT_URL` | `https://ciso-assistant.laredoute.io` | `https://<nonprod-host>` *(or `https://localhost:8443`)* | **Must differ.** Standard CISO Assistant URL (fallback for both internal and public URLs). |
| `ORCHESTRATOR_AUTH_MODE` | `session` | `session` *(or `auto` for host dev)* | **Same in Docker sidecar.** Enforces per-user CISO Assistant session cookies (works for both Entra ID SSO and local accounts); no `keys.py` required. |
| `ORCHESTRATOR_TRUST_PROXY_HOST` | `true` | `true` | **Same behind Caddy.** Trusts `X-Forwarded-Host` from Caddy for CSRF origin validation (normalizes default `:443`/`:80` ports while preserving non-standard ports like `:8443`). |
| `ORCHESTRATOR_SSO_LOGIN` | `true` *(or `auto` / `false` if Caddy redirects `/login`)* | `false` *(or `auto`)* | **Optional.** Controls unauthenticated login redirects: `false` (default) redirects to `/login?next=/orchestrator/`; `true` appends `?sso&next=/orchestrator/` directly; `auto` queries `/api/settings/sso/info/` and appends `sso` only when enabled in CISO Assistant. |
| `ORCHESTRATOR_BACKUP_DIR` | `/app/backups` | `/app/backups` | **Same on both.** Writable backup volume mount inside the container. |

---

## Production (Entra ID SSO) vs. Non-Production (Local Accounts, No Entra ID)

The **orchestrator Docker image and Python codebase are 100% identical** for both environments. Both Entra ID SSO and CISO Assistant local login issue the same `token` Knox cookie on `Path=/`, which the orchestrator validates via `GET /api/iam/current-user/` (automatically displaying **Entra ID SSO** when `is_sso=true` and **CISO Session** for local accounts).

However, **the `docker-compose.yml` and Caddyfile cannot be copied verbatim from prod to non-prod**. The table below lists every setting that stays the same vs. every setting that **must** differ:

| Component / Setting | Production (with Entra ID SSO) | Non-Production (without Entra ID) | What breaks if copied verbatim to Non-Prod |
| :--- | :--- | :--- | :--- |
| **Orchestrator image & code** | Same `Dockerfile` / `wsgi:app` | Same `Dockerfile` / `wsgi:app` | Nothing — works identically on both. |
| **`orchestrator` env: `CISO_ASSISTANT_INTERNAL_URL`** | `http://backend:8000` | `http://backend:8000` | Nothing — same Docker network service name. |
| **`orchestrator` env: `ORCHESTRATOR_AUTH_MODE`** | `session` | `session` | Nothing — `session` validates both local and SSO Knox cookies. |
| **`orchestrator` env: `ORCHESTRATOR_TRUST_PROXY_HOST`** | `true` | `true` | Nothing — required behind Caddy on both. |
| **`orchestrator` env: `CISO_ASSISTANT_PUBLIC_URL` & `CISO_ASSISTANT_URL`** | `https://ciso-assistant.laredoute.io` | `https://<nonprod-host>` *(include `:port` if non-443)* | UI "Open in CISO Assistant" links and fallback login/logout URLs point to **production**. |
| **`backend` & `huey` env: `ALLOWED_HOSTS`, `CISO_ASSISTANT_URL`** | `backend,ciso-assistant.laredoute.io` / prod URL | `backend,<nonprod-host>` / non-prod URL | Django rejects requests (`400 DisallowedHost`) or generates prod URLs. |
| **`frontend` env: `PUBLIC_BACKEND_API_EXPOSED_URL`, `ORIGIN`** | `https://ciso-assistant.laredoute.io/api` / prod URL | `https://<nonprod-host>/api` / non-prod URL | SvelteKit CSRF origin checks fail and API calls target prod. |
| **Caddy `@loginPlain` & `@loginWithQuery` redirects (`/login` → `/login?sso`)** | **Required** (auto-redirects `/login` and `/login?next=/orchestrator/` to Entra ID SSO) | **MUST BE REMOVED** | Every login attempt (including unauthenticated `/orchestrator/` redirects) is forced to `?sso` (and to the prod domain), breaking local login. |
| **Caddy `header_up Host` & `header_up X-Forwarded-Host`** | Hardcoded `ciso-assistant.laredoute.io` (needed when behind an upstream proxy/LB) | **Match non-prod `host[:port]`**, or **omit** both headers so Caddy forwards the incoming `Host` automatically | Every `POST`/`PUT`/`PATCH`/`DELETE` in the orchestrator fails with **`403 Cross-origin request rejected (CSRF protection)`** because `Origin` (`<nonprod-host[:port]>`) will not match `X-Forwarded-Host` (`ciso-assistant.laredoute.io`). |
| **Caddy port & TLS certs** | `443:443` + `tls /etc/caddy/cert.pem /etc/caddy/key.pem` | Non-prod port (`443:443` or `8443:8443`) + non-prod certs or `tls internal` | Cert hostname mismatch or port conflict. |

### Reference Sidecar `docker-compose.yml` Snippets

#### 1. Production (Entra ID SSO — `https://ciso-assistant.laredoute.io`)

```yaml
  orchestrator:
    container_name: orchestrator
    build:
      context: ../ciso-assistant
      dockerfile: Dockerfile
    depends_on:
      backend:
        condition: service_healthy
    restart: unless-stopped
    environment:
      - CISO_ASSISTANT_INTERNAL_URL=http://backend:8000
      - CISO_ASSISTANT_PUBLIC_URL=https://ciso-assistant.laredoute.io
      - CISO_ASSISTANT_URL=https://ciso-assistant.laredoute.io
      - ORCHESTRATOR_AUTH_MODE=session
      - ORCHESTRATOR_TRUST_PROXY_HOST=true
      - ORCHESTRATOR_BACKUP_DIR=/app/backups
      - LOG_LEVEL=INFO
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev
    volumes:
      - orchestrator_backups:/app/backups
    user: "1001:1001"
```

Caddyfile (keeps `@loginPlain` / `@loginWithQuery` SSO redirects):
```caddy
:443 {
  tls /etc/caddy/cert.pem /etc/caddy/key.pem

  # Force Entra ID SSO on /login (preserving ?next=/orchestrator/ and allowing ?local=1 escape hatch)
  @loginPlain {
    method GET
    path /login /login/
    query ""
  }
  redir @loginPlain https://ciso-assistant.laredoute.io/login?sso 302

  @loginWithQuery {
    method GET
    path /login /login/
    not query sso=*
    not query local=*
  }
  redir @loginWithQuery https://ciso-assistant.laredoute.io/login?sso&{http.request.uri.query} 302

  redir /orchestrator /orchestrator/ 308
  handle_path /orchestrator/* {
    reverse_proxy orchestrator:5000 {
      header_up Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-Prefix /orchestrator
      flush_interval -1
    }
  }

  handle {
    reverse_proxy /api* backend:8000 {
      header_up Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Proto https
    }
    reverse_proxy /* frontend:3000 {
      header_up Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Host ciso-assistant.laredoute.io
      header_up X-Forwarded-Proto https
    }
  }
}
```

#### 2. Non-Production (Local Accounts Only, No Entra ID)

Update `CISO_ASSISTANT_PUBLIC_URL` and `CISO_ASSISTANT_URL` on `orchestrator` (as well as `ALLOWED_HOSTS`, `CISO_ASSISTANT_URL`, `PUBLIC_BACKEND_API_EXPOSED_URL`, and `ORIGIN` on `backend`/`huey`/`frontend`) to your non-prod URL (e.g. `https://ciso-nonprod.example.com` or `https://localhost:8443`).

Caddyfile (**no** `@loginPlain` / `@loginWithQuery` SSO redirects, and **no** hardcoded prod `Host`/`X-Forwarded-Host`):
```caddy
# Use :443 with non-prod certs, or https://localhost:8443 with `tls internal`
:443 {
  tls /etc/caddy/cert.pem /etc/caddy/key.pem   # or `tls internal` on local dev

  redir /orchestrator /orchestrator/ 308
  handle_path /orchestrator/* {
    reverse_proxy orchestrator:5000 {
      # Do NOT hardcode prod Host/X-Forwarded-Host here: Caddy forwards the client's
      # Host[:port] automatically so CSRF Origin == X-Forwarded-Host matches even on :8443.
      header_up X-Forwarded-Prefix /orchestrator
      flush_interval -1
    }
  }

  handle {
    reverse_proxy /api* backend:8000
    reverse_proxy /* frontend:3000
  }
}
```

> **Tip (Non-standard ports & CSRF):** If non-prod is served on a non-443 port (e.g. `https://localhost:8443`), omitting `header_up Host` and `header_up X-Forwarded-Host` lets Caddy preserve `localhost:8443`, matching the browser's `Origin: https://localhost:8443` header. If you must set `header_up X-Forwarded-Host` explicitly behind another reverse proxy, always include the `:port` when non-443.

### Start / Rebuild the Sidecar & Caddy

```bash
cd ../ciso-assistant-community
docker compose up -d --build --no-deps orchestrator
docker compose up -d --force-recreate --no-deps caddy
```

Verify container health and routing:

```bash
docker compose ps orchestrator caddy
docker exec orchestrator python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:5000/health').read().decode())"
```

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
