# Operator Dashboard

The Operator Dashboard is the internal admin interface for the Cicada platform. Built with Next.js 15, it provides real-time visibility into platform KPIs, agent telemetry, and operational metrics.

## Port

**3000**

## Features

- **KPI Cards** — live metrics: active agents, pending holds, throughput, risk scores
- **Agent Registry** — registered agents with trust tiers, scope entitlements, and status
- **Telemetry** — real-time agent activity monitoring
- **Action Ledger** — searchable audit trail of all agent actions
- **Threat Intelligence** — aggregated threat signals and anomaly detection

## Data Sources

The dashboard fetches data exclusively from the Core API:

| Endpoint | Purpose |
|----------|---------|
| `GET /api/v1/dashboard/summary` | KPI aggregates |
| `GET /api/v1/agents` | Agent list |
| `GET /api/v1/admin/ciba/pending` | Pending HITL holds |
| `GET /api/v1/admin/threat-signals` | Threat feed |

## Run

```bash
cd dashboard
npm install
npm run build
npm start
```

Or via the fleet startup script:

```bash
./start_fleet.sh
```

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `NEXT_PUBLIC_CORE_API_URL` | `http://localhost:8000` | Core API endpoint |
| `PORT` | `3000` | Dashboard listen port |

## Security configuration (required)

| Variable | Scope | Purpose |
|---|---|---|
| `OPERATOR_SESSION_SECRET` | server-only, ≥32 chars | HS256 key for the `operator_session` cookie. Middleware verifies signature + `exp` with Web Crypto and **denies everything** if unset. Generate: `openssl rand -hex 32`. |
| `OPERATOR_API_KEY` | server-only | Core API operator key. Attached by the server-side proxy `/api/operator/[...path]`; **never** exposed to the browser (`NEXT_PUBLIC_OPERATOR_KEY` is no longer read). |
| `CORE_API_INTERNAL_URL` | server-only (optional) | Core API base URL used by the proxy (falls back to `NEXT_PUBLIC_CORE_API_URL`). |
| `OPERATOR_ALLOW_BOOTSTRAP_ENROLLMENT` | server-only (optional) | Set to `true` **only** for first-time hardware-key enrollment; otherwise `/api/webauthn/register/*` requires a valid session. |

Browser code calls `operatorFetch(...)`, which rewrites Core API URLs to `/api/operator/api/v1/...`; the proxy verifies the session cookie before adding the operator key.
