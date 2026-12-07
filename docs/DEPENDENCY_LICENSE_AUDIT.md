# Cicada Project — Dependency License Audit

**Date:** 26 May 2026
**License:** Apache-2.0 (Open Source Edition)
**Status:** No strong copyleft (GPL/AGPL) dependencies detected in audited manifests

---

## Summary

All dependencies across the entire project use **permissive licenses** (MIT, BSD, Apache-2.0, ISC) compatible with Apache-2.0 open-source distribution. A single LGPL dependency exists (psycopg2-binary) with a linking exception that makes it safe for downstream distribution.

**No GPL, AGPL, or strong copyleft dependencies were found in any component.**

---

## Go Dependencies

**Audited modules:** Sentry Gateway, Licensing Authority, Shadow Sandbox

**Direct dependencies (14 total):**

| Module | Dependency | License | Safe? |
|--------|-----------|---------|-------|
| Sentry Gateway | github.com/cloudflare/circl v1.6.3 | BSD-3-Clause | Yes |
| Sentry Gateway | github.com/go-chi/chi/v5 v5.0.11 | MIT | Yes |
| Sentry Gateway | github.com/golang-jwt/jwt/v5 v5.2.0 | MIT | Yes |
| Sentry Gateway | github.com/gorilla/websocket v1.5.1 | BSD-2-Clause | Yes |
| Sentry Gateway | github.com/jackc/pgx/v5 v5.5.1 | MIT | Yes |
| Sentry Gateway | github.com/open-policy-agent/opa v0.60.0 | Apache-2.0 | Yes |
| Sentry Gateway | github.com/redis/go-redis/v9 v9.4.0 | BSD-2-Clause | Yes |
| Sentry Gateway | go.opentelemetry.io/otel v1.43.0 | Apache-2.0 | Yes |
| Sentry Gateway | go.opentelemetry.io/otel/trace v1.43.0 | Apache-2.0 | Yes |
| Sentry Gateway | golang.org/x/net v0.25.0 | BSD-3-Clause | Yes |
| Sentry Gateway | golang.org/x/oauth2 v0.36.0 | BSD-3-Clause | Yes |
| Sentry Gateway | modernc.org/sqlite v1.28.0 | BSD-3-Clause | Yes |
| Licensing Authority | github.com/cloudflare/circl v1.6.3 | BSD-3-Clause | Yes |
| Shadow Sandbox | github.com/mattn/go-sqlite3 v1.14.22 | MIT | Yes |

**Indirect/transitive:** ~60+ unique dependencies all under MIT, BSD-2/3, or Apache-2.0.

**GPL/AGPL flagged:** None.

---

## Python Dependencies

**Audited modules:** Verification Swarm, Saga Executor, Cicada SDK

| Package | Version | License | Safe? |
|---------|---------|---------|-------|
| langgraph | >=0.0.26 | MIT | Yes |
| redis | >=5.0.1 | MIT | Yes |
| openai | >=1.12.0 | Apache-2.0 | Yes |
| numpy | >=1.24.0 | BSD-3-Clause | Yes |
| psycopg2-binary | >=2.9.9 | **LGPL** (linking exception) | Yes |
| cryptography | >=42.0.0 | Apache-2.0 / BSD-3-Clause | Yes |
| fastapi | >=0.115.0 | MIT | Yes |
| uvicorn | >=0.34.0 | BSD-3-Clause | Yes |
| pydantic | >=2.5.0 | MIT | Yes |
| requests | >=2.31.0 | Apache-2.0 | Yes |
| pandas | >=2.2.0 | BSD-3-Clause | Yes |
| pyarrow | >=15.0.0 | Apache-2.0 | Yes |
| boto3 | >=1.34.0 | Apache-2.0 | Yes |
| pyyaml | >=6.0 | MIT | Yes |
| jsonschema | >=4.17.0 | MIT | Yes |
| langchain-core | >=0.1.0 | MIT | Yes |
| crewai | >=0.1.0 | MIT | Yes |

**GPL/AGPL flagged:** Only psycopg2-binary (LGPL with linking exception — safe as a dynamically-linked C extension).

---

## Node.js Dependencies

**Audited modules:** Dashboard, Developer Portal, Gateway Portal, Landing Page, Master Admin Panel

| Portal | Dependencies | Licenses | Safe? |
|--------|-------------|----------|-------|
| Dashboard | next, react, react-dom, three, react-globe.gl, @simplewebauthn, react-markdown, remark-gfm, @tailwindcss/typography | MIT | Yes |
| Developer Portal | next, react, react-dom, js-yaml, react-qr-code | MIT | Yes |
| Gateway Portal | next, react, react-dom, d3, d3-sankey | MIT, ISC | Yes |
| Landing Page | next, react, react-dom | MIT | Yes |
| Master Admin Panel | next, react, react-dom, react-qr-code | MIT | Yes |

Internal workspace package `@cicada/ui` is licensed under Apache-2.0.

**GPL/AGPL flagged:** None.

---

## Flutter/Dart Dependencies

**Audited modules:** Aegis Companion App, Sentinel App

| Package | License | Safe? | Used by |
|---------|---------|-------|---------|
| flutter | BSD-3-Clause | Yes | Both |
| cryptography | BSD-3-Clause / Apache-2.0 | Yes | Both |
| flutter_secure_storage | BSD-3-Clause | Yes | Both |
| local_auth | BSD-3-Clause | Yes | Both |
| flutter_bloc | MIT | Yes | Both |
| mobile_scanner | MIT | Yes | Both |
| http | BSD-3-Clause | Yes | Both |
| dio | MIT | Yes | Aegis |
| google_fonts | BSD-3-Clause | Yes | Aegis |
| shimmer | MIT | Yes | Aegis |
| firebase_core | BSD-3-Clause | Yes | Aegis |
| firebase_messaging | BSD-3-Clause | Yes | Aegis |
| flutter_local_notifications | BSD-3-Clause | Yes | Aegis |
| flutter_soloud | MIT | Yes | Aegis |
| sqflite | BSD-3-Clause | Yes | Aegis |
| path_provider | BSD-3-Clause | Yes | Aegis |
| connectivity_plus | BSD-3-Clause | Yes | Aegis |
| intl | BSD-3-Clause | Yes | Aegis |
| shared_preferences | BSD-3-Clause | Yes | Aegis |
| device_info_plus | BSD-3-Clause | Yes | Aegis |
| cupertino_icons | MIT | Yes | Both |

**GPL/AGPL flagged:** None.

---

## PHP (Composer) Dependencies

**Audited module:** Core API

| Package | License | Safe? |
|---------|---------|-------|
| laravel/framework | MIT | Yes |
| laravel/sanctum | MIT | Yes |
| laravel/socialite | MIT | Yes |
| laravel/tinker | MIT | Yes |
| barryvdh/laravel-dompdf | LGPL | Yes (LGPL, safe for linking) |
| darkaonline/l5-swagger | MIT | Yes |

**GPL/AGPL flagged:** barryvdh/laravel-dompdf (LGPL — safe for use as a library dependency).

---

## Overall Verdict

**License type breakdown:**
| License | Count | Risk |
|---------|-------|------|
| MIT | ~40 | None |
| BSD-2/3-Clause | ~35 | None |
| Apache-2.0 | ~35 | None |
| ISC | 2 | None |
| LGPL (with linking exception) | 2 (psycopg2-binary, laravel-dompdf) | Safe for dynamic linking / library use |
| GPL / AGPL | 0 | None |

**Continuous Verification:**
1. Run `go-licenses check ./...` and `npx license-checker --production` in CI when adding new dependencies.
2. Root `LICENSE` file defines the Apache-2.0 open-source license terms for the repository.