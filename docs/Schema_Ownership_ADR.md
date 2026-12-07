# ADR-001: Hybrid Relational Schema & Table Ownership Model

**Status:** Accepted & Enforced  
**Date:** June 2026 (Iteration 20 Baseline)  
**Context:** Multi-language hybrid architecture (Go Sentry Gateway + Laravel Core API)

---

## 1. Context & Architectural Challenge

Cicada uses two services that share a PostgreSQL cluster:
1. **Sentry Gateway (Go):** HTTP and MCP policy proxy executing the 15-stage request lifecycle.
2. **Core API (Laravel/PHP):** Management control plane, developer portal backchannel, organisation management, and OAuth 2.0 / CIBA workflows.

Because both services interact with the same PostgreSQL cluster, an uncoordinated schema risks migration lock contention, conflicting column definitions, and cross-framework coupling.

---

## 2. Decision: Strict Namespace & Table Ownership Isolation

To keep Go data-plane queries decoupled from Laravel Eloquent migrations in the Core API, database tables are partitioned into two namespaces:

### A. The `sentry` Schema Namespace (Go Owned)
- **Primary Owner:** `Sentry_Gateway` (`go-pgxpool`)
- **Key Tables:** `sentry.action_ledger`, `sentry.token_usage_logs`, `sentry.agent_rate_meters`, `sentry.active_policies`
- **Ownership Rule:** The Go gateway manages DDL migrations in `active_migrations/*.sql`. The Laravel Core API reads `sentry.action_ledger` as read-only audit signal data.

### B. The `public` Schema Namespace (Laravel Owned)
- **Primary Owner:** `Core_API` (`Laravel Eloquent Migrations`)
- **Key Tables:** `public.users`, `public.tenants`, `public.agents`, `public.agent_keys`, `public.ciba_requests`
- **Ownership Rule:** Laravel manages DDL migrations for user identity, team membership, and API credential provisioning. Go accesses `public.agents` and `public.agent_keys` via high-speed, read-only Redis caches with PostgreSQL fallbacks.

---

## 3. Benefits & Trade-Offs

- **Zero Migration Collisions:** Go service deployments never lock Laravel migration tables.
- **Fail-Closed Isolation:** If the Laravel control plane is offline, the Sentry Gateway continues enforcing network security policies using local Redis cached states.
- **Non-Blocking Audit Trail:** High-velocity audit logs in `sentry.action_ledger` do not contend with user session locks in `public.users`.
