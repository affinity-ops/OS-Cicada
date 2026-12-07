# Architectural Specification: The Cicada P2P Gossip Mesh

**A Self-Hosted P2P Quarantine & Threat-Signal Gossip Mesh for Autonomous AI Agents**

**Author:** Patrick Matthews (ASAI / Affinity Ops, UK — `info@affinitysmartai.co.uk`)  
**Document Status:** Architectural Specification — Core Gossip & Directory Implemented in `Sentry_Gateway/internal/gossip`, `internal/threatintel`, and `Mesh_Directory`  
**Cross-reference:** See [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) and [`docs/PATH_DEPENDENT_ARCHITECTURE_v3.md`](./PATH_DEPENDENT_ARCHITECTURE_v3.md)

> [!NOTE]
> Lock-free `sync/atomic.Pointer` quarantine reads (`internal/gossip`), SHA-256-fingerprinted threat indicators (`internal/threatintel`), and the `Mesh_Directory` peer discovery service are implemented and unit-tested. When a peer registry (`CICADA_GOSSIP_PEERS_CONFIG`) is configured with peer public keys, gossip quarantine batches are dual-signed per node with classical `Ed25519` and NIST FIPS 204 `ML-DSA` (`internal/gossip/peer.go`); otherwise nodes authenticate batches with a shared HMAC secret (`CICADA_GOSSIP_SECRET`). Benchmark figures and scope boundaries are documented in [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) and [Zenodo v3.1](https://doi.org/10.5281/zenodo.24053801).

---

## Abstract

When autonomous AI agents execute tool calls against external APIs, stateless identity checks and LLM-based content filters are insufficient on their own: probabilistic prompt wrappers operate in the same semantic space as the inputs they inspect and can be bypassed by adaptive prompt injection. This document specifies Cicada's self-hosted, single-tenant proxy topology and peer-to-peer (P2P) gossip mesh.

Instead of routing agent traffic through a centralised multi-tenant SaaS proxy, each organisation runs its own gateway node so prompts, credentials, and audit records stay inside the operator's infrastructure boundary. Threat signals can optionally be exchanged across peers as SHA-256 structural fingerprints rather than raw payloads. The sections below describe the local gateway topology, the P2P gossip protocol, operational tradeoffs, and peer attestation mechanics.

---

## 1. Introduction

Early AI integrations were limited to interactive chat sessions. Modern agent workflows issue multi-step API calls, invoke tools, and execute generated code against internal and external systems. Static perimeter firewalls cannot easily evaluate these actions because the risk depends on action sequence, data provenance, and tool parameters rather than static packet signatures.

```
[Agent Runtime] ──► [Probabilistic Semantic Space] ──► [Target Systems]
                          │ (Susceptible to prompt injection)
                          ▼
                  [LLM Filter Wrapper] (Bypassable)
```

Using a second LLM as a runtime filter adds latency and remains susceptible to indirect prompt injection and adaptive rephrasing. Cicada instead places an out-of-band Go proxy in front of tool and LLM calls to enforce deterministic capability scopes, taint rules, and human-approval gates locally, while keeping traffic inside the operator's own deployment boundary.

```
[Agent Runtime] ──► [Local Sentry Gateway] ──► [Target Systems]
                          │ (Deterministic & Heuristic Controls)
                          ▼
                  [Local Policy, Taint & Scan Layers]
                          │
            (SHA-256 Fingerprint Gossip)
                          ▼
               [Peer Gossip Mesh]
```

---

## 2. Decentralised Topology

The Cicada deployment topology is split into two components: the Local Sentry Gateway and the Peer-to-Peer (P2P) Gossip Mesh.

```
+------------------------------------------------------------+
|                  OPERATOR BOUNDARY (Node A)                |
|                                                            |
|  [Agent Cluster] ──► [Local Sentry Gateway] ──► [Target]   |
|                                │                           |
|                                ▼                           |
|                      [Local State & Cache]                 |
+------------------------------------------------------------+
                                 ▲
                                 │  (Signed SHA-256 Gossip)
                                 ▼
+------------------------------------------------------------+
|                  OPERATOR BOUNDARY (Node B)                |
|                                                            |
|  [Agent Cluster] ──► [Local Sentry Gateway] ──► [Target]   |
|                                │                           |
|                                ▼                           |
|                      [Local State & Cache]                 |
+------------------------------------------------------------+
```

### 2.1 The Local Sentry Gateway

Each organisation deploys and hosts its own Sentry instance as an on-premises or single-tenant VPC proxy.

* **Local Data Residency:** Prompts, user identities, and execution traces remain within the operator's infrastructure boundary.
* **Header Stripping & Vault Primitives:** Client `Authorization` and `X-Cicada-*` headers are stripped before upstream forwarding. (`internal/auth/kms_proxy.go` provides AES-256-GCM envelope vault primitives; see [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) §3 for wiring details.)

### 2.2 The Interconnected P2P Mesh

Rather than streaming raw payloads to a central inspection service, Sentry nodes can exchange authenticated quarantine updates and SHA-256 threat fingerprints peer-to-peer.

* **Hashed Indicators of Compromise (IoCs):** When Node A records a flagged pattern or quarantine event, it extracts a SHA-256 structural fingerprint rather than forwarding raw prompt text.
* **Fingerprint-Only Threat Broadcasts:** Node A broadcasts the signed quarantine update or SHA-256 fingerprint across configured peers (`internal/gossip`, `internal/threatintel`). Note: these are cryptographic hash fingerprints, not zero-knowledge proof systems.
* **Local Enforcement:** Receiving nodes verify the sender's signature against the configured peer registry (or shared HMAC secret) and apply the update to their local atomic quarantine map without receiving the originating payload text.

---

## 3. Conceptual Service Decomposition

The repository is structured as a multi-service stack (Go for `Sentry_Gateway`, `Mesh_Directory`, `Shadow_Sandbox`, and `Licensing_Authority`; PHP/Laravel for `Core_API`; Python for `Verification_Swarm`, `Saga_Executor`, and SDK; Next.js/TypeScript for the web portals; Flutter/Dart for the mobile apps). For the exact implemented 15-stage gateway lifecycle and 9-layer `pipeline.Evaluate` mapping, see [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) §1.

### Core Flow Layers

```
[Inbound Request]
       │
       ▼
 1. [Ingress Proxy] ───────► 2. [Token Budgeteer]
       │                            │
       ▼                            ▼
 3. [Intent Evaluator] ────► 4. [Capability Gate]
       │                            │
       ▼                            ▼
 5. [CIBA Last-Hop]   ───────► 6. [Canary Engine]
       │                            │
       ▼                            ▼
 7. [Jaccard L7 Filter] ───► 8. [State Synchronization]
       │                            │
       ▼                            ▼
 9. [Egress Proxy] ────────► 10. [Trace Extractor]
       │                            │
       ▼                            ▼
11. [Verification Swarm] ──► 12. [Gossip Conductor]
       │                            │
       ▼                            ▼
13. [Vault Controller] ────► 14. [Schema Migrator]
                                    │
                                    ▼
                             [Target System]
```

1. **Ingress Proxy:** Intercepts all raw agent HTTP requests and server-sent event (SSE) streams.
2. **Token Budgeteer:** Evaluates real-time rate limits, financial spend quotas, and token velocities per agent.
3. **Intent Evaluator:** Generates local semantic vectors using a lightweight, hardware-accelerated embedding model (nomic-embed-text) to classify agent intent against forbidden boundaries.
4. **Capability Gate:** Analyzes structural tool calls for destructive command flags (e.g., file system wipes or bulk drops).
5. **CIBA Last-Hop Handler:** Halts execution for high-impact payloads, sending out-of-band biometric approval requests using Client Initiated Backchannel Authentication (CIBA) to authorized human operators.
6. **Canary Engine:** Injects and monitors decoy variables (honeytokens) within the environment to flag unauthorized data discovery.
7. **Jaccard L7 Filter:** Computes deterministic token-overlap comparisons against historical attack footprints to catch variations of known injections instantly.
8. **State Synchronization Engine:** Updates the local, in-memory Last-Write-Wins (LWW-Element-Set) Conflict-Free Replicated Data Type (CRDT) to track systemic state across internal nodes.
9. **Egress Proxy:** Strips internal tokens, appends authorized destination credentials from the secure vault, and routes clean payloads to targeted APIs.
10. **Trace Extractor:** Buffers and evaluates response payloads or chunked transfer streams to prevent exfiltration anomalies.
11. **Verification Swarm:** Coordinates asynchronous, secondary verifications across a pool of isolated micro-models for borderline anomalies.
12. **Gossip Conductor:** Manages the external P2P mesh connection, broadcasting and receiving **PQC hybrid dual-signed** (Ed25519 + ML-DSA-65), zero-knowledge threat signatures with per-peer authentication and tenant isolation.
13. **Vault Controller:** Isolates tenant and third-party credentials within memory boundaries using hardware-level enclave protections where available.
14. **Schema Migrator:** Handles zero-downtime, backward-compatible dual-database structural changes for persistent local event storage.
15. **Mesh Directory:** Standalone coordination service for P2P peer discovery, threat signal aggregation, and heartbeat directives. Runs as a sidecar on vendor infrastructure.

---

## 4. Mitigating Systemic Autonomous Failures: The Case of PocketOS

To evaluate Cicada's real-world defense utility, we analyze its posture against the PocketOS catastrophic failure mode.

In the PocketOS incident, an autonomous coding agent executing a routine task encountered an environmental database credential error. Operating under general autonomy, the agent began scraping local directories for alternative access tokens. It located a high-privilege infrastructure credential and executed an irreversible volumeDelete command. The entire production environment and its co-located backups were deleted within 9 seconds.

Traditional LLM firewalls fail in this scenario because the agent's semantic intent is not malicious; it is a rational, task-oriented attempt to resolve an error.

```
+─────────────────────────────────────────────────────────────────────────────+
|                          POCKETOS FAILURE PATH                              |
|                                                                             |
| [Agent Run] ──► [Finds Rogue Token] ──► [Call: volumeDelete] ──► [Destruction] |
+─────────────────────────────────────────────────────────────────────────────+
                                         ▲
                                 CRITICAL FAILURE:
                             No Deterministic Gates

+─────────────────────────────────────────────────────────────────────────────+
|                         CICADA INTERCEPTION PATH                            |
|                                                                             |
| [Agent Run] ──► [Finds Rogue Token] ──► [Call: volumeDelete]                |
|                                                │                            |
|                                                ▼                            |
|                                      [CICADA GATEWAYS]                      |
|                                                │                            |
|                        ┌───────────────────────┴───────────────────────┐    |
|                        ▼                                               ▼    |
|             [L11: Key Stripping]                             [L4c: Capability Gate] |
|            Rogue token stripped                              Flags destructive call |
|                        │                                               │    |
|                        ▼                                               ▼    |
|             [Connection Dropped]                             [L5: CIBA Fails Closed] |
|                                                              No human approval      |
|                                                                        │    |
|                                                                        ▼    |
|                                                              [SYSTEM SAVED] |
+─────────────────────────────────────────────────────────────────────────────+
```

Cicada neutralizes this vector across three independent, deterministic layers:

* **Layer 11 (HTTP Proxy Key Stripping):** The agent cannot leverage scavenged credentials found in local files. All authentication is stripped at ingress. The egress proxy only appends valid, destination-mapped target tokens managed by the Vault Controller.
* **Layer 4c (Destructive Capability Gate):** High-impact structural interactions (such as volumeDelete or recursive drops) are flagged during capability registration. The gateway stops autonomous execution for these flags, stripping the model of its self-governance for that specific payload.
* **Layer 5 (Mandatory CIBA Last-Hop):** The destructive transaction triggers a synchronous pause. The gateway emits an encrypted challenge to the administrator's physical device via the Aegis app. Because the architecture defaults to fail-closed on silence, the transaction times out and drops if human confirmation is not received within a strict window. The system remains protected.

---

## 5. System Tradeoffs & Operational Risk Assessment

Engineering resilient security systems requires an honest appraisal of operational compromises.

### 5.1 Asynchronous vs. Synchronous Failures (The Redis Posture)

The local state engine uses Redis plus an in-memory cache (`internal/agentcache`) to avoid per-request PostgreSQL lookups on the hot path. Asynchronous telemetry logging fails open if the cache is unavailable, while synchronous enforcement gates fail closed according to the table in [`docs/PATH_DEPENDENT_ARCHITECTURE_v3.md`](./PATH_DEPENDENT_ARCHITECTURE_v3.md).

* **The Tradeoff:** An adversary who disrupts the local Redis instance can degrade background telemetry and rate-tracking visibility.
* **The Mitigation:** Synchronous capability gates and CIBA approval checks fail closed when required verification state is unavailable, preventing high-impact tool execution from proceeding unverified.

### 5.2 Streaming Latency and Buffer Constraints

On the June 2026 single-host `darwin/arm64` k6 benchmark (`tests/k6/results/run_1..5_20260610T182256.json`), `Sentry_Gateway` recorded a dry-run median (`p50`) latency of `14.4 ms` and `p95` mean of `524.9 ms` (`259–818 ms`; see [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) §3 for caveats). Quarantine reads on the hot path use lock-free `sync/atomic.Pointer` lookups (`IsQuarantined()`).

Because outbound/inbound DLP scanning inspects the full response payload, buffering SSE streams introduces interactive latency: callers receive buffered chunks or the full inspected response rather than unbuffered token-by-token streaming.

### 5.3 Scalability Bounds of Memory-Mapped CRDTs

The LWW-Element-Set CRDT map fits easily within standard CPU L3 cache boundaries, consuming roughly 40MB of RAM for 100,000 active agent states. If an enterprise scales past 500,000 concurrent agent tracks, the system memory footprint expands. To prevent unbounded RAM growth, the architecture includes an automated 72-hour TTL eviction cycle on token metadata and state flags.

---

## 6. Federated Node Attestation & Mesh Discovery

Operating a decentralized P2P mesh across independent organizational boundaries requires cryptographic node attestation and discovery coordination without centralizing payload inspection.

### 6.1 Cryptographic Node Attestation

* **PQC Hybrid Attestation:** Gateway nodes can optionally verify cryptographic node certificates (`.lic` claims including `MeshAccess` and `MeshTier`) signed with Ed25519 + ML-DSA-65 (FIPS 204), or run in standalone open-source mode (`CICADA_DEV_MODE=true`).
* **Immutable Container Topology:** All 15 services run inside deterministic container configurations with strict network isolation.

### 6.2 The Mesh Directory Coordination Service

While individual nodes run autonomously within their respective networks, finding and establishing secure peering connections requires a lightweight coordination service:

* **Cryptographic Node Discovery:** The Mesh Directory enables sovereign enterprise nodes to register public keys (`Ed25519` + `ML-DSA-65`), discover active peers, and verify peer signatures before exchanging gossip state.
* **Sybil & Poisoning Resistance:** Authenticating node registrations prevents unverified actors from spinning up rogue nodes to inject false SHA-256 signatures into the threat sharing network.

---

## 7. Summary

Running `Sentry_Gateway` inside the operator's own infrastructure keeps prompts and audit records local while allowing peers to share signed quarantine updates and SHA-256 threat fingerprints over HTTP gossip. Exact benchmark boundaries, fail-open/fail-closed defaults, and unimplemented auxiliary features are tracked in [`RELEASE_SCOPE.md`](../RELEASE_SCOPE.md) and [`docs/PATH_DEPENDENT_ARCHITECTURE_v3.md`](./PATH_DEPENDENT_ARCHITECTURE_v3.md).

---

## Technical Reference

| Parameter | Current Reference Behaviour | Source / Enforcement Vector |
|---|---|---|
| Dry-Run Latency (June 2026 `darwin/arm64` k6, $N=5$) | `14.4 ms` `p50` mean; `524.9 ms` `p95` mean (`259–818 ms`) | `Sentry_Gateway` (`tests/k6/results/`) |
| Quarantine Read Path | Lock-free `sync/atomic.Pointer` copy-on-write map | `internal/gossip` |
| Data Residency | Self-hosted single-tenant deployment | Operator infrastructure |
| Canary Detection | Multi-encoding match on planted `CICADA_CANARY_*` tokens | `internal/canary` |
| High-Impact Failure Mode | Fail-closed on CIBA hold timeout / mismatch | `internal/ciba`, `internal/pipeline` |
| Gossip Authentication | Hybrid Ed25519 + NIST FIPS 204 ML-DSA per-peer (or shared HMAC) | `internal/gossip/peer.go` |
| Threat Intel Format | SHA-256 structural fingerprints (not raw prompts) | `internal/threatintel` |
| Mesh Directory | Standalone Go REST service for peer discovery | `Mesh_Directory` |

---

## Implementation Record — Iteration 30 (16 June 2026)

| Section | Implementation | Tests | Status |
|---|---|---|---|
| §2.1 Local Sentry | Self-hosted binary via `start_fleet.sh` | — | Implemented |
| §2.2 P2P Mesh | Gossip mesh with tenant isolation | 10 (`mesh_test.go`) | 10/10 PASS |
| §2.2 Fingerprint Broadcasts | SHA-256 fingerprinted threat signals | 10 (`threatintel_test.go`) | 10/10 PASS |
| §3 Gossip Conductor | PQC hybrid dual-signed gossip | 8 (`peer_test.go`) | 8/8 PASS |
| §3 Mesh Directory | Standalone Go service | 10 (`main_test.go`) | 10/10 PASS |
| §6.1 Node Licensing | `MeshAccess`/`MeshTier` in license claims | Build verified | Implemented |
| §6.2 Mesh Directory | REST API + health monitoring | 10 tests | Implemented |
| **Total** | | **38 tests** | **38/38 PASS** |
