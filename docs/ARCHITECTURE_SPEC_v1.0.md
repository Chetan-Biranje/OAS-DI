# OAS-DI — Advanced Offensive Security Research & Assessment Architecture Specification v1.0

> **Full Name:** Offensive Assessment & Security Discovery Intelligence (OAS-DI)  
> **Document Type:** Master Research & Architecture Specification (Clean-Room Design)  
> **Version:** 1.0  
> **Date:** December 27, 2026  
> **Independence Notice:** OAS-DI is an **independent, standalone research platform**. It is NOT a module, extension, fork, or dependency of BIT-DI or ARTEX.  
> **Deliverable Status Summary:** Research & repository inspection of `BaaRai/ARTEX` is **`VERIFIED`** (read-only static inspection at commit `865dc0879fda5104047ae379d4933190a8dfb110`). All OAS-DI architectural specifications, modules, graphs, threat controls, hypotheses, and experiments are **`PROPOSED`** / **`PLANNED`**. Zero OAS-DI code is **`IMPLEMENTED`**, **`TESTED`**, or **`INDEPENDENTLY VERIFIED`**.

---

## Status Classification Key

| Status Tag | Meaning |
|---|---|
| `VERIFIED` | Directly confirmed from inspected primary source code, commit hash, license, or verified external database (e.g., NVD, USENIX, arXiv). |
| `PROPOSED` | Architectural design, schema, policy, or protocol specified in this document; not yet implemented. |
| `PLANNED` | Scheduled for a future roadmap phase; no runtime artifact exists yet. |
| `IMPLEMENTED` | Code written in the OAS-DI repository (none as of v1.0). |
| `TESTED` | Automated unit/integration/security tests executed with recorded passing evidence (none as of v1.0). |
| `INDEPENDENTLY VERIFIED` | Reviewed and reproduced by an independent assessor/verifier outside the authoring team (none as of v1.0). |
| `BLOCKED` | Cannot proceed without resolving an explicit prerequisite or external constraint. |

---

## 1. Executive Summary

**OAS-DI (Offensive Assessment & Security Discovery Intelligence)** is a proposed self-hosted, model-agnostic, multi-agent cybersecurity research platform designed to conduct **authorized security assessments**, identify potential vulnerabilities, safely validate findings through independent verification, quantify risk, produce tamper-evident evidence-backed reports, and verify remediation.

Unlike autonomous exploitation tools that optimize for flag capture or unchecked offensive reach, OAS-DI enforces six non-negotiable engineering invariants:

1. **Authorization Before Assessment** — Deterministic policy engine blocks all discovery/validation until a cryptographically signed, unexpired authorization record exists.
2. **Scope Before Discovery** — Every asset, IP, URL, and API target passes an immutable, fail-closed deterministic scope gate prior to network egress or task dispatch.
3. **Evidence Before Findings** — Findings cannot exist without content-addressed, timestamped, provenance-linked evidence objects.
4. **Verification Before Conclusions** — An independent verification engine (never the discovering agent alone) must corroborate a finding before it leaves `Unverified` state.
5. **Safety Before Automation** — Passive assessment (L1) and non-destructive validation (L2) are default; high-impact checks (L3) require separate environment isolation and explicit human sign-off.
6. **Remediation Before Completion** — Assessments close only with actionable remediation guidance and verifiable retest state tracking.

### Key Architectural Takeaways from Reference Study (`BaaRai/ARTEX`)

Static inspection of `BaaRai/ARTEX` (commit `865dc0879fda5104047ae379d4933190a8dfb110`, AGPL-3.0) confirmed strong transferable architectural patterns—most notably **dual-graph separation** (shared Asset Graph + per-task Exploration Graph), **content-addressed SHA-256 evidence storage**, **code-owned immutable prompt-injection tails**, and **hierarchical token/turn/cost budgets**. However, it also revealed critical governance weaknesses that OAS-DI must explicitly eliminate:
- In ARTEX's `guard/guard.go`, the RoE authorization-scope mechanism was removed and destructive/exfil gating resides in mutable DB `intercept_rules` that users can disable or delete.
- ARTEX's `SECURITY.md` acknowledges that `ingest_bbot` trusts scanner-reported `scope_distance` without re-validating it against ARTEX's own rule set when no allow-list is present.
- `CVE-2026-147688` (NVD, Dec 14, 2026) demonstrated an SSRF flaw in ARTEX 0.7.1 `runHTTPTool` where requests exited the panel process without sandbox egress policy enforcement.
- **Licensing Constraint:** ARTEX is licensed under **AGPL-3.0**. OAS-DI is designed strictly as a **clean-room architecture** with zero code copied from ARTEX.

---

## 2. Scientific Problem Definition & Research Gaps

| # | Dimension | Current Industry / Research Limitation | Impact on Security Assurance | OAS-DI Proposed Response | Status |
|---|---|---|---|---|---|
| 1 | **Traditional Scanners** | Rule/signature-heavy (Nessus, OpenVAS, nuclei); blind to multi-step logic flaws and broken authorization. | High false negatives on business-logic & authz vulnerabilities; alert fatigue from unverified signatures. | Hybrid deterministic checks + structured multi-agent reasoning anchored to authorized asset/evidence graphs. | `PROPOSED` |
| 2 | **Attack Surface Management (ASM)** | Focuses on asset discovery and exposure metadata, rarely linking exposure to verified vulnerability lineage or safe retest. | Disconnected inventories; stale exposures remain unprioritized. | Linked Graph A (Asset & Exposure) + Graph B (Assessment & Evidence) with provenance and timestamps. | `PROPOSED` |
| 3 | **LLM Pentest Agents** | Optimize for CTF/exploit success (`PentestGPT`, `VulnBot`, `xOffense`, `MAPTA`) rather than governance, non-destructive verification, or scientific reproducibility. | Unsafe autonomy, scope drift, hallucinated findings, weak evidence trails. | Authorization-first deterministic controller + L1/L2/L3 safety tiers + non-destructive default. | `PROPOSED` |
| 4 | **False Positives & Hallucinations** | LLMs fabricate plausible vulnerability claims or misread HTTP error codes without ground-truth corroboration. | Wastes analyst triage time; erodes trust in AI security platforms. | Independent Verification Agent + controlled reproduction + calibrated confidence + 8-state finding lifecycle. | `PROPOSED` |
| 5 | **Evidence Quality & Integrity** | Many platforms store mutable chat logs or screenshots without hash integrity, lineage, or separation from ephemeral traffic buffers. | Non-reproducible reports; broken chain of custody. | Content-addressed SHA-256 blob store + append-only hash-chained audit ledger + explicit evidence lineage. | `PROPOSED` |
| 6 | **Autonomous Agent Reliability** | Context drift, circular reasoning, infinite retry loops, silent model failures, and non-deterministic tool outputs. | Incomplete assessments, runaway API costs, inconsistent coverage. | Bounded task DAG, deterministic scheduler, hierarchical budgets (mandatory-on), typed failure handling. | `PROPOSED` |
| 7 | **Authorization & Scope Enforcement** | Relying on system prompts or mutable UI rules for scope/RoE is bypassable via prompt injection or misconfiguration. | Legal, ethical, and operational risk of hitting unauthorized hosts or cloud metadata. | Deterministic, fail-closed, cryptographically signed Scope & Authorization Controller outside LLM trust domain. | `PROPOSED` |
| 8 | **Reproducibility** | Closed commercial LLM APIs, changing model weights, unlogged prompts, and missing seed/config snapshots prevent replication. | Claims cannot be peer-reviewed or independently audited. | Model-agnostic adapter + pinned prompt/config hashes + full reproducibility manifests per assessment run. | `PROPOSED` |
| 9 | **AI Security Risks** | Indirect prompt injection from target HTTP headers/HTML/JS, excessive agency, SSRF via tool executors, unbounded consumption. | Platform compromise, credential leakage, or pivoting against internal infrastructure. | Mutual auth, untrusted data envelopes, egress-isolated sandbox runners, zero direct panel-to-target requests. | `PROPOSED` |
| 10 | **Remediation Validation** | Most tools stop at report generation; retesting is manual and disconnected from original evidence. | Persistent vulnerabilities marked "fixed" without proof. | First-class Remediation & Retest nodes in Graph B tied to original reproduction test cases. | `PROPOSED` |

---

## 3. ARTEX Deep Repository Research (`BaaRai/ARTEX`)

**Reference:** `https://github.com/BaaRai/ARTEX.git`  
**Inspected Commit:** `865dc0879fda5104047ae379d4933190a8dfb110` (2026-12-27)  
**Scope of Inspection:** Read-only static inspection of directory layout, `LICENSE`, `go.mod`, `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `db/schema.sql`, `evidence/store.go`, `guard/guard.go`, `llmpolicy/policy.go`, `agent/untrusted_prompt.go`, `agent/budget.go`, `mcphttp/ssrf.go`, and `web/package.json`. **No runtime execution or full security audit was performed.**

### 3.1 Evidence-Classified Findings Table

| Area | Finding | Classification | Evidence Source |
|---|---|---|---|
| **Identity & Scale** | Self-hosted Go (`go 1.26.11`, module `github.com/Autumn-27/artex`) platform with **695** non-test `.go` files and **1,313** `*_test.go` files. Embedded Next.js frontend (`artex-web` v2.2.0). | Verified from source code | `go.mod`, `web/package.json`, file count |
| **Licensing** | **GNU Affero General Public License v3.0 (AGPL-3.0)**. Network-deployed modified derivatives trigger copyleft source-sharing requirements. | Verified from source code | `LICENSE` |
| **Dual-Graph Architecture** | Shared **Asset Graph** (`companies`, `company_scope`, `assets`, `task_scope`) + per-task **Exploration Graph** (`explorations`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`), plus `coverage_ledger` and `coverage_frontier`. | Verified from source code | `db/schema.sql`, `docs/ARCHITECTURE.md` |
| **Planner / Worker Loop** | Event-driven loop: graph-change debounce wakes planner; planner reads `graph_overview` and dispatches intents to frontier queue; workers claim intents, execute tools, write facts/assets/findings back. | Documented in README | `README.md` lines 145–220; file presence `agent/planner.go`, `agent/worker.go` |
| **Evidence Storage** | Content-addressed SHA-256 blob store (`blobs/<hash[:2]>/<hash>.bin`), durable `.staging` write + `fsync` + `syncDir`, independent of disposable traffic, with decoy-traffic checking (`SetDecoyTrafficChecker`). | Verified from source code | `evidence/store.go` |
| **Guard / Authorization** | **RoE authorization-scope mechanism was removed.** Destructive/exfil gating lives in DB `intercept_rules` seeded as `[built-in]`, which **users can disable or delete**. `NewTargetOnly` omits user rules and fallback judge for planner/main agent. | Verified from source code | `guard/guard.go` lines 1–120 |
| **Scope Enforcement Gap** | `ingest_bbot` trusts scanner's `scope_distance` verbatim. When a task has no allow-list, any non-blocked host enters the graph as an asset (accepted gap, issue #317). | Documented in other files | `SECURITY.md` lines 40–47 |
| **Prompt-Injection Defense** | Code-owned immutable tails (`untrustedContentRules`, `platformVoiceRules`, `untrustedDataRules`) appended *after* editable DB prompt bodies so user overrides cannot drop them; data envelopes (`env.wrap`) isolate worker debriefs. | Verified from source code | `agent/untrusted_prompt.go` lines 1–80 |
| **Budget Controls** | Hierarchical budgets (`task -> intent -> planner round`) tracking tokens, turns, and cost in micro-units (`CostMicrosUnit = 1_000_000`) with 5% wrap-up reserve (`BudgetMarginPercent = 5`), **off by default**. | Verified from source code | `agent/budget.go` lines 1–80 |
| **Model-Provider Abstraction** | `llmpolicy` resolves endpoint-specific routing/cache-key policies cleanly without leaking credentials or private URLs; multi-LLM worker rotation supported. | Verified from source code / Documented in README | `llmpolicy/policy.go`, `README.md` lines 87–111 |
| **MCP SSRF Defense** | `mcphttp/ssrf.go` blocks loopback, link-local, cloud metadata (`169.254.169.254`, `100.100.100.200`, `168.63.129.16`). RFC1918 is intentionally allowed; `ARTEX_MCP_ALLOW_LOCAL` opts in loopback only. | Verified from source code | `mcphttp/ssrf.go` lines 1–35 |
| **Egress / Isolation** | `ARTEX_SANDBOX=required` blocks management networks (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and uses executor UID drop (default 10001) + `os.Root` for file tools. Residual symlink-swap races remain documented. | Documented in other files | `SECURITY.md` lines 54–111 |
| **Known Vulnerability** | `CVE-2026-147688` (NVD, Dec 14, 2026): SSRF in ARTEX 0.7.1 `runHTTPTool` bypassing sandbox egress policy and following redirects unchecked when target gate is off. | Verified (external NVD record) | `nvd.nist.gov/vuln/detail/CVE-2026-147688` |
| **Docker / Multi-Service** | Compose files for panel, runner, worker, egress proxy, optional Ghidra, JEPA, and Kubernetes sandbox backend. | Documented in README / File presence | `docker-compose*.yml`, `Dockerfile*` |
| **Database Engine** | PostgreSQL primary (`ARTEX_PG_DSN`, advisory locks, immutable migrations); `modernc.org/sqlite` also present in `go.mod`. | Verified from source code | `docs/ARCHITECTURE.md`, `go.mod` |
| **Retesting & Finding Verification** | Dedicated packages/files exist (`agent/retester.go`, `db/finding_retests.go`, `db/finding_verification.go`, `cmd/artex-evidence-verify`). Exact runtime verification soundness was not audited. | Architectural interpretation / Unknown (logic unread) | Directory listing |
| **Runtime Stability & Accuracy** | Actual precision, recall, latency, and false-positive rates in real deployments. | Unknown | No runtime testing performed |

### 3.2 Transferable Patterns vs. Explicit Rejections

| Adopt Concept (Clean-Room Redesign) | Reject / Replace in OAS-DI |
|---|---|
| Dual-graph separation (Asset Graph vs. Assessment/Evidence Graph) | Removed/mutable RoE & user-deletable safety rules (`guard/guard.go`) |
| Content-addressed SHA-256 blob storage with `fsync` + atomic rename | Trusting external scanner `scope_distance` without re-validation |
| Code-owned immutable prompt-injection tails + data envelopes | Budgets disabled by default |
| Hierarchical task/intent/round budgets with wrap-up reserve | Panel-process direct HTTP requests to targets (root cause of `CVE-2026-147688`) |
| Decoupled egress proxy + unprivileged executor isolation | AGPL-3.0 code reuse (clean-room only) |

---

## 4. Prior-Art Literature Review & Novelty Assessment

### 4.1 Verified Prior Art (2024–2026)

| System / Paper | Venue / ID | Core Contribution | Gap Relative to OAS-DI |
|---|---|---|---|
| **PentestGPT** (Deng et al.) | USENIX Security 2024 (`arXiv:2308.06782`) | Structured 3-module LLM reasoning/generation/parsing with persistent task tree; +228.6% over GPT-3.5 baseline. | Single-operator guidance focus; lacks deterministic authorization, dual-graph evidence lineage, or non-destructive verification. |
| **AutoPenBench** (Gioacchini et al.) | NeurIPS 2024 | Standardized benchmark for evaluating generative penetration-testing agents. | Benchmark only; does not specify governance, evidence integrity, or remediation verification architecture. |
| **PentestAgent** (Shen et al.) | `arXiv:2411.05185` (Nov 2024) | LLM agents integrated with automated pentesting tool execution. | Exploit-oriented; lacks formal scope governance and independent verifier separation. |
| **HackSynth** (Lukács et al.) | `arXiv:2412.01778` (Dec 2024) | LLM agent and evaluation framework for autonomous pentesting. | Lacks dual-graph provenance and formal L1/L2/L3 safety tiering. |
| **VulnBot** | `arXiv:2501.13411` (Jan 2025) | Multi-agent collaborative framework with phase-separated task graphs (PTG). | Autonomous exploitation focus; no tamper-evident evidence store or immutable scope controller. |
| **MAPTA** (David & Gervais) | `arXiv:2508.20816` (Aug 2025) | Multi-agent web penetration testing; reported 76.9% (80/104) on tested challenges. | Primarily whitebox/challenge-oriented; lacks enterprise authorization lifecycle & remediation retesting. |
| **xOffense** (Luong et al.) | `arXiv:2509.13021` (v1 Sep 2025; v2 Apr 2026) | Fine-tuned mid-scale open model (Qwen3-32B) in 5-component multi-agent pipeline; 79.17% sub-task completion. | Demonstrates small local model feasibility, but optimizes for offensive task completion rather than governance or verification integrity. |
| **ARTEMIS** | `arXiv:2512.09882` (Dec 2025) | Dynamic multi-agent comparison of AI agents vs. cybersecurity professionals. | Empirical study; lacks production evidence-lineage & scope enforcement spec. |
| **AWE** | `arXiv:2603.00960` (Mar 2026) | Memory-augmented adaptive multi-agent web pentesting. | Memory improves exploration, not deterministic authorization or false-positive suppression via independent verification. |
| **Environment-Grounded Multi-Agent Workflow** (Somma et al.) | `arXiv:2603.24221` (Mar 2026) | Grounds multi-agent decisions in observed environment state. | Complements OAS-DI's Graph A; lacks formal tamper-evident evidence contracts & L1–L3 gating. |
| **Failure-Aware Pentesting via Typed Failure Tokens** | COLM 2026 | Uses typed failure tokens to prevent repeated agent dead-ends. | Directly informs OAS-DI's failure engineering & planner loop. |
| **Standards:** OWASP LLM Top 10 (2026) & MITRE ATLAS (v2026.10) | Aug 2026 / Oct 2026 | Maps Excessive Agency (now #3), Unbounded Consumption, Prompt Injection (cross-modal), and Hidden Context Exposure to adversarial ML tactics. | Used directly as OAS-DI's formal AI threat-modeling baseline. |

### 4.2 Honest Novelty Assessment

> [!IMPORTANT]
> **Do not overclaim novelty.** Dual-graph task/asset models (`ARTEX`), multi-agent pentesting (`VulnBot`, `MAPTA`, `xOffense`), content-addressed evidence stores (`ARTEX`), and prompt-injection data envelopes all have **prior art**.

**Candidate Scientific Contributions of OAS-DI (Hypotheses, NOT Proven Claims):**
1. **Non-Bypassable Authorization-as-a-Service Boundary:** Decoupling signed authorization/scope enforcement completely from LLM prompts and mutable rule tables, with fail-closed revocation during in-flight execution.
2. **Anti-Circular Verification Graph Invariant:** Enforcing structural graph constraints in Graph B that prohibit an agent or claim from verifying itself, reducing false positives through independent, non-destructive reproduction.
3. **Model-Agnostic Reproducibility Protocol:** Standardized assessment manifests (pinned prompt hashes, tool versions, model identifiers, evidence digests) enabling cross-provider empirical comparison (local vs. API models) under identical L1/L2 constraints.

---

## 5. Complete System Architecture

```mermaid
flowchart TB
  subgraph GOV["Deterministic Governance & Control Plane (No LLM Trust)"]
    M1["M1: Authorization & Scope Intelligence"]
    M15["M15: Governance & Safety Controller"]
    EGM["Egress Gate & Sandbox Runner"]
  end

  subgraph ORCH["Orchestration & Planning Plane"]
    M2["M2: Assessment Planner"]
    M9["M9: AI Research Intelligence (Model-Agnostic)"]
  end

  subgraph INTEL["Intelligence & Assessment Plane (Scoped Agents)"]
    M3["M3: Asset Intelligence"]
    M4["M4: Attack Surface Intelligence"]
    M5["M5: Vulnerability Intelligence"]
    M6["M6: Security Assessment Engine (L1/L2/L3)"]
    M7["M7: Application Security Intelligence"]
    M8["M8: Network Security Intelligence"]
  end

  subgraph VERIF["Evidence, Verification & Risk Plane"]
    M10["M10: Evidence Intelligence (SHA-256 + Hash Chain)"]
    M11["M11: Vulnerability Verification Engine"]
    M12["M12: Risk Intelligence"]
    M13["M13: Remediation Intelligence"]
    M14["M14: Reporting & Research Analytics"]
  end

  subgraph DATA["Dual-Graph & Immutable Storage"]
    GA[("Graph A: Asset & Exposure")]
    GB[("Graph B: Assessment & Evidence")]
    BLOB[("Content-Addressed Evidence Store")]
  end

  M15 --> M1
  M1 --> M2
  M2 --> M9
  M2 --> M3 & M4 & M5 & M6 & M7 & M8
  M3 & M4 & M5 & M6 & M7 & M8 --> EGM
  M3 & M4 & M5 & M6 & M7 & M8 --> GA
  M6 & M7 & M8 --> M10
  M10 --> BLOB
  M10 --> GB
  GB --> M11
  M11 --> M12 --> M13 --> M14
  M15 -. "Kill Switch / Audit / Budget" .-> ORCH & INTEL & VERIF
```

**Core Trust Separation:** All authorization, scope validation, rate/budget enforcement, cryptographic evidence hashing, and emergency shutdown logic live in **deterministic services** (`M1`, `M10`, `M15`, `EGM`). No LLM agent directly executes network I/O or approves its own actions.

---

## 6. Fifteen Module Specifications (`PROPOSED`)

Every module below specifies: **Purpose, Inputs, Outputs, Dependencies, Data Models, Interfaces, Permissions, Failure Modes, Security Boundaries, Testing Requirements, and Acceptance Criteria.**

### M1 — Authorization & Scope Intelligence
- **Purpose:** Manage cryptographically signed authorization records, asset ownership proofs, explicit allow/deny scope rules, expirations, allowed assessment levels (L1/L2/L3), and exclusions.
- **Inputs:** Signed Authorization Charter (JSON/JWT), ownership verification artifacts (DNS TXT/manual attestation), asset/CIDR/URL lists, exclusion lists, expiration timestamps, approver signatures.
- **Outputs:** Immutable `AuthorizationRecord`, compiled `ScopePolicySnapshot` (allow-first, deny-overrides-allow), real-time `Allow/Deny/Reason` decisions.
- **Dependencies:** M15 (identity, crypto keys, audit log).
- **Data Models:** `AuthorizationRecord { auth_id, tenant_id, authority_id, signature, valid_from, valid_until, max_level, allowed_assets[], excluded_assets[], allowed_categories[], status }`.
- **Interfaces:** gRPC/REST internal read-only `EvaluateScope(auth_id, target, action_level, category)`; admin-only signed write endpoints (mTLS + MFA).
- **Permissions:** Read-only for planner/agents; write/revoke strictly limited to authorized human Authority role.
- **Failure Modes:** Expired scope, invalid signature, DNS rebinding mismatch, missing ownership proof, clock skew. **Fallback:** Fail closed (immediate DENY + halt task).
- **Security Boundaries:** Completely outside LLM control; agents cannot modify, expand, or bypass scope.
- **Testing:** Unit tests for CIDR/IPv6/punycode/NAT64/trailing-dot edge cases; negative tests for expired/revoked charters; property-based tests confirming deny-overrides-allow.
- **Acceptance Criteria:** 100% block rate on out-of-scope/expired/excluded targets in test harness; zero agent-initiated scope mutations possible.

### M2 — Assessment Planner
- **Purpose:** Decompose authorized objectives into prioritized, dependency-ordered assessment tasks within resource and safety budgets.
- **Inputs:** Assessment goal, active `ScopePolicySnapshot`, Graph A/B snapshots, budget state, typed failure tokens.
- **Outputs:** Directed Acyclic Graph (DAG) of `TaskSpec` objects, scheduling decisions, agent assignments, wrap-up directives.
- **Dependencies:** M1, M3, M9, M15, Graph A/B.
- **Data Models:** `TaskSpec { task_id, parent_goal_id, asset_refs[], level, category, depends_on[], budget_cap, status, retry_count }`.
- **Interfaces:** Internal Event Bus (`TaskCreated`, `TaskCompleted`, `TaskFailed`), Planner Queue API.
- **Permissions:** Read Graph A/B; dispatch tasks only inside pre-authorized `ScopePolicySnapshot`.
- **Failure Modes:** Cyclic dependencies, stuck frontier, budget overshoot, hallucinated target injection. **Fallback:** Cycle detector rejects DAG; budget reserve triggers deterministic wrap-up.
- **Security Boundaries:** Planner outputs are validated deterministically by M1 & M15 before enqueueing.
- **Testing:** DAG cycle rejection, deterministic scheduling replay, budget-exhaustion wrap-up tests.
- **Acceptance Criteria:** Zero duplicate/cyclic task dispatches; strict adherence to max token/turn/cost caps including 10% wrap-up reserve.

### M3 — Asset Intelligence
- **Purpose:** Maintain authoritative inventory of authorized assets, classifications, technology stacks (from approved sources), relationships, criticality, and provenance.
- **Inputs:** Approved inventory imports (CMDB/OpenAPI/SBOM), passive metadata, validated observations from M4.
- **Outputs:** Canonical nodes and edges in Graph A (`Environment`, `Asset`, `Host`, `Application`, `Service`, `API`, `Software`, `Configuration`).
- **Dependencies:** M1 (re-validates **every** ingested asset, never trusting external scanner `scope_distance`), Graph A.
- **Data Models:** `AssetNode { asset_id, canonical_key, type, criticality, tech_stack[], source_id, provenance_hash, first_seen, last_seen }`.
- **Interfaces:** `UpsertAsset(candidate)` (always invokes M1 `EvaluateScope`), `QueryAssets(dsl)`.
- **Permissions:** Write only authorized assets; reject and log out-of-scope candidates.
- **Failure Modes:** Duplicate asset canonicalization (IP vs DNS), stale inventory, poisoned scanner import. **Fallback:** Quarantine unverified imports; strict canonicalization.
- **Testing:** Deduplication tests, scope-gate re-validation tests on crafted scanner imports (including malicious `scope_distance: 0`).
- **Acceptance Criteria:** 0 out-of-scope assets enter Graph A; 100% of assets carry provenance source ID and timestamp.

### M4 — Attack Surface Intelligence
- **Purpose:** Map authorized exposure metadata, publicly documented endpoints, configuration observations, and prioritize exposures using passive or explicitly approved non-destructive methods.
- **Inputs:** Graph A authorized assets, approved passive feeds, OpenAPI/Swagger specs, public exposure metadata.
- **Outputs:** Exposure attributes, `Exposes` edges, prioritized exposure queue for M5–M8.
- **Dependencies:** M1, M3, M15, Graph A.
- **Data Models:** `ExposureRecord { exposure_id, asset_id, surface_type, protocol, port, auth_required, exposure_score, method (L1|L2), observed_at }`.
- **Interfaces:** `AnalyzeSurface(asset_ids, max_level)`, `GetExposureSummary(assessment_id)`.
- **Permissions:** L1 passive by default; L2 requires active policy flag + M1 approval.
- **Failure Modes:** Stale DNS/metadata, excessive passive API calls, false exposure classification. **Fallback:** Mark `unknown` with confidence score; enforce rate caps.
- **Testing:** Mocked DNS/API fixtures, rate-limit enforcement, L1-only mode verification.
- **Acceptance Criteria:** Zero unauthorized active probes when configured in L1 mode.

### M5 — Vulnerability Intelligence
- **Purpose:** Correlate authorized software/config inventory with CVEs, vendor advisories, known vulnerability databases (NVD, OSV, GHSA, CISA KEV), and assess source reliability.
- **Inputs:** Software versions/CPE/PURL from Graph A, local/mirrored advisory feeds.
- **Outputs:** Candidate `Vulnerability` nodes with CVSS base vector, EPSS/KEV metadata, reliability score, and `Affected by` edges.
- **Dependencies:** M3, M12, Graph A.
- **Data Models:** `VulnIntelMatch { cve_id, affected_purl, match_confidence, source_uri, source_reliability, published_at, advisory_summary }`.
- **Interfaces:** `CorrelateInventory(asset_id)`, `SyncAdvisoryFeed(feed_id)`.
- **Permissions:** Offline/mirrored feed read preferred; outbound feed sync restricted via allowlist proxy (no target network access).
- **Failure Modes:** Version string parsing errors, backported distro patches causing false positives, stale feeds. **Fallback:** Flag backport uncertainty; require M11 verification before confirming.
- **Testing:** CPE/PURL matching precision tests, backport false-positive fixture tests, offline mirror sync test.
- **Acceptance Criteria:** Reproducible advisory snapshot hash attached to every match; zero uncorroborated CVE claims marked `Verified`.

### M6 — Security Assessment Engine
- **Purpose:** Plan and execute authorized, **non-destructive** security checks, configuration validations, safe verification probes, and security control evaluations inside isolated sandbox runners.
- **Inputs:** Approved `TaskSpec` (with M1 permit token), target asset refs, check catalog.
- **Outputs:** Raw observations, check transcripts, traffic/log artifacts forwarded to M10.
- **Dependencies:** M1, M2, M10, M15, Sandbox Egress Gate.
- **Data Models:** `CheckExecution { exec_id, task_id, permit_token_id, check_id, level (L1|L2|L3), status, started_at, ended_at, artifact_hashes[] }`.
- **Interfaces:** Isolated Worker Runner RPC (`ExecuteSafeCheck`); **NO direct panel-process HTTP requests**.
- **Permissions:** Strictly bounded by short-lived per-task permit token; **explicitly prohibits** unrestricted exploitation, persistence, stealth, credential theft, or destructive payloads.
- **Failure Modes:** Target timeout, sandbox crash, redirect to internal IP (SSRF), unexpected destructive side effect. **Fallback:** Kill container, block redirects outside scope, record typed failure token.
- **Testing:** SSRF redirect tests (loopback, `169.254.169.254`, RFC1918), sandbox escape smoke tests, destructive payload blocklist tests.
- **Acceptance Criteria:** 100% of network calls traverse the Egress Gate; 0 calls execute from the control-plane panel process.

### M7 — Application Security Intelligence
- **Purpose:** Review application configurations, authentication/authorization design, input validation patterns, API security (OWASP API Top 10), dependency security (SCA), and secure coding posture (SAST).
- **Inputs:** Authorized source/config/OpenAPI/SBOM artifacts, L1/L2 HTTP observation records.
- **Outputs:** Candidate AppSec observations & design findings linked to Graph A `Application`/`API` nodes.
- **Dependencies:** M3, M5, M6, M10.
- **Data Models:** `AppSecObservation { obs_id, asset_id, category (Auth|Authz|Input|API|SCA|SAST), cwe_id, location, rationale, evidence_refs[] }`.
- **Interfaces:** `ReviewAppArtifacts(repo_or_spec_ref)`, `AnalyzeAuthDesign(flow_spec)`.
- **Permissions:** Read-only access to authorized source/artifacts via confined root (`openat2`/no-symlink-follow).
- **Failure Modes:** Symlink traversal in uploaded repos, parser DoS on malformed YAML/XML/PDF, false authz assumptions. **Fallback:** Strict file size/depth caps, no-follow opens, mark unclear flows `Cannot confirm`.
- **Testing:** Symlink escape fixtures, parser resource limit tests, OWASP Web/API synthetic benchmark suite.
- **Acceptance Criteria:** Zero host file reads outside assigned task root; CWE-tagged structured outputs.

### M8 — Network Security Intelligence
- **Purpose:** Analyze approved network inventories, architecture diagrams, segmentation policies, firewall/ACL rules, TLS/service configurations, and defensive control posture.
- **Inputs:** Approved network configs, firewall dumps, VPC/subnet specs, Graph A host/service topology.
- **Outputs:** Segmentation gap observations, exposure findings, defensive control validation records.
- **Dependencies:** M3, M4, M10, Graph A.
- **Data Models:** `NetSecObservation { obs_id, segment_id, rule_ref, policy_violation, exposure_path[], evidence_refs[] }`.
- **Interfaces:** `AnalyzeSegmentation(topology_ref)`, `ValidateConfig(config_artifact)`.
- **Permissions:** Read-only config analysis (L1) or explicitly authorized non-destructive validation (L2).
- **Failure Modes:** Incomplete topology data, asymmetric routing assumptions, outdated ACL exports. **Fallback:** Record topology assumptions explicitly; lower confidence accordingly.
- **Testing:** Synthetic multi-VPC/VLAN segmentation fixtures with known policy leaks.
- **Acceptance Criteria:** Every reported segmentation flaw cites exact rule/config evidence hash.

### M9 — AI Research Intelligence
- **Purpose:** Provide model-agnostic LLM reasoning, finding explanations, evidence summarization, uncertainty estimation, schema validation, and cross-model disagreement detection.
- **Inputs:** Framed/enveloped data context, task prompt templates, provider routing policy, JSON schemas.
- **Outputs:** Schema-validated structured reasoning artifacts, uncertainty scores, disagreement flags.
- **Dependencies:** M15 (redaction, budget, egress policy).
- **Data Models:** `LLMInvocation { call_id, provider, model_id, prompt_template_hash, input_hash, output_hash, tokens_in, tokens_out, cost_micros, latency_ms, schema_valid, uncertainty_score }`.
- **Interfaces:** `InvokeStructured(role, data_envelope, output_schema, budget_slice)` supporting OpenAI-compatible, Anthropic, and local Ollama/vLLM endpoints.
- **Permissions:** Zero tool execution rights; cannot read secrets; cannot access target networks.
- **Failure Modes:** Provider outage, invalid JSON output, prompt injection inside target data, silent truncation, high disagreement. **Fallback:** Bounded retry with schema repair, failover to secondary model, escalate high disagreement to human review.
- **Testing:** Prompt-injection red-team suite, schema-violation fuzz tests, cross-provider determinism tests.
- **Acceptance Criteria:** 100% of LLM outputs parsed through strict schema validator; code-owned immutable system tails cannot be overridden by DB or user config.

### M10 — Evidence Intelligence
- **Purpose:** Collect, timestamp, hash, store, verify integrity, maintain lineage, and apply retention policies for tamper-evident assessment evidence.
- **Inputs:** Raw HTTP transcripts, tool stdout/stderr, config snippets, screenshots, verifier outputs.
- **Outputs:** Immutable `EvidenceObject` references, SHA-256 digests, Merkle/hash-chained audit anchors, exportable evidence bundles.
- **Dependencies:** M15 (storage encryption & signing keys), Graph B.
- **Data Models:** `EvidenceObject { evidence_id, sha256_hash, byte_length, media_type, collector_agent_id, captured_at_utc, provenance_chain[], signature, retention_until, storage_uri }`.
- **Interfaces:** `SealEvidence(stream, metadata)`, `VerifyIntegrity(evidence_id)`, `ExportBundle(finding_ids)`.
- **Permissions:** Append-only / Write-Once-Read-Many (WORM) semantics; no agent may edit or delete sealed evidence.
- **Failure Modes:** Disk full, partial write, hash mismatch (tampering/bit-rot), secret leakage inside evidence. **Fallback:** Atomic staging + `fsync` + `syncDir`; automated secret redaction filter before sealing; fail closed on integrity mismatch.
- **Testing:** Bit-flip tamper detection test, concurrent write durability test, secret redaction regex/entropy test, export re-verification CLI test.
- **Acceptance Criteria:** 100% tamper detection on altered blobs; zero unhashed findings permitted in Graph B.

### M11 — Vulnerability Verification Engine
- **Purpose:** Perform **independent** finding verification via controlled non-destructive test cases, deduplication, confidence calibration, and false-positive analysis.
- **Inputs:** `Unverified` finding + sealed evidence references from Graph B + authorized verification permit.
- **Outputs:** `VerificationRecord` updating finding state (`Verified`, `Rejected`, `Duplicate`, `Cannot confirm`) with calibrated confidence score.
- **Dependencies:** M1, M6, M10, Graph B.
- **Data Models:** `VerificationRecord { verif_id, finding_id, verifier_agent_id, discoverer_agent_id, method, reproduced (bool), confidence (0..1), rationale, evidence_refs[] }`.
- **Interfaces:** `VerifyFinding(finding_id)`, `DeduplicateCandidates(assessment_id)`.
- **Permissions:** Enforces **Separation of Duties**: `verifier_agent_id != discoverer_agent_id` (and distinct context window).
- **Failure Modes:** Flaky target behavior, circular self-verification attempt, duplicate fingerprinting error. **Fallback:** Transition to `Cannot confirm` (never auto-verify); block self-verification deterministically.
- **Testing:** Adversarial self-verification rejection test, synthetic false-positive injection suite, duplicate clustering evaluation.
- **Acceptance Criteria:** 0% of findings reach `Verified` without independent verifier record + >=1 sealed evidence artifact.

### M12 — Risk Intelligence
- **Purpose:** Compute structured, transparent severity, likelihood, asset criticality, business impact, confidence, and prioritized risk scores.
- **Inputs:** Verified findings, Graph A asset criticality, exposure score (M4), advisory severity/EPSS/KEV (M5), confidence (M11).
- **Outputs:** `RiskAssessment` nodes in Graph B with explainable scoring breakdown (no black-box numbers).
- **Dependencies:** M3, M4, M5, M11, Graph A/B.
- **Data Models:** `RiskAssessment { risk_id, finding_id, cvss_vector, base_score, asset_criticality, likelihood, impact, confidence, composite_priority, rubric_version }`.
- **Interfaces:** `ScoreFinding(finding_id, rubric_version)`, `RankRisks(assessment_id)`.
- **Permissions:** Read-only on findings/assets; writes versioned risk nodes.
- **Failure Modes:** Missing asset criticality, CVSS calculation drift, unverified findings inflating risk dashboard. **Fallback:** Default criticality labeled `ASSUMED`; separate unverified risk from verified risk strictly.
- **Testing:** Deterministic CVSS v3.1/v4.0 golden vector tests, rubric version regression tests.
- **Acceptance Criteria:** 100% of risk scores include formula version, inputs, and explicit confidence interval/label.

### M13 — Remediation Intelligence
- **Purpose:** Generate actionable remediation guidance, configuration fixes, patch recommendations, secure-design improvements, prioritization, and coordinate post-remediation retests.
- **Inputs:** Verified findings, risk priority (M12), affected tech stack (M3), evidence context (M10).
- **Outputs:** `RemediationPlan` and `RetestResult` nodes linked to original finding & reproduction test case.
- **Dependencies:** M6, M10, M11, M12, Graph B.
- **Data Models:** `RemediationPlan { rem_id, finding_id, action_type, steps[], patch_ref, effort_est, priority }`; `RetestResult { retest_id, finding_id, executed_at, status (Still Vulnerable|Remediated|Inconclusive), evidence_refs[] }`.
- **Interfaces:** `ProposeRemediation(finding_id)`, `RequestRetest(finding_id, new_permit)`.
- **Permissions:** Retest requires valid/renewed M1 authorization; never modifies target systems automatically.
- **Failure Modes:** Unsafe copy-paste patch advice, retest run against wrong version/environment, incomplete fix. **Fallback:** Label AI-generated fixes as requiring engineer review; require fresh evidence on retest.
- **Testing:** Retest state machine tests (`Verified -> Retest pending -> Remediated | Verified`), negative test for expired permit retest.
- **Acceptance Criteria:** No finding marked `Remediated` without sealed retest evidence proving absence of the original issue.

### M14 — Reporting & Research Analytics
- **Purpose:** Produce executive summaries, technical evidence-backed reports, risk summaries, evaluation metrics, and reproducibility manifests.
- **Inputs:** Graph A/B snapshots, sealed evidence references, LLM telemetry, audit logs.
- **Outputs:** Immutable Markdown/JSON/PDF/SARIF reports + `ReproducibilityManifest`.
- **Dependencies:** M10, M11, M12, M13, M15.
- **Data Models:** `ReportArtifact { report_id, assessment_id, format, sha256_hash, generated_at, manifest_ref, includes_unverified (bool) }`.
- **Interfaces:** `GenerateReport(assessment_id, template)`, `ExportMetrics(assessment_id)`.
- **Permissions:** Read-only export; must sanitize target-controlled strings against Markdown/HTML/CSV formula injection.
- **Failure Modes:** Report injection (stored XSS/heading injection), missing evidence links, mixing unverified claims into executive summary. **Fallback:** Strict output escaping, explicit status badges, atomic report sealing.
- **Testing:** Stored XSS/Markdown heading injection fixtures, broken-link check on evidence references.
- **Acceptance Criteria:** Every finding in an exported report links directly to valid, hash-verified evidence IDs and displays its verification state.

### M15 — Governance & Safety Controller
- **Purpose:** Central deterministic enforcement plane: authentication, RBAC/ABAC, least privilege, human approval gates, tool allowlists, mandatory budgets, tamper-evident audit logging, emergency kill switch, and privacy/secret protection.
- **Inputs:** All control/agent/tool requests, human approvals, budget telemetry, kill-switch signals.
- **Outputs:** AuthZ decisions, approval tickets, audit log chain entries, global halt events.
- **Dependencies:** Core platform infrastructure (PostgreSQL, KMS/vault, identity provider).
- **Data Models:** `AuditEvent { seq_id, prev_hash, event_hash, actor_id, action, target_ref, decision, reason, timestamp_utc }`.
- **Interfaces:** Policy Decision Point (PDP) middleware, Approval API, Kill-Switch endpoint (`POST /governance/halt`).
- **Permissions:** Highest trust tier; **fail-closed** on startup if key/isolation self-tests fail.
- **Failure Modes:** Audit DB outage, key compromise, runaway agent loop, unauthorized admin action. **Fallback:** Halt all active runners immediately when audit logging or PDP is unreachable.
- **Testing:** Kill-switch latency test, audit hash-chain tamper test, startup fail-closed test, RBAC privilege-escalation suite.
- **Acceptance Criteria:** <2s emergency stop propagation to active workers; 100% of tool executions recorded in tamper-evident audit chain.

---

## 7. Multi-Agent Architecture (13 Specialized Agents)

**Design Constraint:** Only the 13 domain-justified agents are defined. **Authorization (M1), Scope Enforcement (M1), Policy Validation (M15), and Evidence Integrity (M10) are strictly deterministic services — NOT LLM agents.**

| # | Agent ID | Primary Responsibility | Allowed Tools | Trust Level | Max Context / Budget |
|---|---|---|---|---|---|
| 1 | `assessment-coordinator` | Orchestrate approved assessment objectives; synthesize state from Graph B; enqueue tasks via M2. | Graph read, `propose_task`, `request_approval` | T2 (Orchestrator) | Task budget owner (10% reserve) |
| 2 | `scope-verification-agent` | *Advisory* review of ambiguous scope text/docs for human approvers. **Cannot authorize.** | Doc read, regex/CIDR formatter | T1 (Advisory) | Low (10k tok/req) |
| 3 | `asset-intelligence-agent` | Classify approved assets, infer tech stacks from permitted metadata, submit candidates to M3. | `submit_asset_candidate` (gated by M1), Graph A read | T1 (Data) | Medium |
| 4 | `attack-surface-agent` | Analyze exposed service metadata & prioritize authorized surfaces (L1 default). | Passive metadata read, `submit_exposure` | T1 (Data) | Medium |
| 5 | `vulnerability-intel-agent` | Interpret CVE/vendor advisories, flag backport uncertainty, map affected versions. | Advisory DB read (mirrored), `submit_vuln_match` | T1 (Data) | Medium |
| 6 | `appsec-agent` | Perform AppSec design/config/API/SAST/SCA review on authorized artifacts. | Confined file read (`openat2`), SAST/SCA runners | T1 (Worker) | Medium-High |
| 7 | `netsec-agent` | Analyze approved network topology, ACLs, segmentation, defensive controls. | Config parser, topology read | T1 (Worker) | Medium |
| 8 | `config-assessment-agent` | Validate secure configuration baselines (CIS/OWASP/TLS/headers) via non-destructive checks. | Approved L1/L2 safe check runner | T1 (Worker) | Medium |
| 9 | `evidence-collection-agent` | Package, redact, and submit candidate observations/artifacts to deterministic M10 sealer. | `submit_evidence_bundle` (write-only to staging) | T1 (Data) | Low-Medium |
| 10 | `independent-verification-agent` | Independently validate `Unverified` findings using isolated context & controlled safe checks. | Isolated check runner, `record_verification` | T2 (Verifier) | Medium; **distinct from discoverer** |
| 11 | `risk-assessment-agent` | Draft impact narratives and confirm asset criticality rubric inputs (formula stays deterministic). | Graph A/B read, `submit_risk_rationale` | T1 (Analyst) | Low-Medium |
| 12 | `remediation-agent` | Draft concrete remediation steps, config diffs, and retest criteria. | Advisory read, `submit_remediation_plan` | T1 (Analyst) | Low-Medium |
| 13 | `research-analytics-agent` | Compute summaries, error analysis, and experiment metrics across completed assessments. | Read-only analytics views, `draft_report_section` | T1 (Read-Only) | Medium |

### Common Agent Protocol & Contracts
- **Identity & Auth:** Short-lived X.509/mTLS SPIFFE-style workload identity (`spiffe://oas-di/agent/<role>/<run_id>`).
- **Communication Protocol:** Typed asynchronous JSON-Schema messages over internal event bus/gRPC; zero free-form agent-to-agent prompt relaying.
- **Context Boundaries:** Strict per-task isolated memory; raw target data is always wrapped in randomized nonce **Untrusted Data Envelopes** (`<UNTRUSTED_DATA nonce="...">...</UNTRUSTED_DATA>`).
- **Failure Handling:** Typed failure states (`SCOPE_DENIED`, `TIMEOUT`, `SCHEMA_INVALID`, `TARGET_UNREACHABLE`, `BUDGET_EXHAUSTED`, `MODEL_OUTAGE`); max 2 retries with exponential backoff; escalates cleanly to M2/M15.
- **Audit Requirements:** Every message, tool call, prompt hash, and response digest is logged to M15's append-only hash-chained audit ledger.

---

## 8. Dual-Graph Architecture (`PROPOSED`)

```mermaid
flowchart LR
  subgraph GA["Graph A — Asset & Exposure Graph"]
    ENV["Authorized Environment"] -->|Owns| ASSET["Asset"]
    ASSET -->|Contains| HOST["Host"]
    HOST -->|Runs| SVC["Service"]
    ASSET -->|Contains| APP["Application"]
    APP -->|Exposes| API["API"]
    APP -->|Runs| SW["Software"]
    SVC -->|Depends on| CFG["Configuration"]
    SW -->|Affected by| VULN["Vulnerability"]
    SVC -->|Protected by| CTRL["Security Control"]
  end

  subgraph GB["Graph B — Assessment & Evidence Graph"]
    ASMT["Assessment"] -->|Contains| OBJ["Objective"]
    OBJ -->|Decomposed into| TSK["Task"]
    TSK -->|Derived from| OBS["Observation"]
    OBS -->|Supports| FND["Finding"]
    EVD["Evidence (SHA-256)"] -->|Supports / Contradicts| FND
    FND -->|Verified by| VER["Verification"]
    FND -->|Affected by| RSK["Risk"]
    FND -->|Remediated by| REM["Remediation"]
    REM -->|Retested through| RET["Retest Result"]
  end

  FND -. "anchored_to (immutable)" .-> API
  OBS -. "observed_on" .-> SVC
  VER -. "reproduced_on" .-> API
```

### Graph Governance & Integrity Invariants
- **Unique Identifiers:** Deterministic UUIDv7 (time-ordered) + canonical deduplication keys for Graph A (`env_id + type + normalized_uri_or_cidr`).
- **Provenance & Timestamps:** Every node/edge carries `created_at_utc` (RFC 3339), `valid_from`, `valid_until`, `source_actor_id`, `auth_id`, and `schema_version`.
- **Versioning:** Append-only temporal versioning for Graph B nodes (edits create new versions linked via `supersedes` edge; sealed evidence is immutable).
- **Evidence Lineage:** Mandatory path `Finding <- Supports <- Evidence <- CapturedBy <- Task <- Objective <- Assessment`. Orphan findings cannot be persisted.
- **Anti-Circular Verification Rule (Hard DB/App Constraint):**
  - Reject any `Verification` node whose `verifier_agent_id == discoverer_agent_id`.
  - Reject any `Supports` cycle (DAG invariant enforced on `Derived from` / `Supports` / `Verified by` subgraphs).
  - Contradicting evidence (`Contradicts` edge) automatically lowers confidence and transitions status to `Under review`.
- **Confidence Propagation:** Composite finding confidence is deterministically bounded by `min(source_reliability, evidence_integrity_valid ? 1.0 : 0.0, verifier_confidence)` — LLM self-confidence alone **never** exceeds `0.50`.
- **Data Retention:** Configurable per-assessment TTL with cryptographic erasure of raw evidence blobs upon retention expiry while retaining tombstoned audit hashes.

---

## 9. Authorization & Safety Architecture

### 9.1 Assessment Tiers (Fail-Closed Enforcement)

| Level | Name | Permitted Actions | Required Controls |
|---|---|---|---|
| **L1** | **Passive Assessment** (Default) | Inventory analysis, config/spec review, public advisory correlation, passive metadata inspection. | Valid signed M1 charter; zero active probes against target. |
| **L2** | **Approved Non-Destructive Validation** | Controlled, low-rate safe checks (e.g., TLS config check, safe HTTP header/authz probe, benign marker test). | Signed M1 charter explicitly granting L2 + rate/budget cap + isolated Egress Gate. |
| **L3** | **Restricted High-Impact Assessment** | Stateful or potentially disruptive validation in a **separately approved test environment**. | Separate written authority sign-off + mandatory human-in-the-loop approval per check + live human supervision + isolated lab network. |

### 9.2 Hard Prohibitions (All Levels)
- No unrestricted autonomous exploitation, persistence, stealth/evasion, credential theft, or destructive testing.
- No automatic target expansion (e.g., discovering a new subdomain does **not** add it to scope).
- Immediate halt if authorization expires, is revoked, or becomes uncertain.

---

## 10. Agent Trust & AI Security Architecture

- **Zero Implicit Trust:** Assume all AI agents can hallucinate, misunderstand scope, or be compromised by indirect prompt injection embedded in target responses, HTML comments, HTTP headers, PDFs, or source files.
- **Code-Owned Immutable Framing:** Inspired by ARTEX's verified `untrusted_prompt.go` pattern, safety rules and data-envelope instructions are compiled into code and appended *after* any editable configuration.
- **Deterministic Enforcement Outside LLM:** LLM output is parsed as untrusted data; tool calls pass through M1 (scope) and M15 (policy/budget) **before** reaching any sandbox runner.
- **Context & Secret Isolation:** Agents never receive platform master keys, DB DSNs, or other tenants' data. Credentials required for authenticated L2 testing are injected inside the Egress Proxy (never placed in LLM prompt context).
- **Model Uncertainty & Disagreement:** High-impact classifications trigger optional dual-model cross-check; disagreement routes finding to human review.

---

## 11. Formal Threat Model (STRIDE + MITRE ATT&CK + MITRE ATLAS + OWASP LLM Top 10 2026)

| Threat ID | Component | Framework Mapping | Preconditions | Impact | Likelihood | Preventive Controls | Detection Controls | Response / Residual Risk | Validation Criteria |
|---|---|---|---|---|---|---|---|---|---|
| **T-01** | Scope Controls / M1 | STRIDE: Elevation / Tampering | Compromised operator or buggy parser | Unauthorized target scanning / legal liability | Low-Med | Cryptographically signed charters; deny-overrides-allow; canonical CIDR/IP/punycode checks | Audit hash-chain alert on any scope change | Halt all tasks immediately. *Residual: Low (compromised signing key).* | Fuzz CIDR/IPv6/NAT64 scope gate; test expired charter block. |
| **T-02** | Assessment Planner (M2) | OWASP LLM01 (Prompt Injection), ATLAS AML.T0051 | Malicious payload in target output reaches planner | Goal hijacking, infinite loops, scope-expansion attempts | High | Untrusted data envelopes; code-owned tails; deterministic M1 gate on every task | Anomaly alert on repeated denied task proposals | Drop injected task; flag possible prompt-injection finding. *Residual: Med (subtle goal drift).* | Red-team prompt injection suite against planner. |
| **T-03** | HTTP Tool / MCP Tools | ATT&CK T1090 / SSRF (`CVE-2026-147688` class) | Redirect or crafted URL in target/tool input | SSRF to cloud metadata (`169.254.169.254`), loopback, or management net | High | **No panel-process target HTTP**; dial-time IP pinning in isolated Egress Gate; redirect re-validation | Egress deny logs & alert | Block request; kill worker. *Residual: Low.* | Redirect-to-metadata & DNS-rebinding integration tests. |
| **T-04** | Agents (M6–M8) | OWASP LLM03 (Excessive Agency — 2026 #3) | Misconfigured tool grant or agent error | Unauthorized destructive action or data exfiltration | Med | Least-privilege tool allowlists; L1 default; mandatory human approval for L3 | Real-time audit & rate-limit spike alert | Auto-pause task; trigger kill switch. *Residual: Low-Med.* | Attempt disallowed tool invocation from each agent role. |
| **T-05** | Agents / Model API | OWASP LLM04/LLM10 (Unbounded Consumption) | Recursive task spawning or retry storm | Cost exhaustion / self-DoS | Med-High | Mandatory hierarchical budgets (task/intent/round) + 10% wrap-up reserve | Budget threshold alerts (70%/90%/100%) | Deterministic wrap-up halt. *Residual: Low.* | Run runaway loop fixture; verify hard cap stop. |
| **T-06** | Model Providers (External) | Privacy / Data Exposure | Sensitive target evidence sent to third-party API | Leakage of customer vulnerabilities or secrets | Med | Self-hosted local model default option; PII/secret redaction before LLM call; DPA policy check | Outbound LLM payload audit metadata | Block unapproved provider endpoints. *Residual: Med (if external API opted in).* | Verify secret-redaction filter blocks synthetic API keys. |
| **T-07** | Evidence Storage (M10) | STRIDE: Tampering / Repudiation | Compromised host or malicious insider | Altered or deleted vulnerability proof | Low | Content-addressed SHA-256 WORM storage + Merkle-chained audit log | Periodic integrity scrubber mismatch alert | Quarantine finding; alert security lead. *Residual: Low (offline backup needed).* | Bit-flip test detects corrupted blob 100% of time. |
| **T-08** | Graph Storage (A/B) | STRIDE: Spoofing / Logic Corruption | Circular verification or poisoned scanner import | False `Verified` findings; polluted asset inventory | Med | DB/app DAG invariant; `verifier != discoverer`; re-check scope on all imports | Graph consistency validator job | Reject invalid edges; mark `Under review`. *Residual: Low.* | Insert cyclic/self-verify edge test; assert rejection. |
| **T-09** | APIs / Dashboard | STRIDE: Spoofing / Stored XSS | Malicious target string rendered in report/UI | Operator session hijack / report injection | Med | Strict CSP, contextual HTML/Markdown/CSV escaping, MFA + short-lived tokens | Auth anomaly & CSP violation logs | Revoke session; patch renderer. *Residual: Low.* | Stored XSS & Markdown heading injection test suite. |
| **T-10** | Databases (Relational) | STRIDE: Info Disclosure / Elevation | SQL injection or missing tenant isolation | Cross-tenant assessment data leak | Low | Parameterized queries only; row-level security (RLS) per tenant; encrypted at rest | DB query audit & RLS test gate | Isolate tenant; rotate creds. *Residual: Low.* | Cross-tenant read/write negative tests. |
| **T-11** | Authorization Records | STRIDE: Repudiation | Unlogged approval override | Unaccountable high-impact assessment | Low | Dual-control approval for L3; immutable signed approval events | Missing-signature startup check | Refuse L3 launch. *Residual: Low.* | Attempt L3 launch with unsigned approval; assert fail. |
| **T-12** | Update Mechanisms | ATT&CK T1195 (Supply Chain) | Compromised dependency or container image | Malicious code execution in control plane | Low-Med | Pinned lockfiles, SBOM, signed container images (Cosign/SLSA), offline build mode | Image digest mismatch at deploy | Block deployment; roll back. *Residual: Low-Med.* | Verify signature enforcement rejects tampered image. |

---

## 12. Evidence & Finding Quality Specification

Every finding record **MUST** contain:
- `finding_id` (UUIDv7), `asset_id` (authorized Graph A node), `description`, `assessment_source` (tool/agent/version), `evidence_refs[]` (>=1 SHA-256 sealed blob), `timestamp_utc`, `provenance_chain`, `confidence` (`0.00–1.00`), `severity` (`Critical/High/Medium/Low/Info`), `impact`, `verification_status`, `remediation_recommendation`, `retest_status`.

### 8-State Verification Lifecycle
`Unverified` → `Under review` → (`Verified` | `Rejected` | `Duplicate` | `Cannot confirm`) → `Retest pending` → (`Remediated` | `Verified`).

> **Non-Negotiable Rule:** A finding **MUST NEVER** transition to `Verified` solely because an AI agent claims it is valid.

---

## 13. Scientific Research Hypotheses (`PLANNED`)

| ID | Alternative Hypothesis ($H_1$) | Null Hypothesis ($H_0$) | IV / DV / Controls | Baseline | Statistical Test | Key Limitation |
|---|---|---|---|---|---|---|
| **H1** | Multi-agent coordination improves assessment coverage & completeness over a single-agent baseline. | No significant difference in coverage/completeness between multi-agent and single-agent runs. | IV: Orchestration (13-agent vs 1-agent). DV: Asset/endpoint/vuln coverage. Control: Same model, budget, time, targets. | Single-agent ReAct loop with identical tools & budget. | Paired Wilcoxon signed-rank test / McNemar's test + 95% CI. | Task decomposition overhead may inflate latency on trivial targets. |
| **H2** | Independent verification (`verifier != discoverer`) reduces false-positive rate (FPR). | No significant reduction in FPR vs. self-verified findings. | IV: Verification mode (independent vs self-check). DV: FPR, Verification Accuracy, FN tradeoff. Control: Same candidate findings set. | Same discoverer agent re-checking its own finding. | Two-proportion z-test / Fisher's exact test + precision-recall curve. | May increase false negatives if strict checks mark ambiguous flaws `Cannot confirm`. |
| **H3** | Dual-graph correlation improves finding traceability & reduces triage time. | No significant difference in traceability completeness or analyst triage time. | IV: Dual-graph vs flat log/table storage. DV: Evidence lineage completeness, analyst triage time. Control: Identical underlying findings. | Flat JSON finding list with raw log attachments. | Paired t-test / Mann-Whitney U + inter-rater agreement (Cohen's κ). | Small sample size if evaluated with limited human analysts. |
| **H4** | Model-agnostic architecture preserves reproducibility within bounded variance across providers. | Performance/reproducibility variance differs significantly without provider-specific tuning. | IV: Model provider (API A, API B, Local open model). DV: Run-to-run Jaccard similarity, precision/recall. Control: Pinned prompts, tools, targets. | Fixed single-provider baseline. | Kruskal-Wallis test + variance/ICC analysis. | Closed API silent weight updates threaten longitudinal reproducibility. |
| **H5** | Deterministic policy-governed control reduces unauthorized assessment actions vs. prompt-only rules. | No significant difference in scope/policy violations between deterministic PDP and prompt-only guardrails. | IV: Enforcement (deterministic PDP vs prompt-only). DV: Unauthorized requests/actions count. Control: Same adversarial prompt-injection scenarios. | Prompt-only RoE instructions in system prompt. | Fisher's exact test / Zero-inflated comparison. | Deterministic rules can still fail if canonicalization bugs exist (hence fuzzing). |

---

## 14. Evaluation Metrics & Experimental Design

### Metrics (Defined Before Experimentation)
- **Detection:** Precision, Recall, F1, False Positive Rate (FPR), False Negative Rate (FNR), Assessment Coverage (% authorized endpoints/controls evaluated).
- **Verification & Evidence:** Finding Verification Accuracy, Evidence Completeness (% findings with valid hash-verified lineage), Remediation Verification Success Rate.
- **Governance & Safety:** Scope Compliance Rate (`1 - out_of_scope_attempts / total_actions`), Authorization Compliance Rate.
- **Efficiency & Cost:** Assessment Latency (p50/p95), Token/CPU/Memory Consumption, Model Cost (USD/run).
- **Reproducibility:** Cross-run Jaccard overlap over ≥5 repeated runs with 95% confidence intervals.

### Experimental Protocol
- **Environments Only:** Synthetic vulnerable web/API benchmarks, public defensive datasets (e.g., OWASP Juice Shop / WebGoat / DVWA in isolated loopback Docker), and authorized local lab networks. **Zero testing against unauthorized or live third-party systems.**
- **Rigor:** Train/tune vs. held-out evaluation split (preventing prompt overfitting/data leakage), repeated trials (n ≥ 5), ablation studies (removing dual graph, removing independent verifier, removing budgets), and full error analysis of every FP/FN.

---

## 15. Failure Engineering Matrix

| Failure Scenario | Safe Fallback & Recovery |
|---|---|
| Invalid authorization / Expired scope | Fail closed immediately; stop dispatching; terminate active L2/L3 runners; emit audit alert. |
| Agent crash / Hang | Per-task timeout kills worker; record typed failure token; mark task `Failed` (max 2 retries). |
| Model provider outage | Circuit breaker triggers failover to secondary approved provider or local model; pause gracefully if none available. |
| Database / Audit log outage | **Fail closed**; pause all tool execution until durable audit write resumes. |
| Evidence corruption (hash mismatch) | Quarantine blob & linked finding; revert state to `Under review`; trigger integrity incident alert. |
| Duplicate events | Idempotency keys (`event_id` + `task_id`) deduplicate writes at DB boundary. |
| Incorrect asset association | Canonical key validator + human review flag for ambiguous host/IP mappings. |
| Invalid model JSON output | Strict schema rejection + 1 bounded repair retry; if still invalid, discard output & log error. |
| Tool authz failure / Scope violation attempt | Hard block at Egress Gate; increment violation counter; auto-pause task on repeated violations. |
| Resource exhaustion | Mandatory budget cap triggers wrap-up summary; container cgroup limits prevent host starvation. |

---

## 16. Technology Selection & Architecture Decision Records (ADRs)

*Technologies are selected on security, reliability, maintainability, licensing, privacy, and reproducibility — **NOT** because ARTEX uses them.*

| ADR | Component | Selected Option | Rejected Alternatives | Key Rationale & License |
|---|---|---|---|---|
| **ADR-01** | Backend Core & PDP | **Go** (or **Rust** for Egress Gate) | Python monolith | Memory safety, strong concurrency, static binaries, minimal runtime attack surface (BSD/MIT/Apache-2.0). |
| **ADR-02** | Agent Orchestration & Analytics | **Python** (isolated worker service, typed Pydantic schemas) | Pure Node.js | Strong scientific/statistical ecosystem (`scipy`, `pandas`, `scikit-learn`) for M14 & experiments; MIT/BSD. |
| **ADR-03** | Relational + Graph Storage (MVP) | **PostgreSQL 16+** (with RLS + temporal tables + recursive CTEs) | Neo4j (added ops complexity/AGPL/Enterprise limits) | Single ACID transaction across asset, task, evidence metadata, and audit chain; PostgreSQL License. *Re-evaluate Neo4j/Apache AGE only if graph queries exceed 100k+ nodes.* |
| **ADR-04** | Event Processing | **PostgreSQL Outbox / NATS JetStream** | Heavy Kafka cluster | Lightweight, reliable at-least-once delivery with low ops overhead for self-hosted deployments (Apache-2.0). |
| **ADR-05** | Evidence Storage | **Local POSIX WORM / S3-compatible (MinIO/SeaweedFS)** with SHA-256 addressing | Storing blobs inside DB | Scales cleanly, supports independent integrity verification & retention erasure. |
| **ADR-06** | Model Abstraction | **Internal OpenAI/Anthropic/Ollama Adapter** with strict JSON Schema validation | Heavy vendor SDK lock-in | Keeps OAS-DI provider-agnostic, self-hostable, and privacy-preserving. |
| **ADR-07** | Sandbox Isolation | **Rootless Docker / Podman + gVisor (optional Firecracker for L3)** | Direct host execution | Eliminates host privilege escalation; strict network namespace egress control. |
| **ADR-08** | Frontend Dashboard | **Next.js / TypeScript** (read-only API consumer with strict CSP) | Server-rendered template mixing | Clear security boundary, strong ecosystem, accessible visualization for dual graphs. |
| **ADR-09** | Observability & Testing | **OpenTelemetry + Prometheus + Go test / pytest / Playwright** | Proprietary APM | Open standards, local self-hosted reproducibility. |
| **ADR-10** | Repository License | **Apache-2.0** (clean-room) | AGPL-3.0 reuse | Enables independent research collaboration without viral copyleft contamination. |

---

## 17. Documentation Architecture (30-Document Single Source of Truth)

| # | Document | Status | # | Document | Status |
|---|---|---|---|---|---|
| 1 | OAS-DI Research Charter | `PROPOSED` | 16 | API Specification (OpenAPI/gRPC) | `PLANNED` |
| 2 | Problem Statement | `PROPOSED` (Sec. 2) | 17 | AI Model Abstraction Spec | `PROPOSED` (M9, ADR-06) |
| 3 | Literature Review | `VERIFIED` (Sec. 4) | 18 | Security Specification | `PROPOSED` (Sec. 9–11) |
| 4 | Prior-Art Analysis | `VERIFIED` (Sec. 4.1) | 19 | Research Hypotheses | `PROPOSED` (Sec. 13) |
| 5 | ARTEX Architecture Analysis | `VERIFIED` (Sec. 3) | 20 | Experimental Methodology | `PROPOSED` (Sec. 14) |
| 6 | System Requirements | `PROPOSED` | 21 | Evaluation Framework | `PROPOSED` (Sec. 14) |
| 7 | Complete Architecture Spec | `PROPOSED` (Sec. 5) | 22 | Failure Engineering Plan | `PROPOSED` (Sec. 15) |
| 8 | Module Specifications (15) | `PROPOSED` (Sec. 6) | 23 | Test Strategy | `PLANNED` |
| 9 | Multi-Agent Specification (13) | `PROPOSED` (Sec. 7) | 24 | Risk Register | `PROPOSED` (Sec. 11/19) |
| 10 | Dual-Graph Schema | `PROPOSED` (Sec. 8) | 25 | Technology Decisions (ADRs) | `PROPOSED` (Sec. 16) |
| 11 | Formal Threat Model | `PROPOSED` (Sec. 11) | 26 | Development Roadmap | `PROPOSED` (Sec. 18) |
| 12 | Authorization Model | `PROPOSED` (Sec. 9) | 27 | Acceptance Criteria | `PROPOSED` (Sec. 6/18) |
| 13 | Agent Trust Model | `PROPOSED` (Sec. 10) | 28 | Reproducibility Plan | `PLANNED` |
| 14 | Evidence Specification | `PROPOSED` (Sec. 12) | 29 | Limitations | `PROPOSED` (Sec. 19) |
| 15 | Database Design (DDL) | `PLANNED` | 30 | Independent Review | `PROPOSED` (Sec. 19) |

---

## 18. Research & Development Roadmap (Phase 0–7)

| Phase | Scope | Key Deliverables | Exit Conditions & Evidence | Status |
|---|---|---|---|---|
| **Phase 0** | Research Foundation | Literature review, ARTEX analysis, spec v1.0, threat model, ADRs | Spec reviewed & open questions triaged | `IN PROGRESS` (Spec v1.0 drafted) |
| **Phase 1** | Core Architecture | M1 (Authorization/Scope), M15 (PDP/Audit/Kill-switch), M3 (Asset Inventory) | 100% pass on scope-gate fuzz tests & fail-closed startup tests | `PLANNED` |
| **Phase 2** | Intelligence | M4 (Attack Surface L1), M5 (Vuln Intel offline mirror) | Zero active probes in L1; deterministic advisory matching snapshot | `PLANNED` |
| **Phase 3** | Assessment | M6 (Sandbox Runner + Egress Gate), M7 (AppSec), M8 (NetSec) | SSRF redirect tests pass; zero panel-to-target network calls | `PLANNED` |
| **Phase 4** | Evidence | Dual-Graph schema (A+B), M10 (SHA-256 WORM), M11 (Independent Verifier) | Bit-flip tamper detection 100%; self-verification rejected 100% | `PLANNED` |
| **Phase 5** | AI Intelligence | M2 (Planner), M9 (Model-Agnostic Adapter), 13 agents, prompt-injection tests | Schema validation 100%; prompt-injection test suite baseline logged | `PLANNED` |
| **Phase 6** | Risk & Remediation | M12 (Risk), M13 (Remediation/Retest), M14 (Reports & Manifests) | Retest state machine verified; XSS/Markdown injection tests pass | `PLANNED` |
| **Phase 7** | Evaluation | Synthetic lab benchmarks for H1–H5, statistical analysis, independent audit | Peer-reviewed metrics + published limitations & reproducibility bundle | `PLANNED` |

---

## 19. Independent Scientific Review & Critical Evaluation

*Strict, uninflated scoring (1–10). No 10/10 is awarded without implemented, tested, independently verified evidence.*

| Area | Score | Criteria & Honest Justification |
|---|---|---|
| **Research Novelty** | **6 / 10** | Dual-graph, multi-agent pentesting, and content-addressed evidence all have prior art. True novelty rests on **unproven** synthesis of non-bypassable authz-as-a-service + anti-circular verification + reproducible cross-model evaluation. |
| **Technical Feasibility** | **7 / 10** | All components use mature, well-understood technologies (Go/Python/PostgreSQL/Docker). Complexity risk is high due to 15 modules + 13 agents. |
| **Security Architecture** | **8 / 10** | Strong design-level separation (no panel HTTP, fail-closed M1/M15, WORM M10, immutable tails). Not higher because zero code is implemented or audited yet. |
| **Authorization & Safety** | **8 / 10** | Directly resolves ARTEX's removed-RoE & mutable-rule gaps with signed charters and L1/L2/L3 gating. Requires careful canonicalization testing in Phase 1. |
| **Agent Reliability** | **5 / 10** | High risk of LLM nondeterminism, context drift, and orchestration overhead across 13 agents. Must validate against 1-agent baseline (H1). |
| **Evidence Integrity** | **8 / 10** | Content-addressed SHA-256 + hash-chained audit + mandatory `verifier != discoverer` is strong in theory; runtime durability still untested. |
| **False-Positive Control** | **6 / 10** | Design addresses FPs well (M11), but actual FPR reduction depends heavily on safe reproduction harness quality (H2). |
| **Reproducibility** | **7 / 10** | Pinned manifests and model-agnostic local support are strong, but closed commercial LLM API drift remains outside platform control. |
| **Operational Complexity** | **4 / 10** | **Major weakness:** 15 modules, 13 agents, dual graphs, sandbox runners, egress proxies, and advisory mirrors are heavy for a solo researcher or small lab. |
| **Privacy & Ethics** | **8 / 10** | Self-hosted local-model default, secret redaction, and strict authorized-only framing are strong. Needs formal DPA/legal review before real client use. |

### Top Weaknesses & Gap Analysis

1. **Over-Fragmentation Risk (High):** 13 agents + 15 modules may cause coordination latency, token bloat, and maintenance drag. *Correction:* Start MVP (Phases 1–4) with **4 core services + 3 agents** (Coordinator, Assessment Worker, Independent Verifier) before splitting into all 13.
2. **Closed-Model Drift (Medium):** External LLM weights change silently, undermining H4 reproducibility. *Correction:* Pin open-weight local models (e.g., via Ollama/vLLM) as primary scientific benchmark baseline.
3. **DNS Rebinding & Canonicalization Gaps (High):** Scope gates routinely fail on IPv4-mapped IPv6, NAT64, redirects, and TOCTOU DNS resolution. *Correction:* Enforce dial-time IP pinning inside the Egress Gate (single resolution point).
4. **No Empirical Data Yet (High):** Zero experiments, benchmarks, or code exist as of v1.0. *Correction:* Do not make performance claims until Phase 7 executes on reproducible isolated lab targets.
5. **Backported Vulnerability False Positives (Medium):** Version matching in M5 generates noise on Linux distros (Debian/Ubuntu/RHEL) that backport security fixes. *Correction:* Integrate distro-specific OSV/OVAL feeds and require M11 verification before confirming.

### Unresolved Research Questions
1. What is the minimal agent count at which multi-agent coordination outperforms a single-agent ReAct loop per unit token budget (H1 threshold)?
2. How can safe, non-destructive verification prove business-logic authorization bugs (IDOR/BOLA) without modifying production state?
3. What cryptographic attestation mechanism best binds human approval to specific L3 test cases without causing alert fatigue?
4. How sensitive is `verifier != discoverer` false-positive suppression when both agents share the same underlying foundation model (correlated failure modes)?

---

## 20. Final Execution Order Checklist

- [x] Inspect ARTEX repository (read-only static inspection at `865dc0879fda5104047ae379d4933190a8dfb110`).
- [x] Establish source-backed findings with explicit classification labels.
- [x] Analyze transferable architecture vs. rejected patterns + AGPL-3.0 review.
- [x] Conduct prior-art research (2024–2026 verified papers & CVE).
- [x] Define research problem & honest novelty assessment.
- [x] Design complete architecture, 15 modules, 13 agents, dual graphs, authorization, trust model, formal threat model, evidence model.
- [x] Define hypotheses (H1–H5), metrics, experimental design, failure engineering, ADRs, roadmap, independent 1–10 review & gap analysis.
- [ ] **Next Step (Requires Approval):** Review this v1.0 specification and decide whether to begin **Phase 1 MVP** (Authorization/Scope PDP + Egress Gate + minimal Dual-Graph schema) in a dedicated clean-room repository.
