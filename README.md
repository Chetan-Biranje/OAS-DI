<div align="center">

<img src="assets/hero-3d.jpg" alt="OAS-DI 3D Isometric Dual-Graph Architecture" width="100%" />

<br />

# OAS-DI

### **Offensive Assessment & Security Discovery Intelligence**

*An independent, self-hosted, model-agnostic, multi-agent cybersecurity research platform built on deterministic authorization, dual-graph evidence lineage, and reproducible verification.*

<p>
  <a href="https://github.com/Chetan-Biranje/OAS-DI/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Chetan-Biranje/OAS-DI/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI&color=10b981" alt="CI Status" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-Apache_2.0-00f0ff?style=for-the-badge" alt="License: Apache 2.0" />
  </a>
  <a href="go.mod">
    <img src="https://img.shields.io/badge/Go-1.24.3-6366f1?style=for-the-badge&logo=go&logoColor=white" alt="Go Version" />
  </a>
  <a href="docs/ARCHITECTURE_SPEC_v1.0.md">
    <img src="https://img.shields.io/badge/Status-Phase_1_Core_MVP-f59e0b?style=for-the-badge" alt="Status: Phase 1 Core MVP" />
  </a>
</p>

<p>
  <a href="#-architecture-at-a-glance">Architecture</a> •
  <a href="#-phase-1-core-status">Status Matrix</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="docs/ARCHITECTURE_SPEC_v1.0.md">Master Spec v1.0</a> •
  <a href="CONTRIBUTING.md">Contributing</a> •
  <a href="SUPPORT.md">Support</a> •
  <a href="SECURITY.md">Security</a>
</p>

</div>

---

> [!IMPORTANT]
> **Authorized Research Use Only.** OAS-DI is a clean-room, open-source research platform designed strictly for **authorized security assessments**, defensive verification, and isolated laboratory environments. It prohibits unrestricted exploitation, persistence, stealth/evasion, credential theft, and destructive testing.

---

## ⚡ Why OAS-DI?

Most AI security tools optimize for *autonomous exploitation* or *CTF flags* while treating authorization, scope enforcement, and evidence integrity as afterthoughts. **OAS-DI flips that priority stack:**

| # | Core Principle | What It Enforces |
| :---: | :--- | :--- |
| **1** | **Authorization Before Assessment** | Deterministic Ed25519-signed charters must verify before any task runs. |
| **2** | **Scope Before Discovery** | Deny-overrides-allow canonical scope gate blocks out-of-scope, expired, and metadata/loopback targets. |
| **3** | **Evidence Before Findings** | Content-addressed SHA-256 WORM storage binds every finding to immutable proof. |
| **4** | **Verification Before Conclusions** | Independent verifier separation (`verifier ≠ discoverer`) — no LLM self-certification. |
| **5** | **Safety Before Automation** | Passive (`L1`) and non-destructive (`L2`) default; restricted high-impact (`L3`) requires separate lab + human sign-off. |
| **6** | **Remediation Before Completion** | Findings close only after sealed retest evidence confirms remediation. |

---

## 🧊 Architecture at a Glance

OAS-DI separates **deterministic governance services** (zero LLM trust) from **scoped AI reasoning agents** and **dual linked graphs**:

```mermaid
flowchart TB
  subgraph GOV["Deterministic Governance Plane (No LLM Trust)"]
    M1["M1: Authorization & Scope PDP\n(Ed25519 + Deny-Overrides-Allow)"]
    M15["M15: Governance Controller\n(Hash-Chained Audit + Kill Switch + Budgets)"]
    M10["M10: WORM Evidence Store\n(Content-Addressed SHA-256)"]
  end

  subgraph GRAPHS["Dual-Graph Data Plane (Planned PostgreSQL 16+)"]
    GA[("Graph A\nAsset & Exposure")]
    GB[("Graph B\nAssessment & Evidence")]
  end

  subgraph FUTURE["Planned Orchestration & Assessment Planes (Phases 2–7)"]
    EG["Isolated Sandbox & Egress Gate"]
    AI["Model-Agnostic Multi-Agent Layer\n(Planner + Workers + Independent Verifier)"]
  end

  M15 --> M1
  M1 --> EG
  EG --> M10
  M10 --> GB
  GA -. "anchored_to" .- GB
  AI -. "Gated by M1 & M15" .-> EG
```

### Dual-Graph Lineage (Graph A ↔ Graph B)

- **Graph A — Asset & Exposure:** `authorized_environment → asset → host → service / application → api / software → configuration / vulnerability / security_control`
- **Graph B — Assessment & Evidence:** `assessment → objective → task → observation → finding ← evidence (SHA-256) → verification → risk → remediation → retest_result`
- **Hard Anti-Circular Rule:** `verifier_agent_id <> discoverer_agent_id` enforced at the schema layer. No `Unverified` finding may exceed `0.500` confidence.

---

## 📊 Phase 1 Core Status (Honest Engineering Matrix)

> We strictly separate **implemented & tested** code from **planned** architecture.

| Component | Path | Status | Verification |
| :--- | :--- | :---: | :--- |
| **M1 — Authorization & Scope Gate** | [`internal/authz/scope.go`](internal/authz/scope.go) | ✅ `IMPLEMENTED` / `TESTED` | `24/24` race-enabled subtests pass (Ed25519, CIDR, IPv4-mapped, NAT64, zoned IPv6 rejection, metadata hard-blocks, expiry, revocation). |
| **M6 — Dial-Time IP-Pinning Egress Gate** | [`internal/egress/gate.go`](internal/egress/gate.go) | ✅ `IMPLEMENTED` / `TESTED` | Blocks SSRF, DNS rebinding, non-HTTP(S) schemes, URL userinfo, and out-of-scope/metadata redirects. |
| **M9 — Prompt-Injection Envelopes & Strict JSON** | [`internal/llm/envelope.go`](internal/llm/envelope.go) | ✅ `IMPLEMENTED` / `TESTED` | Immutable safety tail, randomized-nonce `<UNTRUSTED_DATA>`, strict JSON validation. |
| **M10 — WORM Evidence Store + Redaction** | [`internal/evidence/`](internal/evidence/) | ✅ `IMPLEMENTED` / `TESTED` | Atomic staging, `fsync`, `syncDir`, `os.Root`, `0400` blobs, bit-flip check, secret redaction. |
| **M11 — Independent Verification Engine** | [`internal/verify/verify.go`](internal/verify/verify.go) | ✅ `IMPLEMENTED` / `TESTED` | `verifier ≠ discoverer`, WORM evidence check, 8-state lifecycle, duplicate fingerprint, confidence cap `≤ 0.50`. |
| **M12 — Deterministic Risk Engine** | [`internal/risk/risk.go`](internal/risk/risk.go) | ✅ `IMPLEMENTED` / `TESTED` | Formula-versioned (`oasdi-risk-v1.0`) scoring with criticality, exposure, EPSS/KEV, verified-first ranking. |
| **M13 — Remediation & Retest State Machine** | [`internal/remediation/remediation.go`](internal/remediation/remediation.go) | ✅ `IMPLEMENTED` / `TESTED` | Verified-only plans, mandatory engineer review for AI advice, M11 retest delegation. |
| **M14 — Safe Reports & SARIF v2.1.0** | [`internal/report/report.go`](internal/report/report.go) | ✅ `IMPLEMENTED` / `TESTED` | HTML/Markdown-injection-safe reports, SARIF v2.1.0 export, SHA-256 `ReproducibilityManifest`. |
| **M15 — Audit Chain, Kill Switch & Budgets** | [`internal/governance/governance.go`](internal/governance/governance.go) | ✅ `IMPLEMENTED` / `TESTED` | `3/3` race-enabled tests pass (SHA-256 chain tamper detection, atomic halt, mandatory 10% budget reserve). |
| **Task Permit Tokens** | [`internal/permit/permit.go`](internal/permit/permit.go) | ✅ `IMPLEMENTED` / `TESTED` | Short-lived (≤1h) Ed25519 permits bound to agent, level, category, and token cap. |
| **CLI (`oasdi`)** | [`cmd/oasdi/main.go`](cmd/oasdi/main.go) | ✅ `IMPLEMENTED` / `TESTED` | `keygen`, `charter sign/verify`, `scope check`, `evidence seal/verify` (end-to-end tested). |
| **Dual-Graph PostgreSQL Schema** | [`schema/001_phase1_dual_graph.sql`](schema/001_phase1_dual_graph.sql) | ✅ `CI-VERIFIED` | PostgreSQL 16 CI job tests DDL & negative constraints (`verifier ≠ discoverer`, `confidence ≤ 0.500`). |
| **Master Research & Architecture Spec** | [`docs/ARCHITECTURE_SPEC_v1.0.md`](docs/ARCHITECTURE_SPEC_v1.0.md) | 📘 `PROPOSED` | Complete 15-module, 13-agent, threat model, H1–H5 hypotheses & ADRs. |
| **Roadmap & Changelog** | [`ROADMAP.md`](ROADMAP.md) · [`CHANGELOG.md`](CHANGELOG.md) | 🗺 `LIVE` | Full Tier 1–6 prioritized expansion plan and version history. |

---

## 🚀 Quick Start

**Prerequisites:** Go `1.24.3+` (zero external dependencies in `v0.5.0-alpha`).

```bash
git clone https://github.com/Chetan-Biranje/OAS-DI.git
cd OAS-DI

# Static analysis, build & race-enabled tests
go vet ./...
go build ./...
go test -race -v ./...

# Build and run the deterministic CLI
go run ./cmd/oasdi keygen --pub /tmp/auth.pub --priv /tmp/auth.key
```

---

## 🗺️ Roadmap

<details>
<summary><b>Click to expand Phase 0 – Phase 7 Research & Build Roadmap</b></summary>

| Phase | Milestone | Status |
| :--- | :--- | :---: |
| **Phase 0** | Literature review, prior-art analysis, threat model, spec v1.0, ADRs | ✅ Drafted |
| **Phase 1** | Deterministic M1 (Authz/Scope), M15 (Audit/Kill Switch/Budgets), M10 (WORM Store), Dual-Graph DDL | 🟡 Core Done |
| **Phase 2** | Passive Attack Surface (M4) & Offline Vulnerability Intelligence (M5) | 🗓 Planned |
| **Phase 3** | Isolated Sandbox Runner + Dial-Time IP-Pinning Egress Gate (M6/M7/M8) | 🗓 Planned |
| **Phase 4** | Live Dual-Graph Persistence & Independent Verification Engine (M11) | 🗓 Planned |
| **Phase 5** | Model-Agnostic Orchestrator (M2/M9) & Prompt-Injection Hardening | 🗓 Planned |
| **Phase 6** | Risk Scoring (M12), Remediation & Retest Engine (M13), Reporting (M14) | 🗓 Planned |
| **Phase 7** | Reproducible Lab Benchmarks for Hypotheses H1–H5 & Independent Review | 🗓 Planned |

</details>

---

## 🤝 Contributing, Support & Security

- **Want to contribute?** Read [CONTRIBUTING.md](CONTRIBUTING.md) (clean-room Apache-2.0 rules, testing standards, PR checklist).
- **Need help or have a research question?** See [SUPPORT.md](SUPPORT.md).
- **Found a security vulnerability?** Do **not** open a public issue — follow [SECURITY.md](SECURITY.md).
- **Community guidelines:** See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## 📄 Independence & License

- **OAS-DI** is an independent, **clean-room** research project licensed under **[Apache License 2.0](LICENSE)**.
- It is **not** a module, extension, fork, or dependency of BIT-DI or ARTEX.
- Architectural lessons were studied independently from peer-reviewed prior art and public documentation (see [`docs/ARCHITECTURE_SPEC_v1.0.md`](docs/ARCHITECTURE_SPEC_v1.0.md) Section 3–4); **zero code was copied** from AGPL-3.0 repositories.

<div align="center">
  <br />
  <sub>Built with scientific rigor • <i>Authorization, safety, evidence quality, and reproducibility over autonomy.</i></sub>
</div>
