# OAS-DI Roadmap

> **Honest Tracking:** Items are marked strictly by current evidence state: `IMPLEMENTED` / `TESTED` / `PLANNED` / `BLOCKED`.

## Tier 1 — Immediate Foundation Hardening
- [x] **M1 Authorization & Scope Gate** (`internal/authz`) — Ed25519 charters, deny-overrides-allow, metadata/CGNAT/IPv4-mapped/NAT64/zoned-IPv6 hard blocks (`IMPLEMENTED` / `TESTED`).
- [x] **M15 Governance Controller** (`internal/governance`) — SHA-256 hash-chained audit ledger, atomic kill switch, mandatory-on 10% budget reserve (`IMPLEMENTED` / `TESTED`).
- [x] **M10 WORM Evidence Store + Secret Redaction** (`internal/evidence`) — atomic staging, `fsync`, `syncDir`, `0400` blobs, credential redaction filter (`IMPLEMENTED` / `TESTED`).
- [x] **CLI Tool (`cmd/oasdi`)** — `keygen`, `charter sign/verify`, `scope check`, `evidence seal/verify` (`IMPLEMENTED`).
- [x] **Live PostgreSQL 16 Schema CI** (`.github/workflows/ci.yml`) — DDL + negative constraint tests (`CI ADDED`).
- [x] **Dependabot & Open-Source Governance** — Apache-2.0, `CONTRIBUTING.md`, `SUPPORT.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` (`IMPLEMENTED`).
- [ ] `os.Root` confinement in `internal/evidence` & `govulncheck` CI job (`PLANNED`).

## Tier 2 — Core Security Differentiators
- [x] **M6 Dial-Time IP-Pinning Egress Gate** (`internal/egress`) — DNS rebinding & unchecked redirect SSRF defense (`IMPLEMENTED` / `TESTED`).
- [ ] Rootless Docker / Podman Sandbox Worker Runner (optional gVisor/Firecracker for L3) (`PLANNED`).
- [ ] Short-lived signed Task Permit Tokens (`PLANNED`).
- [ ] M4 Passive Attack Surface Engine (L1) (`PLANNED`).
- [ ] M5 Offline Vulnerability Intelligence Mirror (NVD, OSV, GHSA, CISA KEV, EPSS) (`PLANNED`).

## Tier 3 — Verification, Risk & Remediation
- [x] **M11 Independent Verification Engine** (`internal/verify`) — `verifier != discoverer`, WORM evidence check, duplicate fingerprinting, 8-state lifecycle, confidence cap (`IMPLEMENTED` / `TESTED`).
- [x] **M12 Deterministic Risk Engine** (`internal/risk`) — explainable formula (`oasdi-risk-v1.0`), criticality, exposure, EPSS/KEV, unverified cap, verified-first ranking (`IMPLEMENTED` / `TESTED`).
- [ ] M13 Remediation & Retest State Machine (`PLANNED`).
- [x] **M14 Safe Markdown, SARIF v2.1.0 & Reproducibility Manifest** (`internal/report`) — injection-escaped reports + SHA-256 manifest (`IMPLEMENTED` / `TESTED`).
- [ ] Offline Evidence Bundle Export/Import verifier (`PLANNED`).

## Tier 4 — Model-Agnostic AI & Multi-Agent Layer
- [ ] M9 Model-Agnostic Adapter (OpenAI-compatible, Anthropic, Ollama/vLLM) + strict JSON Schema (`PLANNED`).
- [ ] Code-owned immutable prompt-injection tails + randomized nonce `<UNTRUSTED_DATA>` envelopes (`PLANNED`).
- [ ] Lean 3-Agent MVP (Coordinator, Assessment Worker, Independent Verifier) before scaling to 13 agents (`PLANNED`).
- [ ] Cross-model disagreement detector & typed failure tokens (`PLANNED`).

## Tier 5 — Web UI, Observability & Enterprise Scale
- [ ] Interactive Dual-Graph Dashboard (Next.js + TypeScript) (`PLANNED`).
- [ ] RBAC/ABAC, OIDC/SSO, MFA, Dual-Control L3 Approvals & Postgres RLS (`PLANNED`).
- [ ] OpenTelemetry + Prometheus + Grafana stack (`PLANNED`).
- [ ] Hardened Docker Compose & Kubernetes Helm chart + `NetworkPolicy` (`PLANNED`).
- [ ] Safe Check-Catalog Plugin SDK (`PLANNED`).

## Tier 6 — Scientific Research & Benchmarks
- [ ] Isolated lab benchmark suite (OWASP Juice Shop, WebGoat, synthetic authz/IDOR) for H1–H5 (`PLANNED`).
- [ ] Python statistical evaluation & ablation scripts (Wilcoxon, Fisher, McNemar, 95% CI) (`PLANNED`).
- [ ] Public prompt-injection red-team corpus & reproducible preprint (`PLANNED`).
