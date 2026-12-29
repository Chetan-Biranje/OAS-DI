# Changelog

All notable changes to **OAS-DI** are documented in this file.

## [0.5.0-alpha] - 2026-12-29
### Added
- **Tier 1 Complete**: `os.Root` symlink-traversal confinement in `internal/evidence/store.go` and `govulncheck` CI step.
- **Task Permit Tokens (`internal/permit`)**: Short-lived (≤1h) Ed25519-signed permits bound to agent, charter, safety level, category, and token budget.
- **M13 Remediation (`internal/remediation`)**: Plans tied strictly to `Verified` findings, mandatory `RequiresEngineerReview` for AI-authored guidance, and M11 retest delegation.
- **M9 Prompt-Injection Hardening (`internal/llm`)**: Code-owned immutable safety tails, randomized-nonce `<UNTRUSTED_DATA>` envelopes (neutralizing closing-tag spoofing), and strict JSON decoder.

## [0.4.0-alpha] - 2026-12-29
### Added
- **M12 Risk Intelligence (`internal/risk`)**: Explainable, formula-versioned (`oasdi-risk-v1.0`) risk scoring using base score, asset criticality, exposure, EPSS, KEV flag, and M11 confidence cap. Zero active risk assigned to `Rejected`, `Duplicate`, or `Remediated` findings.
- **M14 Reporting (`internal/report`)**: Injection-safe Markdown report generator (HTML/script/heading/table escaping), valid SARIF v2.1.0 JSON exporter, and SHA-256 `ReproducibilityManifest`.

## [0.3.0-alpha] - 2026-12-29
### Added
- **M11 Independent Verification Engine (`internal/verify`)**: Enforces `verifier_agent_id != discoverer_agent_id`, WORM evidence integrity, 8-state finding lifecycle, duplicate fingerprinting, and `0.50` unverified confidence cap.
- **CLI End-to-End Tests (`cmd/oasdi/main_test.go`)**: 100% package test coverage across the repo.

## [0.2.0-alpha] - 2026-12-29
### Added
- **M6 Egress Gate (`internal/egress`)**: Dial-time IP pinning, DNS rebinding rejection, strict HTTP(S) scheme check, userinfo blocking, and redirect-hop re-validation against M1.
- **M10 Secret Redaction (`internal/evidence/redact.go`)**: Pre-seal redaction for AWS keys, GitHub tokens, API keys, Bearer headers, URL basic-auth credentials, and private key blocks.
- **CLI (`cmd/oasdi`)**: `keygen`, `charter sign`, `charter verify`, `scope check`, `evidence seal`, and `evidence verify`.
- **PostgreSQL 16 CI job**: Applies `schema/001_phase1_dual_graph.sql` and runs negative constraint tests (`verifier_agent_id <> discoverer_agent_id`, `confidence <= 0.500` when `Unverified`).
- **Open-Source Docs**: Added `ROADMAP.md`, `CHANGELOG.md`, and `.github/dependabot.yml`.

### Fixed
- **M1 Security Fix**: Rejected zone-qualified IPv6 literals (e.g., `fe80::1%eth0`, `::1%lo`) in `internal/authz/scope.go` to prevent `netip.Prefix.Contains` bypass.
- **M10 Durability**: Added `syncDir` parent directory `fsync` after atomic rename.
- **License Detection**: Replaced `LICENSE` with verbatim official Apache-2.0 text so GitHub detects `apache-2.0`.

## [0.1.0-alpha] - 2026-12-27
### Added
- Initial clean-room open-source release of **OAS-DI Master Research & Architecture Specification v1.0**.
- Phase 1 deterministic core: M1 (`internal/authz`), M15 (`internal/governance`), M10 (`internal/evidence`), and dual-graph PostgreSQL DDL (`schema/001_phase1_dual_graph.sql`).
- Next-level 3D README, `CONTRIBUTING.md`, `SUPPORT.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, and GitHub Actions CI.
