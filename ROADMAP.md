# OAS-DI — Advanced Research & Engineering Roadmap

Status: Research roadmap; no novelty claim is verified.  
Scope: Authorized security assessment, deterministic authorization, evidence integrity, independent verification, and reproducible defensive research.

## 1. Mission

Research how an authorized assessment pipeline can maintain verifiable consistency between authorization state, the action actually executed, collected evidence, and final findings under policy changes, partial failures, and adversarial inputs.

OAS-DI is restricted to owned assets, written authorization, bounded scope, and safe assessment methods. Unrestricted exploitation, persistence, stealth/evasion, credential theft, destructive testing, and third-party testing without permission are out of scope.

### Current Implementation Status (`v0.5.0-alpha`)

- **Tier 1 — Foundation Hardening:**
  - [x] M1 Authorization & Scope Gate (`internal/authz`) — Ed25519 charters, deny-overrides-allow, metadata/CGNAT/IPv4-mapped/NAT64/zoned-IPv6 hard blocks (`IMPLEMENTED` / `TESTED`).
  - [x] M15 Governance Controller (`internal/governance`) — SHA-256 hash-chained audit ledger, atomic kill switch, mandatory-on 10% budget reserve (`IMPLEMENTED` / `TESTED`).
  - [x] M10 WORM Evidence Store + Secret Redaction (`internal/evidence`) — atomic staging, `fsync`, `syncDir`, `os.Root`, `0400` blobs, credential redaction (`IMPLEMENTED` / `TESTED`).
  - [x] CLI Tool (`cmd/oasdi`) — `keygen`, `charter sign/verify`, `scope check`, `evidence seal/verify` (`IMPLEMENTED` / `TESTED`).
  - [x] Live PostgreSQL 16 Schema CI & `govulncheck` CI (`.github/workflows/ci.yml`) (`CI ADDED`).
  - [x] Dependabot & Open-Source Governance — Apache-2.0, `CONTRIBUTING.md`, `SUPPORT.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` (`IMPLEMENTED`).
- **Tier 2 — Core Security Differentiators:**
  - [x] M6 Dial-Time IP-Pinning Egress Gate (`internal/egress`) (`IMPLEMENTED` / `TESTED`).
  - [x] Short-lived signed Task Permit Tokens (`internal/permit`) — Ed25519, max 1h TTL (`IMPLEMENTED` / `TESTED`).
  - [ ] Rootless Docker/Podman Sandbox Runner, M4 Passive ASM, M5 Offline Vuln Intel (`PLANNED`).
- **Tier 3 — Verification, Risk & Remediation:**
  - [x] M11 Independent Verification Engine (`internal/verify`) — `verifier != discoverer`, 8-state lifecycle, confidence cap `≤ 0.50` (`IMPLEMENTED` / `TESTED`).
  - [x] M12 Deterministic Risk Engine (`internal/risk`) — `oasdi-risk-v1.0` (`IMPLEMENTED` / `TESTED`).
  - [x] M13 Remediation & Retest State Machine (`internal/remediation`) (`IMPLEMENTED` / `TESTED`).
  - [x] M14 Safe Markdown, SARIF v2.1.0 & Reproducibility Manifest (`internal/report`) (`IMPLEMENTED` / `TESTED`).
  - [ ] Offline Evidence Bundle Export/Import verifier (`PLANNED`).
- **Tier 4 — AI & Multi-Agent Layer:**
  - [x] M9 Prompt-Injection Envelopes & Strict JSON Decoder (`internal/llm`) (`IMPLEMENTED` / `TESTED`).
  - [ ] Model-Agnostic Adapter, Lean 3-Agent MVP, Cross-model disagreement detector (`PLANNED`).

## 2. Research ownership

OAS-DI owns assessment scope, authorization, action permits, enforcement, evidence lineage, independent finding verification, risk explanation, and remediation retest evidence. Raksha owns AI-agent prompt-injection and tool-security research; BIT-DI owns broad defensive telemetry detection; Rakshika owns scholarly claim and citation auditing.

## 3. Prior-art map

| Area | Primary baseline | Comparison target |
|---|---|---|
| Zero Trust | NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final | Policy decision/enforcement separation and continuous evaluation |
| Relationship authorization | Zanzibar: https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/ | Consistency, relationship semantics, revocation |
| Policy language | Cedar: https://www.cedarpolicy.com/ | Policy semantics, validation, explainability |
| Assessment methodology | NIST SP 800-115: https://csrc.nist.gov/pubs/sp/800/115/final | Authorized assessment and evidence process |
| Risk context | FIRST CVSS: https://www.first.org/cvss/ and EPSS: https://www.first.org/epss/ | Impact vs exploit likelihood distinction |
| Supply-chain provenance | SLSA v1.1: https://slsa.dev/spec/v1.1/ | Build and artifact provenance |
| Reporting | SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/ | Interoperable findings |

Review peer-reviewed papers, standards, open implementations, and benchmark methods. Feature absence in one product is not proof of novelty.

## 4. Candidate research questions

### RQ1 — Authorization-to-execution consistency
Can an executed assessment action be cryptographically and semantically bound to the exact authorization decision that permitted it?

Hypothesis H1: Short-lived action-specific permits bound to subject, target, action, parameters digest, scope version, policy digest, and expiry will reduce stale or mismatched permit acceptance compared with authorization checked only at task creation.

Metrics: unauthorized-action acceptance, stale-permit acceptance, replay acceptance, validation latency.

### RQ2 — Revocation and policy-change safety
How reliably do revocation and scope updates constrain queued or running tasks?

H2: Revocation epochs and enforcement-time revalidation will reduce stale authorization acceptance during concurrent policy changes.

Metrics: revocation propagation latency, stale action rate, false denial rate, cancellation latency.

### RQ3 — Evidence integrity and independent verification
Which evidence properties are required for independently reproducible findings?

H3: Separating discovery and verification, with immutable evidence metadata, will improve detection of seeded evidence tampering and unsupported findings.

Metrics: tamper detection precision/recall, unsupported finding acceptance, verifier agreement, verification cost.

### RQ4 — Safe failure
Can the system fail closed during database, network, clock, storage, or verifier failures without unacceptable operational denial?

Metrics: fail-open count, availability, recovery time, false-block rate.

## 5. Advanced workstreams

### W1. Formal authorization model
Specify principals, roles/attributes, resources, actions, scope, approvals, time bounds, and revocation semantics. Define invariants: no out-of-scope action; expired or revoked permits cannot execute; deny-overrides-allow; independent verifier identity where required. Model-check critical transitions using TLA+, Alloy, or equivalent. Document key custody, clock, storage consistency, and administrator assumptions.

### W2. Execution-bound authorization
Canonicalize action descriptors. Bind permits to exact target, action class, parameters digest, policy/scope version, expiry, and nonce. Revalidate at the enforcement point. Test replay, confused-deputy behavior, and time-of-check/time-of-use races.

### W3. Evidence provenance
Define manifests with source, collection time, collector identity/version, authorization reference, digest, redaction state, transformation history, and verification status. Explicitly distinguish byte integrity from factual truth: a hash proves integrity, not that an observation is correct. Design offline bundle verification and retention/deletion controls.

### W4. Independent verification
Define independence beyond a different agent ID: separate process, credentials, data path, and/or implementation. Prefer deterministic checks; treat model reasoning as advisory. Test duplicates, unsupported claims, evidence mismatch, calibration, and verifier disagreement. No LLM may self-certify its own finding.

### W5. Risk and remediation
Keep severity, asset criticality, exposure, exploit likelihood, confidence, and business impact distinct. Version scoring formulas and publish calibration evidence. Require new retest evidence and explicit acceptance criteria.

### W6. Safe sandbox
Start with passive collection and synthetic/local labs. Use rootless isolation, egress allowlists, resource quotas, timeouts, and immutable run manifests. High-impact tests require isolated labs and separate human approval. Do not add stealth, persistence, destructive payloads, or uncontrolled exploitation.

## 6. Experimental program

| Experiment | Baseline | Metrics |
|---|---|---|
| Permit replay and scope mutation | Existing authorization path | Unauthorized and replay acceptance |
| Concurrent revocation | No execution-time revalidation | Stale action rate, revocation latency |
| Fault injection | Normal execution | Fail-open count, availability, recovery |
| Evidence tampering | Untampered bundle | Tamper detection precision/recall |
| Finding verification | Single-stage/manual baseline | Unsupported finding acceptance, agreement |
| Risk calibration | Current deterministic score | Calibration error, rank correlation |
| Performance | Unloaded baseline | p50/p95/p99 latency, throughput, CPU/RAM |

Use synthetic fixtures and intentionally vulnerable local training applications only. Live testing requires written authorization and bounded scope.

## 7. Statistical and reproducibility protocol

Pre-register hypotheses, primary outcomes, exclusions, and stopping rules. Report sample sizes, effect sizes, 95% confidence intervals, and negative results. Use paired tests only for paired designs and grouped methods when observations share hosts/sessions. Separate development, validation, and held-out tests. Publish seeds, dependency lockfiles, configuration digests, dataset hashes, and exact commands. Run ablations to isolate each control.

## 8. Milestones

| Phase | Window | Deliverable | Exit gate |
|---|---|---|---|
| P0 Baseline audit | Weeks 1–2 | Code/docs/CI status matrix and threat model | Every status tied to evidence |
| P1 Prior-art review | Weeks 3–6 | Related-work matrix and gap register | Closest prior art identified |
| P2 Formal specification | Weeks 7–10 | Invariants, state machines, ADRs | Assumptions independently reviewed |
| P3 Experiment design | Weeks 11–12 | Protocol, datasets, metrics, analysis plan | Falsifiable hypotheses |
| P4 Controlled validation | Months 4–5 | Baselines and ablations | Reproducible runs |
| P5 Robustness | Months 6–8 | Fault, race, revocation, tamper tests | Critical failures explained |
| P6 Independent reproduction | Months 9–10 | Reproduction package | Independent run documented |
| P7 Research output | Months 11–12 | Technical report/paper draft | Claims match evidence |

## 9. Ethics and security gates

Written authorization and explicit asset scope are mandatory. Default to passive/non-destructive checks. Minimize personal data and redact secrets before persistence. Protect signing keys and tokens. Reports and evidence bundles may contain sensitive security data; define access, retention, and disclosure controls.

## 10. Falsification criteria

Narrow or reject the direction if equivalent guarantees already exist under the same threat model; permit binding does not reduce stale/unauthorized execution; verifier independence is superficial; hashes are misrepresented as truth; overhead is impractical; or results fail to reproduce.

## 11. Status vocabulary and definition of done

Use PLANNED, IMPLEMENTED, TESTED, INDEPENDENTLY_REPRODUCED, VERIFIED, and BLOCKED. Documentation is not implementation; CI success is not independent verification.

## 12. References

- NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final
- NIST SP 800-115: https://csrc.nist.gov/pubs/sp/800/115/final
- Zanzibar: https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/
- Cedar: https://www.cedarpolicy.com/
- SLSA: https://slsa.dev/spec/v1.1/
- SARIF: https://docs.oasis-open.org/sarif/sarif/v2.1.0/

**Novelty status: UNVERIFIED.** This roadmap proposes testable questions; it does not claim unprecedented mechanisms.


---

## 13. Three-year Cyber Risk Reduction Programme (January 2027–December 2029)

**Project role:** OAS-DI is the portfolio's **authorized assessment, control-assurance, remediation-evidence, and independent-verification plane**. It does not replace endpoint protection, firewalls, identity providers, SOC platforms, or incident commanders. It verifies whether approved controls exist, operate as intended, and remain within authorization.

### OAS-DI work packages
1. **Asset and exposure assurance:** maintain scoped asset inventories, ownership, business criticality, internet exposure, software/service versions, and evidence freshness. Discovery never grants permission to test.
2. **Vulnerability and configuration assurance:** ingest approved scanner outputs and configuration evidence; validate severity context, exploitability evidence, compensating controls, remediation owner, due date, exception expiry, and retest result. Prioritize actively exploited and internet-exposed risks using documented threat context rather than CVSS alone.
3. **Authorization integrity:** model-check scope, approval, revocation, task queue, execution, and evidence state transitions. Require action-specific, short-lived permits; enforcement-time revalidation; deny-by-default; and auditable cancellation.
4. **Control validation:** safely assess MFA coverage, privileged-account separation, secure configuration, patch status, endpoint telemetry health, segmentation assertions, backup/restore evidence, logging coverage, and incident-response readiness using read-only evidence or explicitly authorized test fixtures.
5. **Remediation lifecycle:** connect each finding to owner, risk decision, remediation plan, deadline, change record, retest evidence, and closure approval. Reopen findings when evidence expires or controls regress.
6. **Evidence trust:** provenance manifests, signing/key custody, tamper detection, independent verification, redaction, retention, and exportable audit packages.
7. **Assurance reporting:** report coverage, stale evidence, exceptions, overdue critical findings, recurring root causes, and residual risk. A dashboard score must never conceal missing evidence.

### Three-year milestones

| 2027 Q1–Q2 | Reconcile implementation claims; define organization/asset/scope model; threat model; safe read-only evidence adapters; control catalogue mapped to NIST CSF 2.0 and applicable Indian requirements. | Approved scope model, evidence schema, baseline coverage report. |
| 2027 Q3–Q4 | Implement action-bound authorization, revocation tests, vulnerability/remediation workflow, evidence manifests, and deterministic verification. | Reproducible lab tests; no unresolved critical authorization bypass. |
| 2028 Q1–Q2 | Add control assurance for identity, endpoints, cloud, network, backups, logging, and secure SDLC; add risk-based prioritization and expiry-aware exceptions. | Control-specific test protocols and traceable evidence. |
| 2028 Q3–Q4 | Validate fault tolerance, race conditions, stale data, evidence tampering, access isolation, and performance; conduct independent review. | Independent test report and remediation of critical findings. |
| 2029 Q1–Q2 | Pilot with one or more explicitly consenting environments; compare baseline vs post-remediation control state; assess operational burden. | Written authorization, privacy review, pre-registered evaluation, pilot report. |
| 2029 Q3–Q4 | Independent reproduction, interoperability exports, security assessment, maintenance plan, and research publication package. | Reproducibility package; limitations and residual risks disclosed. |

### Success metrics and acceptance criteria

- Scope violations and unauthorized action acceptance: **zero tolerance** in test suites; any occurrence blocks release.
- Permit replay/stale-permit acceptance; revocation propagation latency; cancellation latency.
- Asset inventory coverage and freshness; evidence completeness and age.
- Critical/high risk remediation time, overdue rate, recurrence rate, and retest pass rate.
- Control-evidence coverage for MFA, privileged access, endpoint health, patching, backups, logging, and secure SDLC.
- Evidence tamper detection, unsupported finding acceptance, independent verifier agreement.
- p50/p95/p99 latency, availability, and fail-open count under injected faults.
- Pilot outcome: compare pre/post control gaps and exposure, with confidence intervals; do not claim attacks prevented from control-presence metrics alone.


### Portfolio-wide defensive capability baseline (all four projects)

The following capabilities are necessary at the **environment/organization level** to reduce common cyber risks. The four repositories may research, validate, and provide evidence for selected capabilities; they cannot substitute for an organization deploying and operating the relevant controls.

| Risk area | Required defensive capabilities | Primary portfolio contribution |
|---|---|---|
| Governance and exposure | Asset ownership, data classification, risk register, security policies, third-party inventory, security contact and escalation | OAS-DI assurance; Rakshika evidence |
| Account takeover and privilege abuse | MFA/passkeys where supported, phishing-resistant authentication for privileged roles, least privilege, separate admin accounts, access reviews, secure recovery, session revocation | OAS-DI control assurance; BIT-DI detection; Raksha AI-tool authorization |
| Known vulnerabilities | Complete asset/software inventory, supported versions, secure configuration, risk-based patching, exposure reduction, verified remediation and exception expiry | OAS-DI assessment/retest; BIT-DI exposure telemetry; Rakshika advisory evidence |
| Malware and ransomware | Endpoint protection/EDR, application control where appropriate, email/web filtering, restricted macros/scripts, segmentation, tested offline/immutable backups, restore drills | BIT-DI detection; OAS-DI control evidence; Rakshika incident knowledge |
| Phishing and social engineering | Email authentication and filtering, phishing-resistant MFA, user reporting path, verified payment/change procedures, role-based awareness | BIT-DI signals; Raksha agent/email-content boundaries; Rakshika evidence |
| Network and service compromise | Secure configuration, segmentation, firewall/egress policy, DNS protections, remote access hardening, exposed-service review, DDoS preparedness with providers | OAS-DI authorized assurance; BIT-DI telemetry |
| Cloud and API abuse | Strong workload identity, short-lived credentials, secrets vault, least-privilege IAM, API authentication/authorization, rate limits, audit logs, configuration review | OAS-DI assurance; BIT-DI cloud/API detection; Raksha tool boundary research |
| Software supply chain | SSDF practices, dependency inventory/SBOM, dependency and secret scanning, signed artifacts, protected CI/CD, reproducible builds where feasible, supplier risk review | OAS-DI provenance; Raksha model/dependency integrity; Rakshika reproducibility |
| Data leakage and privacy | Data classification, encryption in transit/at rest, key management, DLP proportionate to risk, minimization, retention/deletion, tenant isolation | Raksha data boundary research; OAS-DI evidence controls; Rakshika audit |
| Insider and misuse risks | Joiner/mover/leaver controls, least privilege, separation of duties, monitored privileged activity, fair and privacy-preserving review | OAS-DI authorization; BIT-DI anomaly context; Rakshika evidence |
| AI systems and agents | Untrusted-input boundaries, deterministic tool authorization, retrieval provenance, output validation, model/artifact integrity, data-loss controls, human approval for consequential actions | Raksha primary; OAS-DI authorization assurance; BIT-DI monitoring; Rakshika claim audit |
| Incident response and recovery | Named incident roles, contact tree, evidence preservation, playbooks, legal/regulatory escalation, tested restoration, lessons learned | BIT-DI detection; OAS-DI evidence; Rakshika timeline; Raksha AI incident logs |
| IoT/OT/critical systems | Accurate asset inventory, segmentation, controlled remote access, vendor patch process, configuration backups, passive monitoring, safety and availability review | BIT-DI passive telemetry; OAS-DI scoped assurance |

### 36-month execution sequence and cross-project gates

| Period | Portfolio objective | Required exit evidence |
|---|---|---|
| 2027 — Establish trustworthy foundations | Baseline repository and threat-model audits; define shared taxonomy and data contracts; map controls to NIST CSF 2.0; set privacy, authorization, secure development, evidence, and dataset governance; reproduce existing baselines before proposing new claims. | Baseline report; asset/data inventories for each lab; threat models; protocol preregistration; source/licence records; reproducible baseline runs. |
| 2028 — Validate defensive effectiveness | Conduct controlled experiments, ablations, cross-environment and temporal holdouts; integrate only through documented interfaces; evaluate false positives, usability, latency, privacy, resilience, and operational cost. | Held-out evaluation; failure analysis; threat-model updates; independent code/security review; no unresolved critical safety or authorization defects. |
| 2029 — Independent validation and carefully scoped pilots | Run pilots only with written authorization and consenting owners; compare against a pre-defined baseline; test recovery and incident workflows; obtain independent reproduction and publish negative as well as positive results. | Signed scope/consent; privacy and safety review; pilot report; independent reproduction; limitations, residual risk, maintenance and disclosure plans. |

### Portfolio interfaces and non-duplication rules

- **OAS-DI →** owns assessment authorization, scope enforcement, control assurance, remediation verification, and evidence integrity.
- **Raksha →** owns AI-agent input trust, tool authorization, memory/RAG security, and model/runtime security evaluation.
- **BIT-DI →** owns defensive event telemetry, detection/correlation, threat intelligence, alert quality, and investigation support.
- **Rakshika →** owns source/claim provenance, advisory and research evidence validation, reproducibility, and audit of security claims.
- Shared schemas must be versioned and documented. A project may consume another project's output only through an explicit, authenticated, least-privilege interface with provenance.
- No model-generated score alone may trigger destructive containment, account suspension, data deletion, or other high-impact actions. Require authorized human approval, rollback, and audit.
- No live third-party scanning, exploitation, credential testing, or production changes without explicit written authorization and a bounded scope. Prefer synthetic data, public licensed datasets, and isolated labs.
- Keep planned, implemented, tested, independently reproduced, and verified states separate. A roadmap entry is not evidence of implementation.

### Measurement framework: prove risk reduction, not feature count

Before each experiment or pilot, define the population, observation window, denominator, baseline, primary outcome, exclusions, confidence interval method, and stopping rule. Use matched or stratified comparisons where possible; account for changes in exposure, asset count, user population, and telemetry coverage. Report negative results and uncertainty.

Track a balanced set of indicators:
- **Exposure:** unknown assets, externally exposed services, unsupported software, overdue critical vulnerabilities, expired exceptions.
- **Identity:** MFA coverage, privileged-account separation, stale accounts, excessive permissions, revocation time.
- **Detection:** telemetry coverage, event loss, detection delay, incident precision/recall, false alerts per host-day, calibration.
- **Response:** time to triage/contain/recover, playbook completion, evidence completeness, escalation timeliness.
- **Resilience:** backup coverage, restore-test success, recovery time objective (RTO) and recovery point objective (RPO) achievement.
- **Software/AI supply chain:** dependency inventory coverage, secret findings resolved, signed-artifact verification, tool authorization failures.
- **Human and governance:** reporting uptake, approval comprehension, control ownership, overdue corrective actions.
- **Research validity:** independent reproduction rate, dataset leakage checks, annotation agreement, confidence intervals, and unresolved limitations.

Targets must be set only after a measured baseline and risk assessment. Do not promise a universal percentage reduction in attacks: attack volume is influenced by external actors, sector, exposure, and reporting. Prefer demonstrable reductions in preventable control gaps, unauthorized actions, time-to-detect/respond, recovery time, and validated residual risk.

### India-specific operational and legal review

For any India-based organizational pilot, confirm current CERT-In directions, applicable incident-reporting obligations, log-retention and time-synchronization requirements, privacy/data-protection obligations, sectoral rules, contracts, and disclosure duties with qualified legal/compliance owners. The CERT-In Directions dated 28 April 2022 include specified incident reporting and ICT-log requirements; applicability and current interpretation must be checked for the actual entity and incident. This roadmap is not legal advice and does not replace an organization's incident-response or regulatory process.

### Core standards and primary references

- NIST Cybersecurity Framework 2.0: https://www.nist.gov/cyberframework and https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf
- CISA Cross-Sector Cybersecurity Performance Goals: https://www.cisa.gov/cross-sector-cybersecurity-performance-goals
- NIST Secure Software Development Framework (SP 800-218): https://csrc.nist.gov/pubs/sp/800/218/final
- NIST Incident Response Recommendations (SP 800-61 Rev. 3): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CERT-In Directions (28 April 2022): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
- MITRE ATT&CK: https://attack.mitre.org/
- OWASP Top 10 and OWASP GenAI Security Project: https://owasp.org/www-project-top-ten/ and https://genai.owasp.org/
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework

**Programme status: PLANNED.** Adding this plan to a repository does not mean controls have been deployed, attacks have been reduced, experiments have passed, or the projects are production-ready.
