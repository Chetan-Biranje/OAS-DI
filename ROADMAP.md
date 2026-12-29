# OAS-DI — Advanced Research & Engineering Roadmap

Status: Research roadmap; no novelty claim is verified.  
Scope: Authorized security assessment, deterministic authorization, evidence integrity, independent verification, and reproducible defensive research.

## 1. Mission

Research how an authorized assessment pipeline can maintain verifiable consistency between authorization state, the action actually executed, collected evidence, and final findings under policy changes, partial failures, and adversarial inputs.

OAS-DI is restricted to owned assets, written authorization, bounded scope, and safe assessment methods. Unrestricted exploitation, persistence, stealth/evasion, credential theft, destructive testing, and third-party testing without permission are out of scope.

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
