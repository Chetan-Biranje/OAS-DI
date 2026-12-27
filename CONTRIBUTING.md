# Contributing to OAS-DI

Thank you for your interest in contributing to **OAS-DI (Offensive Assessment & Security Discovery Intelligence)**.

OAS-DI is an independent, clean-room, open-source cybersecurity research platform governed by authorization, safety, evidence integrity, and scientific reproducibility.

## Clean-Room & Licensing Policy

- OAS-DI is licensed under **Apache-2.0**.
- **Do NOT copy code** from AGPL-3.0 or differently licensed repositories (including `BaaRai/ARTEX`). All implementations must be original, clean-room designs.
- All contributions must comply with the **Authorized-Use-Only** research policy: do not submit unrestricted exploitation, stealth, persistence, credential-theft, or destructive payloads.

## Ways to Contribute

1. **Bug Reports & Security Edge Cases** — Open an issue with a minimal reproducible test case.
2. **Documentation & Research Reviews** — Improve specs, threat models, ADRs, or cite peer-reviewed prior art.
3. **Phase 1–7 Engineering** — Implement deterministic controls, tests, PostgreSQL migrations, or sandbox isolation primitives.
4. **Scientific Evaluation** — Help design reproducible benchmarks and ablation tests for hypotheses H1–H5.

## Development Workflow

```bash
# 1. Fork and clone your fork
git clone https://github.com/<your-username>/OAS-DI.git
cd OAS-DI

# 2. Create a feature branch
git checkout -b feat/your-short-topic

# 3. Run static checks and race-enabled tests
go vet ./...
go test -race -v ./...

# 4. Commit with a clear message and open a Pull Request
git commit -s -m "feat(authz): describe your change"
```

## Pull Request Standards

- Keep changes focused and minimal.
- Every new security invariant or bug fix **must** include automated tests.
- Never commit secrets, API keys, private keys, or live target data.
- Clearly distinguish what is **implemented & tested** vs. **planned**.
- Sign off commits (`git commit -s`) to certify clean-room authorship under Apache-2.0.

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
