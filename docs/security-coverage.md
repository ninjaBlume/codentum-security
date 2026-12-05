# Security coverage and evidence

A useful audit answers three questions. Which parts of the project were reviewed? Which findings have supporting evidence? What test or review would close each finding?

| Surface | Evidence available today | Evidence still needed |
| --- | --- | --- |
| Application source and database access | Local rule matches with file locations; configured Semgrep data-flow rules. | Framework authorization and business-rule tests that exercise the relevant behavior. |
| Packages and build pipeline | Dependency advisories with detected and fixed versions when available; local GitHub Actions configuration findings. | Which affected packages run in production, effective CI permissions, and trusted build provenance. |
| Credentials and stored files | Gitleaks matches from the working tree and, when explicitly selected, local Git history. | Issuer-side revocation, access-log review and coverage of logs, artifacts and systems outside the checkout. |
| Public web and API surface | OpenAPI authentication declarations and optional passive alerts from an explicitly authorized staging baseline. | Deployed configuration and project-specific validation of the publicly exposed surface. |
| Tenant and authenticated access | Static tenant patterns and optional status-code observations for explicitly selected staging resources. | Evidence that returned data belongs to the expected tenant and that roles, asynchronous jobs and write operations enforce policy. |

Run the local audit, review incomplete checks, prioritize findings, apply approved changes, and compare reports using matching rules and databases. Use `--fail-at high` and `--fail-on-incomplete` where your selected checks and CI policy make those gates appropriate. Promote a check from a local regression test to a release gate only when its inputs, expected output and limitations are understood. Use [`verify-tests`](../README.md#verify-required-security-tests) to require passing outcomes for the specific regression tests needed for the release. A passing report covers the selected assertions recorded for that build. Coverage of roles, data ownership and other paths depends on the underlying test suite.
