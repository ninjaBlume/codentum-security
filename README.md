# Codentum Security

**A local security audit CLI for application repositories.** Run source, secret, dependency and configuration checks from one command. Review advisory IDs, affected dependency versions, finding locations, suggested fixes and verification steps. After a change, compare two reports to see which findings increased or stopped appearing.

[Quick start](#quick-start) · [Compare audits](#compare-audits-after-a-fix) · [Verify security tests](#verify-required-security-tests) · [Coverage](#what-it-checks) · [Türkçe kullanım kılavuzu](docs/usage.tr.md)

Codentum Security is a Go CLI for macOS, Linux and Windows. The default audit is read-only and runs without an AI account or hosted scanning service. The built-in PHP and JavaScript/TypeScript checks work on their own. Install the optional scanners for broader coverage.

## Quick start

With Go **1.27.4 or newer**, open a local copy of this repository and run:

```sh
go install ./cmd/codentum-security
codentum-security version
codentum-security doctor
```

If the command is missing, add the directory reported by `go env GOBIN` to your `PATH`. When `GOBIN` is empty, use the `bin` directory under `go env GOPATH`.

Open the project you want to review and run:

```sh
codentum-security audit --target .
```

Check the report’s coverage before acting on its findings. Every check reports whether it completed, was skipped, failed or covered only part of the target. `doctor` reports which external executables are available. Trivy also needs a pre-populated vulnerability database. See the [setup and usage guide](docs/usage.tr.md).

## Compare audits after a fix

Save a baseline, make and test the approved change, then scan again using the same target, scanner versions, rules and databases.

```sh
codentum-security audit --target . --format json --output before.json
# Review the findings, then apply and test the approved changes.
codentum-security audit --target . --format json --output after.json
codentum-security compare --before before.json --after after.json --output changes.md
```

The comparison shows increases and decreases in finding counts for checks that completed in both reports. It groups findings by tool, rule, file, severity and message, so line-number changes alone do not affect the comparison. Review code and regression tests before closing a finding. For a check that failed or was skipped, the comparison reports the coverage change separately. For Semgrep, the comparison also excludes runs with different recorded rule files or a missing rule fingerprint in one report.

Use `--format json` for automation. `--fail-on-new` returns a nonzero exit status for additional finding occurrences in comparable checks. `--fail-on-incomplete` returns a nonzero exit status for incomplete comparison coverage. Use `--fail-on-new-at high` to enforce a severity threshold on added findings only. The command writes the comparison before returning a failure status. For a workflow that scans one category, use the same `scan --tool` selection in both runs.

## Verify required security tests

After your project runs its security regression tests, give Codentum the results and the exact tests your release requires. This example reads a JUnit XML report.

```sh
codentum-security verify-tests --input test-results.xml \
  --expect 'AuthorizationTests::RejectAnonymousAccess' \
  --expect 'AuthorizationTests::RestrictTenantData' \
  --output security-test-results.md
```

Use `--input-format go-json` for results from `go test -json -count=1`. Identify Go tests as `package/import/path::TestName`. The command returns a nonzero exit status when a required test fails, is skipped, is missing, appears more than once, or lacks a verified result. It writes the results before returning a policy failure. Use `--format json` for CI.

The command reads an existing local file of up to 8 MiB. It makes no network requests and runs no tests. The report includes only the expected test identifiers you supply and their outcomes. Test logs, failure messages, and unrequired test identifiers are omitted. Use test results from the same trusted CI run and commit being released, keep the original test runner's exit status in your CI policy, and review what each test actually asserts.

The supported inputs use the conventional `testsuites` or `testsuite` JUnit structure with `testcase` elements identified by `classname` and `name`, or the native Go test event stream. [JUnit XML field reference](https://docs.gitlab.com/ci/testing/unit_test_reports/#junit-xml-format-specification) · [Go test event format](https://pkg.go.dev/cmd/test2json#hdr-Output_Format).

## What it checks

| Area | Checks | Requirements or limits |
| --- | --- | --- |
| Source code | Selected SQL construction, JWT, CORS and tenant access patterns. Optional Semgrep checks for dynamic evaluation and selected flows from request input to SQL or shell calls. | Built-in rules cover selected PHP and JS/TS patterns. Semgrep CE and reviewed local rules expand coverage. |
| OpenAPI contracts | Flags operations with no declared authentication requirement, anonymous alternatives, and undefined security schemes. | Local OpenAPI 3.0 and 3.1 JSON or YAML contracts with an `openapi` or `swagger` filename. Checks the contract without calling API endpoints. |
| Secrets | Credentials in the working tree, plus an opt-in scan of local Git history. | Install Gitleaks. Install Git for history scans and use the checkout root. |
| CI and supply chain | GitHub Actions permission and dependency checks, including broad token access, mutable action references, and secret inheritance. | Reads workflows locally. Effective repository permissions and dependency lockfile protections need separate review. |
| Dependencies and configuration | Known dependency advisories and infrastructure misconfiguration using Trivy. npm Audit and Composer Audit can check root lockfiles. | Provide a local Trivy database. Registry audits require `--network-audits` and send package metadata to registry services. |
| Staging web checks | OWASP ZAP baseline for passive alerts. | Requires explicit consent for the exact staging target, Docker and a locally available official ZAP image. |
| Tenant authorization | Static leads and an optional comparison of HTTP response codes for an owner, another tenant and an anonymous request. | Requires explicitly authorized staging test accounts and test resources. Validate response ownership and business rules separately. |

Run `codentum-security scan --tool openapi --target .` for a focused contract review. Public endpoints such as health checks may be intentional. See [OpenAPI contract checks](docs/openapi.md).

A credential removed from today’s files can still be present in an older commit. Run `codentum-security scan --tool gitleaks-history --target .` from a local checkout to check that history. See the [secret scanning guide](docs/secrets.md) for coverage and safe remediation.

Reports label a dependency advisory match separately from a review lead. For a match, the report includes the package, detected version and advisory ID when available. Trivy can also supply fixed versions. npm may suggest an upgrade. A dependency match establishes what the scanner identified in the dependency data. Runtime reachability and business impact require separate review.

Run `codentum-security scan --tool ci-config --target .` for a focused review of local GitHub Actions workflows. See [CI configuration checks](docs/ci-config.md) and [security coverage](docs/security-coverage.md) for the evidence each check provides.

Audit reports are available as **Markdown, JSON, HTML and SARIF 2.1.0**. Convert an existing JSON audit without rescanning:

```sh
codentum-security report --input after.json --format html --output audit.html
```

## Integrations

- **CLI and CI** — Run a focused check with `codentum-security scan --tool api --target .`. Use `--fail-on-findings` for all findings or `--fail-at high` to enforce a severity threshold. Add `--fail-on-incomplete` to require completed checks. Thresholds affect the exit status and keep all findings in the report. See the [GitHub Actions report example](integrations/github-actions.yml).
- **Claude Code** — The optional marketplace plugin uses the installed CLI and offers `/codentum-security:security-audit`. See the [Claude Code setup instructions](docs/usage.tr.md#entegrasyonlar) for installing from the local marketplace.
- **MCP** — A local stdio server provides read-only reports for a configured project root. See the [configuration examples](integrations/) for Claude Code, Codex, Gemini CLI, Cursor and Copilot.

## Scope and verification

Use the tool on projects you are authorized to assess. Scanner findings may need manual confirmation, especially for access control and business logic. Staging checks send requests only when separately invoked and authorized. Review reports before sharing because filenames and package names can still be sensitive.

Version 0.12.0 is a preview. In one isolated staging run, the audit identified 13 of 13 predefined source, dependency, and configuration cases and 3 of 4 live HTTP cases. The missed case was a protected operation in the OpenAPI contract that accepted an unauthenticated request in staging. See the [verification record](docs/verification.md#0120-isolated-staging-run) for the scope and remaining platform checks.

```sh
go test -race ./...
go vet ./...
```

[Architecture](docs/architecture.md) · [Remediation guide](docs/remediation.md) · [Tenant test guide](docs/tenant-probe.md) · [MIT license](LICENSE) · [YAML library notices](licenses/go-yaml-v3/)
