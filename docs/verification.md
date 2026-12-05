# Verification record

On 2026-12-05, using a temporary synthetic Laravel/Node-style fixture on macOS arm64:

- `go test ./...` and `go vet ./...` passed; cross-compilation to Linux amd64 and Windows amd64 succeeded (these binaries were not executed on those systems).
- The opt-in `TestRealToolIntegration` ran real Semgrep 1.188.0, Gitleaks 8.30.1, Trivy 0.77.0, npm 11.19.1 and Composer 2.11.1. All returned `completed` and produced expected fixture findings; the generated synthetic token was absent from JSON output.
- npm and Composer were allowed to send only the fixture's dependency metadata to their registries. Trivy used a locally prepared vulnerability database; the Codentum audit itself did not download it. Scanner versions and vulnerability databases change, so exact results vary.
- The Gitleaks and Trivy official release archives matched SHA-256 digests published by their GitHub release metadata. Semgrep was installed into a temporary virtual environment from binary wheels. No scanner is bundled into this repository.
- OWASP ZAP baseline was run with explicit authorization against the synthetic `http://staging-fixture:18763/` endpoint on a Docker `--internal` network. Server logs confirmed HTTP requests; exit 2 reported four expected passive alerts, which the CLI extracted. No production or external site was scanned. The official ZAP stable image manifest digest was `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`. The live test exposed the newer `WARN-NEW` output format, which is now handled and covered by unit tests.
- Built-in API, database and tenant checks are syntax heuristics, not proof of exploitability, database permissions or end-to-end tenant isolation. Safe patterns, comments, target selection and result redaction have unit coverage; multi-line/dataflow cases and all supported framework variants are not covered.

- Version 0.4.0 adds Semgrep taint checks for request data reaching SQL and shell sinks. The real-tool fixture covers a request-to-variable-to-sink flow and a parameterized SQL negative case; the real Semgrep/Gitleaks/Trivy/npm/Composer integration passed after the change. These fixtures do not validate every framework or control flow.

- Version 0.5.0 adds an opt-in staging tenant comparison. Local HTTP server tests exercised owner, anonymous and other-tenant responses for vulnerable-looking, denied, public, error and redirect cases, plus consent enforcement, credential redaction, TLS certificate validation and proxy isolation. These are synthetic local fixtures, not a test of a real application's tenant isolation. The standard test suite, race detector, vet, cross-compilation and five-tool integration were run.

## 0.5.1 local hardening review

- Scanner output is validated before the check can report completion. Gitleaks streams its redacted output, uses its default rules and does not honor inline suppressions. The synthetic test token is also placed in a filename to verify that it stays out of the report.
- The subprocess environment is restricted. Tools located inside the project are rejected, and the Trivy adapter supplies its own configuration choices. Explicit registry audits still use package-manager configuration from the target project. The scanners run with the invoking user's system permissions.
- Verified the legacy 2025-06-18 MCP handshake, tool discovery and a read-only audit with the Python MCP SDK. Requests before initialization and caller-provided targets are rejected. MCP client configurations remain examples.
- Validated a generated report against the [OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json). GitHub Code Scanning ingestion was not exercised.
- The tenant check treats an invalid or rejected bearer credential as inconclusive when the other account receives HTTP 401. Cleartext transport is restricted to actual loopback. The ZAP adapter requires a recognizable completion summary. These changes were tested locally without running a new live ZAP baseline.
- The minimum build toolchain was raised to Go 1.27.4 after the original toolchain triggered [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859). Use a supported and patched toolchain to build or install from source.

## Publication status

The source and macOS binary are local development deliverables. Before declaring a release ready, exercise the builds on native Linux and Windows, verify the available scanner versions there, and check the intended client and CI integrations in their actual environments. Complex framework authorization, tenant ownership of response content and complete workflow coverage still require project-specific review.

Final local checks on Go 1.27.4 passed. These include the Go test suite with the race detector, vet, the five-tool integration test and cross-compilation for Linux and Windows amd64. The Go vulnerability scan on the patched toolchain reported no known vulnerabilities in its scan scope.

## 0.6.0 report comparison

- Ran the built CLI with real Semgrep on the same local fixture before and after replacing one SQL interpolation with a bound parameter. The comparison reported one fewer SQL finding and no additions.
- Repeated the second scan with Semgrep unavailable. The check was excluded, the comparison counted no disappearance and the incomplete-coverage gate returned a nonzero status after writing its output.
- The race-enabled Go test suite, vet, the five-tool integration test and Claude Code plugin validation passed. macOS arm64 ran locally. Linux and Windows amd64 builds succeeded through cross-compilation.

## 0.7.0 OpenAPI and rule comparison

- Local tests exercised inherited OpenAPI security, explicit public and optional operations, invalid scheme references, unresolved path items and offline contract inspection. Unsupported YAML is reported as partial. A credential-shaped route segment was redacted.
- Ran the built CLI on a local OpenAPI JSON fixture and confirmed its deliberately public operation appeared in the report.
- Ran Semgrep twice against the same source with two different rule files. Both checks completed. The comparison excluded the changed rule set, counted no disappearing findings and returned nonzero under the incomplete-coverage gate.
- The Go race tests, vet, the five real scanner integration tests and three target builds passed. macOS arm64 ran locally. Linux and Windows amd64 were cross-compiled. No live endpoint checks or publication were part of this revision.

## 0.8.0 YAML and severity policies

- OpenAPI YAML contracts now use the same operation-security checks as JSON. Tests cover inherited requirements, bounded aliases, numeric response keys, duplicate keys, recursive aliases, merge keys and multiple documents.
- On the built macOS CLI, a local YAML contract passed with inherited authentication. Making one test operation explicitly public produced one low-severity finding. Both reports were written, the comparison succeeded with a high threshold and returned a nonzero status with a low threshold.
- Go tests with the race detector, vet, module verification, the five scanner integrations and Claude Code plugin validation passed. The local Go vulnerability scan reported no known vulnerabilities in scope. macOS arm64 was tested directly and Linux and Windows amd64 were cross-compiled.

## 0.9.0 Git history secret scanning

- Real Gitleaks 8.30.1 and Git were used against a temporary checkout. A synthetic token existed in an older commit and was gone from the working files. Only the history scan found it, and the report included the original commit while omitting the synthetic token.
- The same checkout cloned at depth one was reported as partial. The repository had no modifications after the scans. A target without its own Git directory was rejected for history scanning.
- The race-enabled Go test suite, vet, and five scanner integration tests passed. The macOS arm64 binary was built and Linux and Windows amd64 were cross-compiled.

Repeat the isolated history integration test with Git and Gitleaks on the PATH:

```sh
CODENTUM_E2E_GIT_HISTORY=1 go test ./internal/engine -run TestRealGitleaksHistoryIntegration -v -count=1
```

## 0.10.0 vulnerability evidence

- The built CLI matched lodash 4.17.19 in the test fixture's package-lock.json to CVE-2021-23337 through Trivy. The report showed HIGH severity and the scanner's fixed version of 4.17.21.
- Real npm and Composer scans on the same controlled fixture produced advisory IDs and lockfile version evidence. These checks assert that evidence in addition to the scanner completion status.
- JSON, Markdown, HTML and SARIF reporting tests verified that dependency evidence is visible. An actual Trivy report exported by the built CLI passed validation against the OASIS SARIF schema.
- Go tests with race detection, vet, the scanner integrations including Git history, and the macOS, Linux and Windows builds passed. Linux and Windows were cross-compiled.

## 0.11.0 GitHub Actions configuration

- The macOS CLI reviewed the project's local workflow, plus a synthetic workflow declaring broad permissions and referencing a mutable branch. The fixture failed the high-severity gate, and both findings disappeared after the token policy was narrowed and the reference was pinned.
- Tests cover job-level permission overrides, local actions, pinned container and reusable workflow references, malformed workflow inputs and automatic inclusion in the default audit.
- Go race tests, vet, the real scanner integrations, and macOS, Linux and Windows builds passed. Linux and Windows were cross-compiled. The workflow tests did not execute jobs or access GitHub.

## 0.12.0 required security test results

- The built macOS CLI verified three actual results in the current race-enabled Go run. They cover local API/database/tenant review patterns, OpenAPI security handling, and scanner output redaction and project execution restrictions.
- A second run with real Semgrep, Gitleaks, Trivy, npm Audit and Composer Audit passed on the existing synthetic fixture, as did the Git history test. A separate CLI invocation confirmed Trivy reported CVE-2021-23337 at high severity for lodash 4.17.19 and listed 4.17.21 as a fixed version.
- Requiring an absent Go test and an integration test skipped in the default run produced a saved report and a nonzero exit status. A synthetic JUnit file confirmed the same behavior for a failed, skipped and duplicate test while preserving the selected passing result. Synthetic secrets in a failure message, failure body and log were absent from the generated report and CLI output.
- The race-enabled Go suite, vet, module verification and the Go vulnerability check passed. macOS arm64 was executed locally, including installation to an isolated bin directory. Linux amd64 and Windows amd64 were cross-compiled. The GitHub CI step was exercised with local test output and is pending a hosted run. Claude Code manifest validation passed with a missing directory-listing icon warning.
- Required-test verification checks the recorded outcomes supplied by a trusted runner. The project's tests determine which behaviors those outcomes cover.

## 0.12.0 isolated staging run

On 2026-12-05 one `audit` invocation used the synthetic source tree and a disposable HTTP service on an internal Docker network. The test catalog was defined before the scan and scored separately from the scanner's output.

- Codentum reported 13 of 13 expected source, dependency, API contract and configuration cases. It detected the synthetic credential without including its value in the report. The public health endpoint received a review lead, as expected from the rule's treatment of anonymous operations.
- ZAP Baseline reported 3 of 4 expected live HTTP cases. The findings covered missing content security policy, frame restrictions and content type protection.
- The missed live case was the mismatch between a bearer authentication requirement in the OpenAPI contract and an unauthenticated HTTP 200 response from the synthetic endpoint. An independent request inside the isolated network verified the response.
- Live tenant isolation and database privileges were outside the staging scope. The measured counts apply to this fixture. A Linux arm64 build ran successfully in a Linux VM for the version command and built-in OpenAPI scan. Full external scanner coverage on Linux and native Windows verification remain pending, along with the GitHub-hosted workflow.
