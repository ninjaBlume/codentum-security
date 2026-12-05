package engine

import (
	"sort"
	"strings"
)

// Guidance is a reviewable recommendation, never an automatic source edit.
type Guidance struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
	Verify   string `json:"verify"`
}

func AddGuidance(r *Report) {
	out := []Guidance{}
	seen := map[string]int{}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Kind == "" {
			f.Kind = "review-lead"
		}
		key := f.Tool + "/" + f.Rule
		if index, found := seen[key]; found {
			if severityRank(f.Severity) < severityRank(out[index].Severity) {
				out[index].Severity = f.Severity
			}
			continue
		}
		seen[key] = len(out)
		action := "Inspect the indicated code and data flow, confirm the actual risk, and design a minimal fix."
		verify := "Add a focused regression test and rerun the affected check."
		rule := strings.ToLower(f.Rule)
		switch {
		case f.Tool == "gitleaks" || f.Tool == gitleaksHistory:
			action = "Treat the credential as exposed if real: revoke or rotate it, remove it from code and move configuration to a secret store. Do not copy its value into reports."
			verify = "Confirm revocation with the issuer, scan the working tree and history separately, and verify the new secret is injected securely."
		case f.Tool == "composer" && rule == "abandoned-package":
			action = "Identify a maintained replacement and review compatibility before migrating."
			verify = "Run the dependency audit and regression tests after replacing the package."
		case f.Tool == "npm" || f.Tool == "composer" || (f.Tool == "trivy" && f.Evidence != nil):
			action = "Review the advisory and dependency path; select a compatible fixed release and update the dependency and lockfile only after approval."
			verify = "Run dependency audit and the affected project's tests; review unresolved transitive advisories."
		case f.Tool == "trivy":
			action = "Review the infrastructure configuration and apply the least-privilege setting recommended for this finding."
			verify = "Re-run the infrastructure scan and test the deployed configuration in a non-production environment."
		case f.Tool == workflowCheck:
			switch rule {
			case "mutable-action-reference":
				action = "Review the source and pin it to an immutable revision or use a reviewed workflow dependency lockfile."
				verify = "Confirm the resolved revision and rerun the CI configuration review."
			case "reusable-workflow-secret-inheritance":
				action = "List only the secrets that the trusted reusable workflow requires."
				verify = "Review the called workflow and confirm the documented secret scope."
			case "privileged-pull-request-trigger":
				action = "Review the workflow trust boundary and separate untrusted pull request checks from privileged tasks."
				verify = "Review permissions and input sources for each affected job."
			default:
				action = "Declare only the token permissions each job needs."
				verify = "Exercise the intended job permissions and rerun the CI configuration review."
			}
		case f.Tool == openAPICheck && rule == "anonymous-operation":
			action = "Verify that anonymous access is intentional. For private operations, require the intended scheme in the contract and enforce access in the service."
			verify = "Review the effective OpenAPI security declaration and test the service's authorization policy."
		case f.Tool == openAPICheck:
			action = "Correct the operation's security requirements and define each referenced scheme in the contract."
			verify = "Validate the contract and rerun the OpenAPI check."
		case f.Tool == "codentum-tenant":
			action = "Bind tenant identity to the verified server-side principal, scope the resource query and apply the appropriate authorization policy."
			verify = "Test unauthenticated, authorized and unauthorized roles across two tenant accounts, including object IDs, lists, exports and mutations."
		case strings.Contains(rule, "sql") || f.Tool == "codentum-database":
			action = "Replace constructed SQL with parameterized queries and validate identifiers against an allowlist; review every affected call site."
			verify = "Add tests with untrusted input and verify query parameters remain separate from SQL; rerun the scanner."
		case strings.Contains(rule, "shell"):
			action = "Avoid invoking a shell with request data; use a fixed executable and separately validated arguments, or replace shell invocation with a library."
			verify = "Add regression tests for untrusted input and verify that shell metacharacters cannot change command behavior."
		case strings.Contains(rule, "jwt"):
			action = "Verify the token signature and accepted algorithms, issuer, audience and expiration before using claims for authorization."
			verify = "Test invalid signatures, algorithms, issuer, audience and expiry, along with a valid token."
		case strings.Contains(rule, "cors"):
			action = "Replace permissive cross-origin settings with an explicit origin allowlist and review credential handling."
			verify = "Test allowed and disallowed origins, including requests carrying credentials."
		case f.Tool == "zap":
			action = "Review this passive alert in the staging environment and correct the relevant response header or server configuration."
			verify = "Repeat the authorized staging baseline and inspect the specific response without sharing sensitive content."
		case strings.Contains(rule, "eval"):
			action = "Remove dynamic code evaluation where possible; replace it with a constrained parser or explicit allowlist."
			verify = "Test valid inputs and adversarial input without executing untrusted code."
		}
		out = append(out, Guidance{key, f.Severity, action, verify})
	}

	sort.SliceStable(out, func(i, j int) bool { return severityRank(out[i].Severity) < severityRank(out[j].Severity) })
	r.Guidance = out
}

const unknownSeverityRank = 5

// RecognizedSeverity reports whether a name can be used as a policy threshold.
func RecognizedSeverity(value string) bool {
	return severityRank(value) < unknownSeverityRank
}

// SeverityAtLeast compares recognized labels, including Semgrep's ERROR and
// WARNING. Unknown severities stay in the report and do not meet a threshold.
func SeverityAtLeast(value, threshold string) bool {
	return RecognizedSeverity(threshold) && severityRank(value) <= severityRank(threshold)
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high", "error":
		return 1
	case "medium", "moderate", "warning":
		return 2
	case "low":
		return 3
	case "info", "informational", "note":
		return 4
	default:
		return unknownSeverityRank
	}
}
