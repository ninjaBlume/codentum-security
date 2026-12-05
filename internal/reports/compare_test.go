package reports

import (
	"testing"

	"github.com/codentum/codentum-security/internal/engine"
)

func TestCompareIgnoresLineDriftAndRequiresCompletedCoverage(t *testing.T) {
	existing := engine.Finding{Tool: "semgrep", Rule: "same", Path: "app.js", Line: 10}
	shifted := existing
	shifted.Line = 20
	newFinding := engine.Finding{Tool: "semgrep", Rule: "added", Path: "app.js", Line: 21}
	secret := engine.Finding{Tool: "gitleaks", Rule: "secret", Path: "settings.txt"}
	before := engine.Report{
		Checks:   []engine.Check{{Name: "semgrep", Status: "completed"}, {Name: "gitleaks", Status: "completed"}},
		Findings: []engine.Finding{existing, existing, secret},
	}
	after := engine.Report{
		Checks: []engine.Check{
			{Name: "semgrep", Status: "completed"}, {Name: "gitleaks", Status: "skipped"},
			{Name: "trivy", Status: "partial"},
		},
		Findings: []engine.Finding{shifted, newFinding},
	}
	result := Compare(before, after)
	if result.AddedCount != 1 || result.RemovedCount != 1 || result.ComparableRuns != 1 || len(result.Changes) != 2 {
		t.Fatalf("incorrect deltas: %+v", result)
	}
	if result.Coverage[0] != (Coverage{"gitleaks", "completed", "skipped", false, ""}) ||
		result.Coverage[2] != (Coverage{"trivy", "not-run", "partial", false, ""}) {
		t.Fatalf("incorrect coverage: %+v", result.Coverage)
	}
	if result.Changes[0].Rule != "added" || result.Changes[1].Rule != "same" || result.Changes[1].Before != 2 || result.Changes[1].After != 1 {
		t.Fatalf("incorrect ordering or counts: %+v", result.Changes)
	}
}

func TestCompareExcludesChangedOrUnrecordedRules(t *testing.T) {
	baseline := engine.Report{
		Checks:      []engine.Check{{Name: "semgrep", Status: "completed"}},
		Findings:    []engine.Finding{{Tool: "semgrep", Rule: "rule", Path: "app.js"}},
		RuleDigests: map[string]string{"semgrep": "sha256:baseline"},
	}
	current := engine.Report{Checks: baseline.Checks}
	for _, tt := range []struct {
		digest  string
		reason  string
		removed int
	}{
		{"sha256:other", "rule-set-changed", 0},
		{"", "rule-digest-unavailable", 0},
		{"sha256:baseline", "", 1},
	} {
		current.RuleDigests = map[string]string{"semgrep": tt.digest}
		result := Compare(baseline, current)
		if result.RemovedCount != tt.removed || len(result.Coverage) != 1 || result.Coverage[0].Reason != tt.reason {
			t.Fatalf("%q: unexpected comparison: %+v", tt.digest, result)
		}
	}
}
