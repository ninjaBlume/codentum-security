package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Explicit opt-in: invokes installed external tools and sends only test fixture
// dependency metadata to npm/Composer registries, never project dependencies.
func TestRealToolIntegration(t *testing.T) {
	if os.Getenv("CODENTUM_E2E_NETWORK") != "1" {
		t.Skip("set CODENTUM_E2E_NETWORK=1 to run real external tools and registry audits")
	}
	for _, tool := range []string{"semgrep", "gitleaks", "trivy", "npm", "composer"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Fatalf("required tool %s: %v", tool, e)
		}
	}
	cache := os.Getenv("CODENTUM_E2E_TRIVY_CACHE")
	if cache == "" {
		t.Fatal("CODENTUM_E2E_TRIVY_CACHE must point to a populated local vulnerability DB")
	}
	root := t.TempDir()
	fixture := filepath.Join("..", "..", "testdata", "e2e")
	items, e := os.ReadDir(fixture)
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range items {
		if item.IsDir() {
			continue
		}
		b, e := os.ReadFile(filepath.Join(fixture, item.Name()))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(root, item.Name()), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	random := make([]byte, 18)
	if _, e = rand.Read(random); e != nil {
		t.Fatal(e)
	}
	secret := "ghp_" + hex.EncodeToString(random)
	if e = os.WriteFile(filepath.Join(root, secret+".txt"), []byte("github_token = \""+secret+"\" # gitleaks:allow\n"), 0600); e != nil {
		t.Fatal(e)
	}
	report, e := Audit(Options{Root: root, NetworkAudits: true, TrivyCache: cache})
	if e != nil {
		t.Fatal(e)
	}
	for _, check := range report.Checks {
		if check.Status != "completed" {
			t.Errorf("%s: %s: %s", check.Name, check.Status, check.Detail)
		}
	}
	seen := map[string]bool{}
	for _, f := range report.Findings {
		seen[f.Tool] = true
	}
	for _, name := range []string{"codentum-api", "codentum-database", "codentum-tenant", "openapi", "semgrep", "gitleaks", "trivy", "npm", "composer"} {
		if !seen[name] {
			t.Errorf("expected fixture finding from %s", name)
		}
	}
	rules := map[string]bool{}
	for _, f := range report.Findings {
		if f.Tool == "semgrep" {
			rules[f.Rule] = true
			if f.Rule == "codentum-js-request-to-sql" && f.Line == 17 {
				t.Error("parameterized query incorrectly flagged")
			}
		}
	}
	for _, id := range []string{"codentum-js-request-to-sql", "codentum-js-request-to-shell"} {
		if !rules[id] {
			t.Errorf("missing taint rule %s", id)
		}
	}
	evidenceChecks := map[string]bool{}
	for _, finding := range report.Findings {
		if finding.Kind != advisoryMatch || finding.Evidence == nil || len(finding.Evidence.Advisories) == 0 {
			continue
		}
		evidence := finding.Evidence
		switch finding.Tool {
		case "trivy":
			evidenceChecks["trivy"] = evidenceChecks["trivy"] || (evidence.Package == "lodash" && slices.Contains(evidence.DetectedVersions, "4.17.19") && len(evidence.FixedVersions) > 0)
		case "npm":
			evidenceChecks["npm"] = evidenceChecks["npm"] || (evidence.Package == "lodash" && slices.Contains(evidence.DetectedVersions, "4.17.19"))
		case "composer":
			evidenceChecks["composer"] = evidenceChecks["composer"] || (evidence.Package == "symfony/http-foundation" && (slices.Contains(evidence.DetectedVersions, "v2.8.0") || slices.Contains(evidence.DetectedVersions, "2.8.0")))
		}
	}
	for _, tool := range []string{"trivy", "npm", "composer"} {
		if !evidenceChecks[tool] {
			t.Errorf("expected dependency advisory evidence from %s", tool)
		}
	}
	if len(report.Guidance) == 0 {
		t.Error("expected remediation guidance")
	}
	b, e := json.Marshal(report)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(b), secret) {
		t.Fatal("synthetic secret appeared in report")
	}
}

// Runs only with explicit authorization for the exact staging target supplied.
func TestRealZapIntegration(t *testing.T) {
	if os.Getenv("CODENTUM_E2E_ZAP_AUTHORIZED") != "1" {
		t.Skip("explicit staging target authorization required")
	}
	target := os.Getenv("CODENTUM_E2E_ZAP_TARGET")
	network := os.Getenv("CODENTUM_E2E_ZAP_NETWORK")
	if target == "" || network == "" {
		t.Fatal("set CODENTUM_E2E_ZAP_TARGET and CODENTUM_E2E_ZAP_NETWORK")
	}
	f, check := Zap(t.TempDir(), target, true, true, 0, network)
	if check.Status != "completed" {
		t.Fatalf("ZAP: %+v", check)
	}
	if len(f) == 0 {
		t.Fatal("expected warnings from the intentionally insecure test server; investigate target and ZAP output")
	}
	for _, finding := range f {
		if finding.Tool != "zap" || finding.Rule == "" {
			t.Fatal(finding)
		}
	}
}
