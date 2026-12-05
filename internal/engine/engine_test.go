package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDetectionAndScope(t *testing.T) {
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"dependencies":{"react":"1","express":"1"}}`), 0600); e != nil {
		t.Fatal(e)
	}
	_ = os.Mkdir(filepath.Join(d, "node_modules"), 0700)
	_ = os.WriteFile(filepath.Join(d, "node_modules", "artisan"), nil, 0600)
	got := strings.Join(Detect(d), ",")
	if got != "Express,Node.js,React" {
		t.Fatal(got)
	}
	if cleanPath(d, "../../secret") != "redacted" {
		t.Fatal("outside path exposed")
	}
}
func TestMissingAndNetworkGates(t *testing.T) {
	d := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	r, e := Audit(Options{Root: d})
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range r.Checks {
		if c.Status != "skipped" && c.Status != "completed" {
			t.Fatalf("%+v", c)
		}
	}
	if len(r.Checks) != 9 {
		t.Fatal(r.Checks)
	}
}
func TestScannerSanitizesAndDoesNotRunProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	d := t.TempDir()
	bin := t.TempDir()
	script := `#!/bin/sh
[ -z "$CODENTUM_TEST_CREDENTIAL" ] || exit 3
printf '%s' '{"results":[{"check_id":"rule","path":"a.js","start":{"line":4},"extra":{"severity":"WARNING","message":"SENSITIVE-SECRET"}}],"errors":[]}'
`
	if e := os.WriteFile(filepath.Join(bin, "semgrep"), []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", bin)
	t.Setenv("CODENTUM_TEST_CREDENTIAL", "scanner-must-not-see")
	r, e := Audit(Options{Root: d, Tool: "semgrep", Timeout: time.Second * 5})
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 1 || r.Findings[0].Path != "a.js" || strings.Contains(r.Findings[0].Message, "SENSITIVE") {
		t.Fatalf("%+v", r)
	}
	if r.Checks[0].Status != "completed" {
		t.Fatal(r.Checks)
	}
}
func TestZapNeedsExplicitConfirmation(t *testing.T) {
	_, c := Zap(t.TempDir(), "https://staging.example.com", true, false, time.Second, "")
	if c.Status != "skipped" {
		t.Fatal(c)
	}
	_, c = Zap(t.TempDir(), "https://prod.example.com", true, true, time.Second, "")
	if c.Status != "skipped" {
		t.Fatal(c)
	}
	_, c = Zap(t.TempDir(), "https://staging.example.com/?token=secret", true, true, time.Second, "")
	if c.Status != "skipped" {
		t.Fatal(c)
	}
}

func TestZapNetworkAndAlerts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	bin := t.TempDir()
	fixture := `#!/bin/sh
case " $* " in *" --network isolated-test "*) ;; *) exit 9;; esac
printf 'WARN-NEW: Missing header [10020] x 1\nWARN: Another header [10021] x 1\nFAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 2\tWARN-INPROG: 0\tINFO: 0\tIGNORE: 0\tPASS: 58\n'
exit 2
`
	if e := os.WriteFile(filepath.Join(bin, "docker"), []byte(fixture), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", bin)
	f, check := Zap(t.TempDir(), "http://staging-fixture:18763/", true, true, time.Second*5, "isolated-test")
	if check.Status != "completed" || len(f) != 2 || f[0].Rule != "10020" || f[1].Rule != "10021" {
		t.Fatalf("%+v %+v", check, f)
	}
	_, check = Zap(t.TempDir(), "http://staging-fixture:18763/", true, true, time.Second, "host")
	if check.Status != "skipped" {
		t.Fatal(check)
	}
}

func TestZapUnparseableWarningsAreFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	bin := t.TempDir()
	if e := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\nprintf 'unrecognized warning format\\nFAIL-NEW: 0 FAIL-INPROG: 0 WARN-NEW: 1 WARN-INPROG: 0\\n'\nexit 2\n"), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", bin)
	_, check := Zap(t.TempDir(), "http://staging-fixture:18763/", true, true, time.Second*5, "isolated-test")
	if check.Status != "failed" {
		t.Fatalf("unparsed warnings must not appear as success: %+v", check)
	}
}

func TestGuidanceIsPrioritizedAndDoesNotApplyFixes(t *testing.T) {
	r := Report{Findings: []Finding{{Tool: "codentum-tenant", Rule: "request-tenant-id", Severity: "medium"}, {Tool: "semgrep", Rule: "codentum-js-request-to-sql", Severity: "high"}, {Tool: "gitleaks", Rule: "secret", Severity: "high"}}}
	AddGuidance(&r)
	if len(r.Guidance) != 3 || r.Guidance[0].Rule != "semgrep/codentum-js-request-to-sql" {
		t.Fatalf("unexpected prioritization: %+v", r.Guidance)
	}
	if !strings.Contains(r.Guidance[0].Action, "parameterized") || !strings.Contains(r.Guidance[2].Verify, "two tenant") {
		t.Fatal(r.Guidance)
	}
}

func TestAuditRejectsProjectScannerAndIncompleteOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	root, installed := t.TempDir(), t.TempDir()
	for _, bin := range []string{root, installed} {
		payload := "{}"
		if bin == root {
			payload = `{"results":[]}`
		}
		mock := []byte("#!/bin/sh\nprintf '" + payload + "\\n'\n")
		if err := os.WriteFile(filepath.Join(bin, "semgrep"), mock, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin)
		report, err := Audit(Options{Root: root, Tool: "semgrep"})
		if err != nil {
			t.Fatal(err)
		}
		if report.Checks[0].Status != "failed" {
			t.Fatalf("unexpected coverage: %+v", report.Checks)
		}
	}
	if got := Safe("fixtures/ghp_" + strings.Repeat("a", 36) + ".txt"); got != "redacted" {
		t.Fatal("credential-shaped metadata was not redacted")
	}
}
