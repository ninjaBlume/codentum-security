package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAndReportNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	if e := run([]string{"init", "--output", config}); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"init", "--output", config}); e == nil {
		t.Fatal("init overwrote config")
	}
	t.Setenv("PATH", t.TempDir())
	file := filepath.Join(dir, "report.json")
	if e := run([]string{"audit", "--target", dir, "--output", file, "--format", "json"}); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(file); e != nil {
		t.Fatal(e)
	}
	html := filepath.Join(dir, "report.html")
	if e := run([]string{"report", "--input", file, "--output", html, "--format", "html"}); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"audit", "--target", dir, "--output", file}); e == nil {
		t.Fatal("report overwritten")
	}
}
func TestZapRejectsMissingConsent(t *testing.T) {
	if e := run([]string{"scan", "--tool", "zap", "--zap-url", "https://staging.example.com"}); e == nil {
		t.Fatal("accepted without consent")
	}
}

func TestTenantProbeCLI(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") == "Bearer other" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("TEST_OWNER_TOKEN", "owner")
	t.Setenv("TEST_OTHER_TOKEN", "other")
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.json")
	data := fmt.Sprintf(`{"origin":%q,"owner_token_env":"TEST_OWNER_TOKEN","other_token_env":"TEST_OTHER_TOKEN","cases":[{"id":"one","path":"/resource/1"}]}`, server.URL)
	if e := os.WriteFile(manifest, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
	report := filepath.Join(dir, "report.json")
	if e := run([]string{"tenant-probe", "--manifest", manifest, "--authorize-origin", server.URL, "--format", "json", "--output", report}); e == nil {
		t.Fatal("missing staging confirmation")
	}
	if calls != 0 {
		t.Fatal("unauthorized request")
	}
	if e := run([]string{"tenant-probe", "--manifest", manifest, "--authorize-origin", server.URL, "--confirm-staging", "--format", "json", "--output", report}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(report)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(b), "denied") || strings.Contains(string(b), "Bearer") {
		t.Fatal(string(b))
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}

func TestOptionalGatesWriteReportBeforeFailing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	if e := os.WriteFile(filepath.Join(dir, "app.js"), []byte("jwt.decode(input)\n"), 0600); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "findings.json")
	if e := run([]string{"scan", "--target", dir, "--tool", "api", "--format", "json", "--output", file, "--fail-on-findings"}); e == nil {
		t.Fatal("finding gate did not fail")
	}
	if _, e := os.Stat(file); e != nil {
		t.Fatal("report must remain available", e)
	}
	incomplete := filepath.Join(dir, "incomplete.json")
	if e := run([]string{"scan", "--target", dir, "--tool", "semgrep", "--format", "json", "--output", incomplete, "--fail-on-incomplete"}); e == nil {
		t.Fatal("incomplete gate did not fail")
	}
	if _, e := os.Stat(incomplete); e != nil {
		t.Fatal("report must remain available", e)
	}
}

func TestCompareGatesPreserveOutput(t *testing.T) {
	dir := t.TempDir()
	before, after, output := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json"), filepath.Join(dir, "comparison.json")
	if err := os.WriteFile(before, []byte(`{"schema_version":"1","checks":[{"name":"semgrep","status":"completed"}],"findings":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(after, []byte(`{"schema_version":"1","checks":[{"name":"semgrep","status":"completed"}],"findings":[{"tool":"semgrep","rule":"r","path":"app.js"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"compare", "--before", before, "--after", after, "--format", "json", "--output", output}
	if err := run(append(args, "--fail-on-new")); err == nil {
		t.Fatal("comparison gate did not fail")
	}
	data, err := os.ReadFile(output)
	if err != nil || !strings.Contains(string(data), `"added_count": 1`) {
		t.Fatalf("comparison output missing: %s %v", data, err)
	}
	if err := run(args); err == nil {
		t.Fatal("comparison overwrote existing report")
	}
	if err := os.WriteFile(after, []byte(`{"schema_version":"1","checks":[{"name":"semgrep","status":"failed"}],"findings":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"compare", "--before", before, "--after", after, "--output", filepath.Join(dir, "incomplete.md"), "--fail-on-incomplete"}); err == nil {
		t.Fatal("comparison accepted incomplete coverage")
	}
}

func TestAuditSeverityThresholdKeepsLowFindings(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "openapi.yml"), []byte("openapi: 3.1.0\npaths: {/health: {get: {security: []}}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		threshold string
		fails     bool
	}{{"high", false}, {"low", true}} {
		output := filepath.Join(t.TempDir(), "audit.json")
		err := run([]string{"scan", "--target", root, "--tool", "openapi", "--format", "json", "--output", output, "--fail-at", tt.threshold})
		data, readErr := os.ReadFile(output)
		if (err != nil) != tt.fails || readErr != nil || !strings.Contains(string(data), "anonymous-operation") {
			t.Fatalf("%s: incorrect status or missing audit: %v %v %s", tt.threshold, err, readErr, data)
		}
	}
}

func TestCompareThresholdAppliesOnlyToAdditionalFindings(t *testing.T) {
	dir := t.TempDir()
	before, after := filepath.Join(dir, "before.json"), filepath.Join(dir, "after.json")
	for path, data := range map[string]string{
		before: `{"schema_version":"1","checks":[{"name":"semgrep","status":"completed"}],"findings":[{"tool":"semgrep","rule":"existing","severity":"ERROR"}]}`,
		after:  `{"schema_version":"1","checks":[{"name":"semgrep","status":"completed"}],"findings":[{"tool":"semgrep","rule":"existing","severity":"ERROR"},{"tool":"semgrep","rule":"added","severity":"WARNING"},{"tool":"semgrep","rule":"unrated","severity":"unknown"}]}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		threshold string
		fails     bool
	}{{"high", false}, {"medium", true}, {"nonsense", true}} {
		output := filepath.Join(t.TempDir(), "compare.json")
		err := run([]string{"compare", "--before", before, "--after", after, "--format", "json", "--output", output, "--fail-on-new-at", tt.threshold})
		if (err != nil) != tt.fails {
			t.Fatalf("%s: unexpected status: %v", tt.threshold, err)
		}
		data, readErr := os.ReadFile(output)
		if tt.threshold == "nonsense" {
			if !os.IsNotExist(readErr) {
				t.Fatal("invalid policy wrote output")
			}
		} else if readErr != nil || !strings.Contains(string(data), `"added_count": 2`) {
			t.Fatalf("comparison missing findings: %v %s", readErr, data)
		}
	}
}
