package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyTestsWritesRedactedReportBeforeFailing(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "test.xml")
	output := filepath.Join(dir, "verification.json")
	data := []byte(`<testsuite>
		<testcase classname="Auth" name="Deny"><failure message="SECRET_MESSAGE">SECRET_BODY</failure></testcase>
		<testcase classname="Auth" name="Allow"><system-out>SECRET_LOG</system-out></testcase>
		<testcase classname="SECRET_OTHER" name="Unrequired"/>
	</testsuite>`)
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify-tests", "--input", input, "--format", "json", "--output", output,
		"--expect", "Auth::Deny", "--expect", "Auth::Allow", "--expect", "Auth::Absent"}
	if err := run(args); err == nil {
		t.Fatal("required tests failed or were missing")
	}
	saved, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Passed bool
		Tests  []struct{ Status string }
	}
	if err := json.Unmarshal(saved, &report); err != nil {
		t.Fatal(err)
	}
	if report.Passed || len(report.Tests) != 3 || report.Tests[0].Status != "failed" ||
		report.Tests[1].Status != "passed" || report.Tests[2].Status != "missing" {
		t.Fatalf("unexpected report: %s", saved)
	}
	if strings.Contains(string(saved), "SECRET_") {
		t.Fatal("report included test output or unrequired test metadata")
	}
	if err := run([]string{"verify-tests", "--input", input, "--expect", "Auth::Allow", "--output", output}); err == nil {
		t.Fatal("overwrote an existing report")
	}
	current, err := os.ReadFile(output)
	if err != nil || string(current) != string(saved) {
		t.Fatal("existing report changed")
	}
	if err := run([]string{"verify-tests", "--input", input, "--expect", "Auth::Allow", "--output", filepath.Join(dir, "passed.md")}); err != nil {
		t.Fatal(err)
	}
}
