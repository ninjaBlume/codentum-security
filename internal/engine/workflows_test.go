package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pinnedCommit = "0123456789abcdef0123456789abcdef01234567"

func TestWorkflowScopeAndPermissionLeads(t *testing.T) {
	root := t.TempDir()
	workflows := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0700); err != nil {
		t.Fatal(err)
	}
	workflow := `on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    steps:
      - uses: example/utility@v1
      - uses: example/other@` + pinnedCommit + `
      - uses: ./local-action
      - uses: docker://alpine@sha256:` + strings.Repeat("a", 64) + `
  release:
    permissions: {contents: read}
    uses: example/release/.github/workflows/release.yml@` + pinnedCommit + `
    secrets: inherit
`
	if err := os.WriteFile(filepath.Join(workflows, "ci.yml"), []byte(workflow), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Audit(Options{Root: root, Tool: workflowCheck})
	if err != nil || len(r.Checks) != 1 || r.Checks[0].Status != "completed" || len(r.Findings) != 4 {
		t.Fatalf("unexpected audit: %+v %v", r, err)
	}
	for _, rule := range []string{"write-all-token-permissions", "privileged-pull-request-trigger", "mutable-action-reference", "reusable-workflow-secret-inheritance"} {
		count := 0
		for _, finding := range r.Findings {
			if finding.Rule == rule {
				count++
				if finding.Path != ".github/workflows/ci.yml" || strings.Contains(finding.Message, "example/") {
					t.Fatal(finding)
				}
			}
		}
		if count != 1 {
			t.Fatalf("%s: expected one finding, got %d", rule, count)
		}
	}
}

func TestWorkflowPermissionOverrideAndPartialCoverage(t *testing.T) {
	leastPrivilege := `on: [push, pull_request]
permissions: write-all
jobs:
  test:
    permissions: {contents: read}
    steps:
      - uses: example/utility@` + pinnedCommit
	findings, valid := inspectWorkflow([]byte(leastPrivilege), "ci.yml")
	if !valid || len(findings) != 0 {
		t.Fatalf("job overrides should prevent the inherited permissions alert: %+v", findings)
	}

	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.yml"), []byte("on: [push]\njobs: ["), 0600); err != nil {
		t.Fatal(err)
	}
	_, check := reviewWorkflows(root)
	if check.Status != "partial" {
		t.Fatal(check)
	}
}

func TestDefaultAuditFindsWorkflowRisksWithoutExternalTools(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte("on: push\njobs: {build: {steps: [{uses: 'example/helper@main'}]}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Audit(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if f.Tool == workflowCheck && f.Rule == "mutable-action-reference" {
			return
		}
	}
	t.Fatal("default audit missed a workflow finding")
}
