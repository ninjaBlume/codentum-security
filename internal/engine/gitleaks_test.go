package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryRequiresGitCheckoutRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: ../unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Audit(Options{Root: root, Tool: gitleaksHistory})
	if err != nil || len(report.Checks) != 1 || report.Checks[0].Status != "skipped" || len(report.Findings) != 0 {
		t.Fatalf("unexpected out-of-scope result: %+v %v", report, err)
	}
}

func TestHistoryMetadataDropsUnvalidatedCommitValues(t *testing.T) {
	const token = "synthetic-sentinel"
	input := []byte(`[{"RuleID":"test","File":"notes.txt","Commit":"` + token + `","StartLine":1,"Secret":"` + token + `","Match":"` + token + `"}]`)
	findings, err := parseGitleaks(input, gitleaksHistory, t.TempDir())
	if err != nil || len(findings) != 1 {
		t.Fatalf("unexpected finding count or error: %d %v", len(findings), err)
	}
	data, err := json.Marshal(findings)
	if err != nil || strings.Contains(string(data), token) {
		t.Fatal("unvalidated metadata reached the report")
	}
}

func TestRealGitleaksHistoryIntegration(t *testing.T) {
	if os.Getenv("CODENTUM_E2E_GIT_HISTORY") != "1" {
		t.Skip("set CODENTUM_E2E_GIT_HISTORY=1 to check a temporary Git repository with real Gitleaks")
	}
	for _, tool := range []string{"git", "gitleaks"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	home := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		args = append([]string{"-c", "user.name=Codentum Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + home}, args...)
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(scannerEnvironment("git", root), "HOME="+home, "XDG_CONFIG_HOME="+home, "USERPROFILE="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("fixture git command failed: %v", err)
		}
		return strings.TrimSpace(string(output))
	}
	git("init", "--quiet", "--template=")
	var random [18]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + hex.EncodeToString(random[:])
	notes := filepath.Join(root, "notes.txt")
	if err := os.WriteFile(notes, []byte("github_token = \""+secret+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "notes.txt")
	git("commit", "--quiet", "-m", "Add synthetic fixture")
	first := git("rev-parse", "HEAD")
	if err := os.WriteFile(notes, []byte("No credentials here.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "notes.txt")
	git("commit", "--quiet", "-m", "Remove synthetic test value")

	current, err := Audit(Options{Root: root, Tool: "gitleaks"})
	if err != nil || current.Checks[0].Status != "completed" || len(current.Findings) != 0 {
		t.Fatalf("expected clean working tree status: %+v %v", current.Checks, err)
	}
	history, err := Audit(Options{Root: root, Tool: gitleaksHistory})
	if err != nil || history.Checks[0].Status != "completed" || len(history.Findings) == 0 {
		t.Fatalf("expected historical findings: %+v %v", history.Checks, err)
	}
	located := false
	for _, finding := range history.Findings {
		located = located || (finding.Path == "notes.txt" && strings.Contains(finding.Message, first))
	}
	data, err := json.Marshal(history)
	if err != nil || !located || strings.Contains(string(data), secret) || git("status", "--porcelain") != "" {
		t.Fatal("history report failed location, redaction, or read-only check")
	}

	shallowPath := filepath.Join(t.TempDir(), "shallow")
	git("clone", "--quiet", "--no-local", "--depth=1", root, shallowPath)
	shallow, err := Audit(Options{Root: shallowPath, Tool: gitleaksHistory})
	if err != nil || shallow.Checks[0].Status != "partial" || len(shallow.Findings) != 0 {
		t.Fatalf("shallow history must remain incomplete: %+v %v", shallow.Checks, err)
	}
}
