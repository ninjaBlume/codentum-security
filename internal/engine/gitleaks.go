package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const gitleaksHistory = "gitleaks-history"

var gitObjectID = regexp.MustCompile(`^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$`)

// History scans inspect local Git objects only. Block transports as well as
// on-demand fetching from promisor remotes.
var localHistoryEnvironment = []string{
	"GIT_NO_LAZY_FETCH=1",
	"GIT_ALLOW_PROTOCOL=",
	"GIT_TERMINAL_PROMPT=0",
	"GIT_NO_REPLACE_OBJECTS=1",
	"GIT_OPTIONAL_LOCKS=0",
	"GIT_CONFIG_NOSYSTEM=1",
}

func historyScope(root, home string, timeout time.Duration) (shallow bool, check Check) {
	check.Name = gitleaksHistory
	info, err := os.Lstat(filepath.Join(root, ".git"))
	if err != nil || !info.IsDir() {
		check.Status = "skipped"
		check.Detail = "Select a Git checkout root with its own .git directory."
		return
	}
	if _, err := exec.LookPath("git"); err != nil {
		check.Status = "skipped"
		check.Detail = "Git is not installed."
		return
	}
	data, code, err := command(root, timeout, home, localHistoryEnvironment, "git", "rev-parse", "--show-toplevel", "--is-shallow-repository")
	if err == nil && code == 0 {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) == 2 {
			top, topErr := os.Stat(strings.TrimSuffix(lines[0], "\r"))
			target, targetErr := os.Stat(root)
			shallow = lines[1] == "true"
			if topErr == nil && targetErr == nil && os.SameFile(top, target) && (shallow || lines[1] == "false") {
				return
			}
		}
	}
	check.Status = "failed"
	check.Detail = "Could not verify the local repository root and history scope."
	return
}

func gitleaksArgs(tool string, config, home string) []string {
	args := []string{"dir"}
	if tool == gitleaksHistory {
		args = []string{"git", "--log-opts=--all --full-history --diff-merges=separate --no-ext-diff --no-textconv --no-show-signature --no-notes --no-color"}
	}
	return append(args, "--config", config, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", home, "--no-banner", "--no-color", "--redact=100", "--report-format", "json", "--report-path", "-", ".")
}

func parseGitleaks(data []byte, tool, root string) ([]Finding, error) {
	var rows []struct {
		RuleID    string
		File      string
		StartLine int
		Commit    string
	}
	if err := json.Unmarshal(data, &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("invalid Gitleaks report")
	}
	findings := make([]Finding, 0, len(rows))
	for _, row := range rows {
		message := "Potential secret; inspect privately and rotate if exposed."
		if tool == gitleaksHistory && gitObjectID.MatchString(row.Commit) {
			message = "Potential secret in commit " + row.Commit + ". Revoke or rotate if exposed."
		}
		findings = append(findings, Finding{Tool: tool, Rule: Safe(row.RuleID), Severity: "high", Path: cleanPath(root, row.File), Line: row.StartLine, Message: message})
	}
	return findings, nil
}
