package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const workflowCheck = "ci-config"

var actionCommit = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
var imageDigest = regexp.MustCompile(`^sha256:[0-9a-fA-F]{64}$`)

// reviewWorkflows reads configuration only. It does not load GitHub settings,
// resolve actions or reusable workflows, or run anything in the repository.
func reviewWorkflows(root string) ([]Finding, Check) {
	check := Check{workflowCheck, "skipped", "No local GitHub Actions workflow files found."}
	dir := root
	for _, segment := range []string{".github", "workflows"} {
		dir = filepath.Join(dir, segment)
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			return nil, check
		}
		if err != nil || !info.IsDir() {
			check.Status, check.Detail = "partial", "Workflow directory is unreadable or is not a regular directory."
			return nil, check
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		check.Status, check.Detail = "partial", "Workflow directory could not be read."
		return nil, check
	}
	var findings []Finding
	seen, reviewed, incomplete := 0, 0, false
	for _, entry := range entries {
		switch strings.ToLower(filepath.Ext(entry.Name())) {
		case ".yml", ".yaml":
		default:
			continue
		}
		seen++
		if seen > 64 {
			incomplete = true
			break
		}
		if !entry.Type().IsRegular() {
			incomplete = true
			continue
		}
		file := filepath.Join(dir, entry.Name())
		data, err := readBoundedFile(file, 1<<20)
		if err != nil {
			incomplete = true
			continue
		}
		found, valid := inspectWorkflow(data, cleanPath(root, file))
		if !valid {
			incomplete = true
			continue
		}
		reviewed++
		if remaining := maxReviewFindings - len(findings); len(found) > remaining {
			findings = append(findings, found[:remaining]...)
			incomplete = true
			break
		}
		findings = append(findings, found...)
	}
	switch {
	case incomplete:
		check.Status = "partial"
		check.Detail = fmt.Sprintf("Reviewed %d workflow(s). Some files were unsupported, unreadable, or exceeded scan limits.", reviewed)
	case reviewed > 0:
		check.Status = "completed"
		check.Detail = fmt.Sprintf("Reviewed %d workflow(s) for permissions, mutable references, and privileged triggers.", reviewed)
	}
	return findings, check
}

func inspectWorkflow(data []byte, file string) ([]Finding, bool) {
	normalized, err := parseYAMLAsJSON(data)
	if err != nil {
		return nil, false
	}
	var workflow struct {
		Permissions json.RawMessage
		On          any
		Jobs        map[string]*struct {
			Permissions json.RawMessage
			Uses        string
			Secrets     any
			Steps       []*struct{ Uses string }
		}
	}
	if json.Unmarshal(normalized, &workflow) != nil || len(workflow.Jobs) == 0 || !validWorkflowTriggers(workflow.On) || !validWorkflowPermissions(workflow.Permissions) {
		return nil, false
	}
	var findings []Finding
	add := func(rule, severity, message string) {
		findings = append(findings, Finding{Tool: workflowCheck, Rule: rule, Severity: severity, Path: file, Message: message})
	}
	jobs := make([]string, 0, len(workflow.Jobs))
	inheritsDefaults := false
	for name, job := range workflow.Jobs {
		if job == nil || !validWorkflowPermissions(job.Permissions) {
			return nil, false
		}
		jobs = append(jobs, name)
		if len(job.Permissions) == 0 {
			inheritsDefaults = true
		}
	}
	sort.Strings(jobs)
	if len(workflow.Permissions) == 0 && inheritsDefaults {
		add("implicit-token-permissions", "low", "Some jobs rely on inherited token defaults. Set the permissions the workflow requires explicitly.")
	}
	if string(workflow.Permissions) == `"write-all"` && inheritsDefaults {
		add("write-all-token-permissions", "high", "Workflow declares write-all token permissions for jobs that inherit it. Review which scopes need write access.")
	}
	if hasWorkflowTrigger(workflow.On, "pull_request_target") {
		add("privileged-pull-request-trigger", "medium", "Workflow uses pull_request_target. Review its trust boundary and keep privileged jobs restricted to trusted inputs.")
	}
	for _, name := range jobs {
		job := workflow.Jobs[name]
		prefix := "Job " + Safe(name) + ": "
		if string(job.Permissions) == `"write-all"` {
			add("write-all-token-permissions", "high", prefix+"declares write-all token permissions. Restrict it to the required scopes.")
		}
		if mutableAction(job.Uses) {
			add("mutable-action-reference", "medium", prefix+"uses a reusable workflow without a full commit pin. Verify its source and pin it or use a reviewed dependency lockfile.")
		}
		if job.Uses != "" && job.Secrets == "inherit" {
			add("reusable-workflow-secret-inheritance", "medium", prefix+"passes inherited secrets to a reusable workflow. Verify trust and pass only the secrets it needs.")
		}
		for i, step := range job.Steps {
			if step == nil {
				return nil, false
			}
			if mutableAction(step.Uses) {
				add("mutable-action-reference", "medium", fmt.Sprintf("%sstep %d uses an action without an immutable reference. Verify the source and use a commit or image digest pin, or a reviewed dependency lockfile.", prefix, i+1))
			}
		}
	}
	return findings, true
}

func validWorkflowTriggers(value any) bool {
	switch on := value.(type) {
	case string:
		return on != ""
	case []any:
		for _, event := range on {
			name, ok := event.(string)
			if !ok || name == "" {
				return false
			}
		}
		return len(on) > 0
	case map[string]any:
		return len(on) > 0
	default:
		return false
	}
}

func validWorkflowPermissions(raw json.RawMessage) bool {
	switch string(raw) {
	case "", `"read-all"`, `"write-all"`:
		return true
	}
	var scopes map[string]string
	if json.Unmarshal(raw, &scopes) != nil || scopes == nil {
		return false
	}
	for _, scope := range scopes {
		if scope != "read" && scope != "write" && scope != "none" {
			return false
		}
	}
	return true
}

func hasWorkflowTrigger(value any, event string) bool {
	switch on := value.(type) {
	case string:
		return on == event
	case []any:
		for _, item := range on {
			if item == event {
				return true
			}
		}
	case map[string]any:
		_, exists := on[event]
		return exists
	}
	return false
}

func mutableAction(uses string) bool {
	if uses == "" || strings.HasPrefix(uses, "./") {
		return false
	}
	_, ref, ok := strings.Cut(uses, "@")
	if !ok {
		return true
	}
	if strings.HasPrefix(uses, "docker://") {
		return !imageDigest.MatchString(ref)
	}
	return !actionCommit.MatchString(ref)
}
