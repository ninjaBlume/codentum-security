package reports

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/codentum/codentum-security/internal/engine"
)

// Comparison measures changes in reported finding counts for checks that
// completed in both runs. It does not establish that a finding was fixed.
type Comparison struct {
	SchemaVersion  string     `json:"schema_version"`
	BeforeVersion  string     `json:"before_version"`
	AfterVersion   string     `json:"after_version"`
	Coverage       []Coverage `json:"coverage"`
	Changes        []Change   `json:"changes"`
	AddedCount     int        `json:"added_count"`
	RemovedCount   int        `json:"removed_count"`
	ComparableRuns int        `json:"comparable_checks"`
}

type Coverage struct {
	Tool       string `json:"tool"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Comparable bool   `json:"comparable"`
	Reason     string `json:"reason,omitempty"`
}

type findingGroup struct {
	Tool     string `json:"tool"`
	Rule     string `json:"rule"`
	Path     string `json:"path,omitempty"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type Change struct {
	findingGroup
	Before int `json:"before"`
	After  int `json:"after"`
}

func Compare(before, after engine.Report) Comparison {
	result := Comparison{
		SchemaVersion: "1", BeforeVersion: before.Version, AfterVersion: after.Version,
		Coverage: []Coverage{}, Changes: []Change{},
	}
	beforeStates, afterStates := checkStates(before), checkStates(after)
	tools := map[string]bool{}
	for name := range beforeStates {
		tools[name] = true
	}
	for name := range afterStates {
		tools[name] = true
	}
	for _, report := range []engine.Report{before, after} {
		for _, finding := range report.Findings {
			tools[finding.Tool] = true
		}
	}
	comparable := map[string]bool{}
	for name := range tools {
		previous, current := beforeStates[name], afterStates[name]
		if previous == "" {
			previous = "not-run"
		}
		if current == "" {
			current = "not-run"
		}
		item := Coverage{Tool: name, Before: previous, After: current}
		oldDigest, newDigest := before.RuleDigests[name], after.RuleDigests[name]
		switch {
		case previous != "completed" || current != "completed":
		case (oldDigest == "") != (newDigest == ""):
			item.Reason = "rule-digest-unavailable"
		case oldDigest != newDigest:
			item.Reason = "rule-set-changed"
		default:
			item.Comparable = true
			result.ComparableRuns++
		}
		comparable[name] = item.Comparable
		result.Coverage = append(result.Coverage, item)
	}
	sort.Slice(result.Coverage, func(i, j int) bool { return result.Coverage[i].Tool < result.Coverage[j].Tool })

	counts := map[findingGroup][2]int{}
	for index, report := range []engine.Report{before, after} {
		for _, finding := range report.Findings {
			if !comparable[finding.Tool] {
				continue
			}
			key := findingGroup{finding.Tool, finding.Rule, finding.Path, strings.ToLower(finding.Severity), finding.Message}
			pair := counts[key]
			pair[index]++
			counts[key] = pair
		}
	}
	for key, pair := range counts {
		switch {
		case pair[1] > pair[0]:
			result.AddedCount += pair[1] - pair[0]
		case pair[0] > pair[1]:
			result.RemovedCount += pair[0] - pair[1]
		default:
			continue
		}
		result.Changes = append(result.Changes, Change{key, pair[0], pair[1]})
	}
	sort.Slice(result.Changes, func(i, j int) bool {
		a, b := result.Changes[i], result.Changes[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Message < b.Message
	})
	return result
}

func checkStates(report engine.Report) map[string]string {
	states := make(map[string]string, len(report.Checks))
	for _, check := range report.Checks {
		if _, exists := states[check.Name]; exists {
			states[check.Name] = "ambiguous"
		} else {
			states[check.Name] = check.Status
		}
	}
	return states
}

func WriteComparison(w io.Writer, format string, result Comparison) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	case "markdown", "md":
		var output strings.Builder
		fmt.Fprintf(&output, "# Codentum Security comparison\n\nEngine versions: %s → %s\n\n", plainMarkdown(result.BeforeVersion), plainMarkdown(result.AfterVersion))
		fmt.Fprintf(&output, "Comparable checks: %d. Added finding occurrences: %d. No longer reported: %d.\n\n", result.ComparableRuns, result.AddedCount, result.RemovedCount)
		output.WriteString("Use reports from the same project with matching targets, scanner settings and databases. Review code and regression tests before closing a finding.\n\n## Coverage\n\n")
		for _, check := range result.Coverage {
			note := ""
			if !check.Comparable {
				note = " (excluded from comparison)"
				switch check.Reason {
				case "rule-digest-unavailable":
					note = " (excluded: rule digest is missing from one report)"
				case "rule-set-changed":
					note = " (excluded: rule set changed)"
				}
			}
			fmt.Fprintf(&output, "- **%s**: %s → %s%s\n", plainMarkdown(check.Tool), plainMarkdown(check.Before), plainMarkdown(check.After), note)
		}
		output.WriteString("\n## Changes\n\n")
		if len(result.Changes) == 0 {
			output.WriteString("No count changes among comparable checks.\n")
		}
		for _, change := range result.Changes {
			fmt.Fprintf(&output, "- **%s / %s** (%s) %s: %d → %d. %s\n",
				plainMarkdown(change.Tool), plainMarkdown(change.Rule), plainMarkdown(change.Severity),
				plainMarkdown(change.Path), change.Before, change.After, plainMarkdown(change.Message))
		}
		_, err := io.WriteString(w, output.String())
		return err
	default:
		return fmt.Errorf("comparison format must be markdown or json")
	}
}
