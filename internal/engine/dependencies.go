package engine

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const advisoryMatch = "advisory-match"

// DependencyEvidence contains only selected metadata. A suggested upgrade is
// distinct from the fixed version explicitly reported by an advisory scanner.
type DependencyEvidence struct {
	Package          string   `json:"package"`
	Advisories       []string `json:"advisories,omitempty"`
	DetectedVersions []string `json:"detected_versions,omitempty"`
	FixedVersions    []string `json:"fixed_versions,omitempty"`
	SuggestedVersion string   `json:"suggested_version,omitempty"`
}

func safeValues(values ...string) []string {
	out := []string{}
	for _, value := range values {
		if safe := Safe(strings.TrimSpace(value)); safe != "redacted" {
			out = append(out, safe)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func parseTrivy(root string, data []byte) ([]Finding, error) {
	var report struct {
		SchemaVersion int
		ArtifactName  string
		Results       []struct {
			Target            string
			Vulnerabilities   []struct{ VulnerabilityID, PkgName, Severity, InstalledVersion, FixedVersion string }
			Misconfigurations []struct{ ID, Severity string }
		}
	}
	if err := json.Unmarshal(data, &report); err != nil || report.SchemaVersion != 2 || report.ArtifactName == "" {
		return nil, fmt.Errorf("invalid Trivy report")
	}
	var findings []Finding
	for _, result := range report.Results {
		location := cleanPath(root, result.Target)
		for _, item := range result.Vulnerabilities {
			evidence := DependencyEvidence{
				Package: Safe(item.PkgName), Advisories: safeValues(item.VulnerabilityID),
				DetectedVersions: safeValues(item.InstalledVersion), FixedVersions: safeValues(strings.Split(item.FixedVersion, ",")...),
			}
			findings = append(findings, dependencyFinding("trivy", Safe(item.VulnerabilityID), item.Severity, location, evidence))
		}
		for _, item := range result.Misconfigurations {
			findings = append(findings, Finding{Tool: "trivy", Rule: Safe(item.ID), Severity: Safe(item.Severity), Path: location, Message: "Potential infrastructure misconfiguration."})
		}
	}
	return findings, nil
}

var githubAdvisoryPath = regexp.MustCompile(`^/advisories/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})$`)

func npmAdvisory(rawURL string, source int) string {
	u, err := url.Parse(rawURL)
	if err == nil && u.Scheme == "https" && u.Host == "github.com" && u.User == nil {
		if match := githubAdvisoryPath.FindStringSubmatch(u.Path); len(match) > 0 {
			return match[1]
		}
	}
	if source > 0 {
		return fmt.Sprintf("npm:%d", source)
	}
	return ""
}

func parseNPM(root string, data []byte) ([]Finding, error) {
	var report struct {
		Vulnerabilities map[string]struct {
			Severity     string
			Nodes        []string
			Via          []json.RawMessage
			FixAvailable json.RawMessage
		}
	}
	if err := json.Unmarshal(data, &report); err != nil || report.Vulnerabilities == nil {
		return nil, fmt.Errorf("invalid npm report")
	}
	var lock struct {
		Packages map[string]struct{ Version string }
	}
	if contents, err := readBoundedFile(filepath.Join(root, "package-lock.json"), 16<<20); err == nil {
		_ = json.Unmarshal(contents, &lock)
	}
	var findings []Finding
	for name, item := range report.Vulnerabilities {
		evidence := DependencyEvidence{Package: Safe(name)}
		for _, dependency := range item.Nodes {
			evidence.DetectedVersions = append(evidence.DetectedVersions, lock.Packages[dependency].Version)
		}
		evidence.DetectedVersions = safeValues(evidence.DetectedVersions...)
		for _, raw := range item.Via {
			var advisory struct {
				URL    string
				Source int
			}
			if json.Unmarshal(raw, &advisory) == nil {
				evidence.Advisories = append(evidence.Advisories, npmAdvisory(advisory.URL, advisory.Source))
			}
		}
		evidence.Advisories = safeValues(evidence.Advisories...)
		var fix struct{ Name, Version string }
		if json.Unmarshal(item.FixAvailable, &fix) == nil && fix.Name == name {
			if values := safeValues(fix.Version); len(values) > 0 {
				evidence.SuggestedVersion = values[0]
			}
		}
		findings = append(findings, dependencyFinding("npm", "dependency", item.Severity, "package-lock.json", evidence))
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Message < findings[j].Message })
	return findings, nil
}

func parseComposer(root string, data []byte) ([]Finding, error) {
	var report struct{ Advisories, Abandoned json.RawMessage }
	var advisories map[string][]struct{ AdvisoryID, CVE, Severity string }
	if err := json.Unmarshal(data, &report); err != nil || !decodeComposerMap(report.Advisories, &advisories) {
		return nil, fmt.Errorf("invalid Composer report")
	}
	var lock struct {
		Packages    []struct{ Name, Version string }
		DevPackages []struct{ Name, Version string } `json:"packages-dev"`
	}
	if contents, err := readBoundedFile(filepath.Join(root, "composer.lock"), 16<<20); err == nil {
		_ = json.Unmarshal(contents, &lock)
	}
	versions := map[string][]string{}
	for _, pkg := range append(lock.Packages, lock.DevPackages...) {
		versions[pkg.Name] = append(versions[pkg.Name], pkg.Version)
	}
	var findings []Finding
	for name, items := range advisories {
		for _, item := range items {
			id := item.CVE
			if id == "" {
				id = item.AdvisoryID
			}
			severity := item.Severity
			if severity == "" {
				severity = "unknown"
			}
			evidence := DependencyEvidence{Package: Safe(name), Advisories: safeValues(item.CVE, item.AdvisoryID), DetectedVersions: safeValues(versions[name]...)}
			findings = append(findings, dependencyFinding("composer", Safe(id), severity, "composer.lock", evidence))
		}
	}
	var abandoned map[string]json.RawMessage
	if len(report.Abandoned) > 0 && !decodeComposerMap(report.Abandoned, &abandoned) {
		return nil, fmt.Errorf("invalid abandoned packages")
	}
	for name := range abandoned {
		findings = append(findings, Finding{Tool: "composer", Rule: "abandoned-package", Severity: "medium", Path: "composer.lock", Message: "Unmaintained package: " + Safe(name)})
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Rule == findings[j].Rule {
			return findings[i].Message < findings[j].Message
		}
		return findings[i].Rule < findings[j].Rule
	})
	return findings, nil
}

func dependencyFinding(tool, rule, severity, path string, evidence DependencyEvidence) Finding {
	kind := "review-lead"
	message := "Dependency flagged for review: " + evidence.Package
	if len(evidence.Advisories) > 0 {
		kind = advisoryMatch
		message = "Vulnerable package: " + evidence.Package
	}
	if !RecognizedSeverity(severity) {
		severity = "unknown"
	}
	return Finding{Tool: tool, Rule: rule, Severity: Safe(severity), Path: path, Message: message, Kind: kind, Evidence: &evidence}
}
