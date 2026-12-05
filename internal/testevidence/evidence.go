package testevidence

import (
	"errors"
	"io"
	"regexp"
	"strings"
)

type Case struct {
	Group string `json:"group"`
	Name  string `json:"name"`
}

func (c Case) String() string { return c.Group + "::" + c.Name }

type Result struct {
	Case
	Status string `json:"status"`
}

type Report struct {
	Passed bool     `json:"passed"`
	Tests  []Result `json:"tests"`
}

var label = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.$/ -]{0,199}$`)

func parseRequired(required []string) ([]Case, error) {
	if len(required) == 0 {
		return nil, errors.New("at least one --expect GROUP::TEST is required")
	}
	cases := make([]Case, 0, len(required))
	seen := make(map[Case]bool)
	for _, id := range required {
		group, name, ok := strings.Cut(id, "::")
		if !ok || !label.MatchString(group) || !label.MatchString(name) {
			return nil, errors.New("invalid --expect identifier; use GROUP::TEST with plain test labels")
		}
		c := Case{Group: group, Name: name}
		if seen[c] {
			return nil, errors.New("duplicate --expect identifier")
		}
		seen[c] = true
		cases = append(cases, c)
	}
	return cases, nil
}

func Verify(input io.Reader, format string, required []string) (Report, error) {
	cases, err := parseRequired(required)
	if err != nil {
		return Report{}, err
	}
	status := make(map[Case]string, len(cases))
	for _, c := range cases {
		status[c] = "missing"
	}
	switch format {
	case "junit":
		err = readJUnit(input, status)
	case "go-json":
		err = readGoEvents(input, status)
	default:
		return Report{}, errors.New("input format must be junit or go-json")
	}
	if err != nil {
		return Report{}, err
	}
	report := Report{Passed: true, Tests: make([]Result, 0, len(cases))}
	for _, c := range cases {
		result := Result{Case: c, Status: status[c]}
		report.Passed = report.Passed && result.Status == "passed"
		report.Tests = append(report.Tests, result)
	}
	return report, nil
}

func record(status map[Case]string, c Case, value string) {
	previous, expected := status[c]
	if !expected {
		return
	}
	if previous != "missing" {
		value = "ambiguous"
	}
	status[c] = value
}
