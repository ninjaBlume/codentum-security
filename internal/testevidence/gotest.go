package testevidence

import (
	"encoding/json"
	"errors"
	"io"
)

type goEvent struct {
	Action  string
	Package string
	Test    string
}

type goRun struct {
	started  bool
	finished bool
	passed   bool
}

func readGoEvents(input io.Reader, status map[Case]string) error {
	decoder := json.NewDecoder(input)
	runs := make(map[Case]bool, len(status))
	packages := make(map[string]goRun)
	for test := range status {
		packages[test.Group] = goRun{}
	}
	for {
		var event goEvent
		err := decoder.Decode(&event)
		if err == io.EOF {
			break
		}
		if err != nil || event.Action == "" {
			return errors.New("invalid Go test event stream")
		}
		pkg, expected := packages[event.Package]
		if !expected {
			continue
		}
		if event.Test == "" {
			switch event.Action {
			case "start":
				if pkg.started || pkg.finished {
					return errors.New("repeated Go test package execution")
				}
				pkg.started = true
			case "pass", "fail", "skip":
				if pkg.finished {
					return errors.New("repeated Go test package result")
				}
				pkg.finished = true
				pkg.passed = event.Action == "pass"
			}
			packages[event.Package] = pkg
			continue
		}
		test := Case{Group: event.Package, Name: event.Test}
		if _, expected := status[test]; !expected {
			continue
		}
		if pkg.finished {
			return errors.New("unexpected Go test event after package completion")
		}
		switch event.Action {
		case "run":
			if runs[test] || status[test] != "missing" {
				status[test] = "ambiguous"
			}
			runs[test] = true
		case "pass", "fail", "skip":
			outcome := "skipped"
			if event.Action == "pass" {
				outcome = "passed"
			}
			if event.Action == "fail" {
				outcome = "failed"
			}
			if !runs[test] || !pkg.started {
				outcome = "unverified"
			}
			record(status, test, outcome)
		}
	}
	for test, result := range status {
		if (runs[test] && result == "missing") || (result == "passed" && !packages[test.Group].passed) {
			status[test] = "unverified"
		}
	}
	return nil
}
