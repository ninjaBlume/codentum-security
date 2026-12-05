package testevidence

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

type junitElement struct {
	kind    string
	test    Case
	outcome string
}

func readJUnit(input io.Reader, status map[Case]string) error {
	decoder := xml.NewDecoder(input)
	var stack []junitElement
	var seenRoot bool
	invalid := errors.New("invalid or unsupported JUnit XML")
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if seenRoot && len(stack) == 0 {
				return nil
			}
			return invalid
		}
		if err != nil {
			return invalid
		}
		switch t := token.(type) {
		case xml.StartElement:
			if len(stack) >= 64 {
				return invalid
			}
			name := ""
			if t.Name.Space == "" {
				name = t.Name.Local
			}
			var element junitElement
			if len(stack) == 0 {
				if seenRoot || (name != "testsuite" && name != "testsuites") {
					return invalid
				}
				seenRoot = true
				element.kind = name
			} else {
				parent := &stack[len(stack)-1]
				switch {
				case parent.kind == "testcase":
					updateJUnitOutcome(parent, name)
				case name == "testcase" && parent.kind == "testsuite":
					element, err = junitCase(t.Attr)
					if err != nil {
						return invalid
					}
				case name == "testsuite" && (parent.kind == "testsuites" || parent.kind == "testsuite"):
					element.kind = name
				}
			}
			stack = append(stack, element)
		case xml.EndElement:
			element := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if element.kind == "testcase" {
				record(status, element.test, element.outcome)
			}
		case xml.CharData:
			if len(stack) == 0 && strings.TrimSpace(string(t)) != "" {
				return invalid
			}
		case xml.Directive:
			return invalid
		}
	}
}

func junitCase(attrs []xml.Attr) (junitElement, error) {
	element := junitElement{kind: "testcase", outcome: "passed"}
	seen := make(map[xml.Name]bool, len(attrs))
	for _, attr := range attrs {
		if seen[attr.Name] {
			return junitElement{}, errors.New("duplicate XML attribute")
		}
		seen[attr.Name] = true
		if attr.Name.Space != "" {
			continue
		}
		switch attr.Name.Local {
		case "classname":
			element.test.Group = attr.Value
		case "name":
			element.test.Name = attr.Value
		case "status", "result":
			switch strings.ToLower(attr.Value) {
			case "", "run", "completed", "pass", "passed", "success":
			case "skip", "skipped", "notrun", "disabled", "suppressed":
				updateJUnitOutcome(&element, "skipped")
			case "fail", "failed", "failure":
				updateJUnitOutcome(&element, "failure")
			case "error":
				updateJUnitOutcome(&element, "error")
			default:
				updateJUnitOutcome(&element, "")
			}
		}
	}
	return element, nil
}

func updateJUnitOutcome(element *junitElement, name string) {
	switch name {
	case "error":
		element.outcome = "error"
	case "failure", "rerunFailure", "flakyFailure", "rerunError", "flakyError":
		if element.outcome != "error" {
			element.outcome = "failed"
		}
	case "skipped":
		if element.outcome == "passed" || element.outcome == "unverified" {
			element.outcome = "skipped"
		}
	case "system-out", "system-err", "properties":
	default:
		if element.outcome == "passed" {
			element.outcome = "unverified"
		}
	}
}
