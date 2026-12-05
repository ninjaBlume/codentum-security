package testevidence

import (
	"strings"
	"testing"
)

func TestJUnitCaseOutcomes(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`<testcase classname="Auth" name="Deny"/>`, "passed"},
		{`<testcase classname="Auth" name="Deny"><failure message="private"/></testcase>`, "failed"},
		{`<testcase classname="Auth" name="Deny"><error/></testcase>`, "error"},
		{`<testcase classname="Auth" name="Deny"><skipped/></testcase>`, "skipped"},
		{`<testcase classname="Auth" name="Deny" status="notrun"/>`, "skipped"},
		{`<testcase classname="Auth" name="Deny" result="suppressed"/>`, "skipped"},
		{`<testcase classname="Auth" name="Deny"><flakyFailure/></testcase>`, "failed"},
		{`<testcase classname="Auth" name="Deny" result="unknown"/>`, "unverified"},
		{`<testcase classname="Auth" name="Deny"><unknown/></testcase>`, "unverified"},
		{`<testcase classname="Auth" name="Deny"/><testcase classname="Auth" name="Deny"/>`, "ambiguous"},
		{`<testcase classname="Different" name="Deny"/>`, "missing"},
		{`<system-out><testsuite><testcase classname="Auth" name="Deny"/></testsuite></system-out>`, "missing"},
	} {
		t.Run(tc.body, func(t *testing.T) {
			input := `<?xml version="1.0"?><testsuites><testsuite>` + tc.body + `</testsuite></testsuites>`
			report, err := Verify(strings.NewReader(input), "junit", []string{"Auth::Deny"})
			if err != nil || len(report.Tests) != 1 || report.Tests[0].Status != tc.want || report.Passed != (tc.want == "passed") {
				t.Fatalf("report = %+v, err = %v, want %s", report, err, tc.want)
			}
		})
	}
}

func TestInvalidJUnitDoesNotPass(t *testing.T) {
	for _, input := range []string{
		"",
		"</testsuite>",
		"<testsuite>",
		"<bogus/>",
		"<testsuite/><testsuite/>",
		"unexpected<testsuite/>",
		"<!DOCTYPE testsuite><testsuite/>",
		`<testsuite><testcase classname="Auth" classname="Auth" name="Deny"/></testsuite>`,
		strings.Repeat("<testsuite>", 65) + strings.Repeat("</testsuite>", 65),
	} {
		if report, err := Verify(strings.NewReader(input), "junit", []string{"Auth::Deny"}); err == nil || report.Passed {
			t.Errorf("malformed input produced %+v, err = %v: %q", report, err, input)
		}
	}
}

func TestGoEventOutcomes(t *testing.T) {
	const start = `{"Action":"start","Package":"app/auth"}`
	const run = `{"Action":"run","Package":"app/auth","Test":"TestDeny"}`
	const pass = `{"Action":"pass","Package":"app/auth","Test":"TestDeny"}`
	const skip = `{"Action":"skip","Package":"app/auth","Test":"TestDeny"}`
	const fail = `{"Action":"fail","Package":"app/auth","Test":"TestDeny"}`
	const log = `{"Action":"output","Package":"app/auth","Test":"TestDeny","Output":"private data"}`
	const done = `{"Action":"pass","Package":"app/auth"}`
	const broken = `{"Action":"fail","Package":"app/auth"}`
	for _, tc := range []struct {
		want   string
		events []string
	}{
		{"passed", []string{start, run, log, pass, done}},
		{"missing", []string{start, log, done}},
		{"skipped", []string{start, run, skip, done}},
		{"failed", []string{start, run, fail, broken}},
		{"unverified", []string{start, run, pass, broken}},
		{"unverified", []string{start, pass, done}},
		{"unverified", []string{start, run, pass}},
		{"unverified", []string{start, run, broken}},
		{"ambiguous", []string{start, run, pass, run, pass, done}},
		{"ambiguous", []string{start, run, pass, pass, done}},
	} {
		report, err := Verify(strings.NewReader(strings.Join(tc.events, "\n")), "go-json", []string{"app/auth::TestDeny"})
		if err != nil || len(report.Tests) != 1 || report.Tests[0].Status != tc.want || report.Passed != (tc.want == "passed") {
			t.Errorf("events = %v, report = %+v, err = %v, want %s", tc.events, report, err, tc.want)
		}
	}
}

func TestInvalidInputAndRequiredLabels(t *testing.T) {
	for _, required := range [][]string{nil, {"Auth"}, {"Auth::A|B"}, {"Auth::T", "Auth::T"}} {
		if report, err := Verify(strings.NewReader("<testsuite/>"), "junit", required); err == nil || report.Passed {
			t.Errorf("invalid required set produced %+v, err = %v: %q", report, err, required)
		}
	}
	for _, input := range []string{`{"Action":"output","Output":"PRIVATE_TRUNCATED`, `{"Unexpected":"PRIVATE_UNKNOWN"}`} {
		report, err := Verify(strings.NewReader(input), "go-json", []string{"Auth::Deny"})
		if err == nil || report.Passed || strings.Contains(err.Error(), "PRIVATE_") {
			t.Errorf("invalid Go input produced %+v, err = %v", report, err)
		}
	}
}
