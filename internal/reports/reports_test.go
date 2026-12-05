package reports

import (
	"bytes"
	"encoding/json"
	"github.com/codentum/codentum-security/internal/engine"
	"strings"
	"testing"
)

func TestFormats(t *testing.T) {
	r := engine.Report{SchemaVersion: "1", Version: "x", Findings: []engine.Finding{{Tool: "semgrep", Rule: "x", Severity: "high", Path: "src/a.js", Line: 8, Message: "check"}}}
	for _, format := range []string{"json", "markdown", "html", "sarif"} {
		var b bytes.Buffer
		if e := Write(&b, format, r); e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(b.String(), "semgrep") {
			t.Fatal(format)
		}
		if format == "json" || format == "sarif" {
			var j any
			if e := json.Unmarshal(b.Bytes(), &j); e != nil {
				t.Fatal(e)
			}
		}
	}
	var b bytes.Buffer
	r.Findings[0].Message = "<script>alert(1)</script>"
	_ = Write(&b, "html", r)
	if strings.Contains(b.String(), "<script>") {
		t.Fatal("HTML not escaped")
	}
}

func TestGuidanceRendered(t *testing.T) {
	r := engine.Report{Guidance: []engine.Guidance{{Rule: "example", Severity: "high", Action: "parameterize", Verify: "run test"}}}
	for _, format := range []string{"json", "markdown", "html", "sarif"} {
		var b bytes.Buffer
		if e := Write(&b, format, r); e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(b.String(), "parameterize") || !strings.Contains(b.String(), "run test") {
			t.Fatalf("missing guidance in %s", format)
		}
	}
}

func TestReportRenderingRestrictsUntrustedMarkupAndLocations(t *testing.T) {
	report := engine.Report{Version: "test", Findings: []engine.Finding{
		{Tool: "source", Rule: "rule", Path: "../outside", Message: "<img>\n# [unsafe](target)"},
		{Tool: "source", Rule: "rule", Path: "src/main.go", Line: 4, Message: "finding"},
	}}
	var b bytes.Buffer
	if err := Write(&b, "markdown", report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<img>") || strings.Contains(b.String(), "\n# [unsafe]") || strings.Contains(b.String(), "[unsafe](") {
		t.Fatalf("unexpected markup: %s", &b)
	}
	b.Reset()
	if err := Write(&b, "sarif", report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "../outside") || strings.Count(b.String(), `"ruleIndex": 0`) != 2 || !strings.Contains(b.String(), "src/main.go") {
		t.Fatalf("unexpected SARIF: %s", &b)
	}
}

func TestFormatsExposeDependencyEvidence(t *testing.T) {
	r := engine.Report{Findings: []engine.Finding{
		{Tool: "trivy", Rule: "CVE-2000-0000", Kind: "advisory-match", Message: "Dependency was matched", Evidence: &engine.DependencyEvidence{
			Package: "fixture", DetectedVersions: []string{"1.2.3"}, FixedVersions: []string{"1.2.4"}, Advisories: []string{"CVE-2000-0000"},
		}},
		{Tool: "semgrep", Rule: "review", Message: "Review this code"},
	}}
	for _, format := range []string{"json", "markdown", "html", "sarif"} {
		var b bytes.Buffer
		if err := Write(&b, format, r); err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"CVE-2000-0000", "1.2.3", "1.2.4"} {
			if !strings.Contains(b.String(), expected) {
				t.Errorf("%s omitted %s", format, expected)
			}
		}
		if format != "json" && (!strings.Contains(b.String(), "Advisory match") || !strings.Contains(b.String(), "Review lead")) {
			t.Errorf("%s omitted finding types", format)
		}
	}
}
