package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPIInheritsSecurityAndReviewsOverrides(t *testing.T) {
	root := t.TempDir()
	data := `{
	  "openapi": "3.1.0",
	  "security": [{"token": []}],
	  "components": {"securitySchemes": {"token": {"type": "http", "scheme": "bearer"}}},
	  "paths": {
	    "/private/{id}": {"get": {}},
	    "/health": {"get": {"security": []}},
	    "/optional": {"get": {"security": [{}, {"token": []}]}},
	    "/typo": {"post": {"security": [{"unknown": []}]}},
	    "/unresolved": {"$ref": "file:///unavailable/path.json"}
	  }
	}`
	if err := os.WriteFile(filepath.Join(root, "openapi.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Audit(Options{Root: root, Tool: openAPICheck})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Checks) != 1 || report.Checks[0].Status != "partial" || len(report.Findings) != 3 {
		t.Fatalf("unexpected report: %+v", report)
	}
	want := []string{"GET /health", "GET /optional", "POST /typo"}
	for i, finding := range report.Findings {
		if !strings.HasPrefix(finding.Message, want[i]) || finding.Path != "openapi.json" {
			t.Fatalf("unexpected finding: %+v", finding)
		}
	}
}

func TestOpenAPIReportsUnsupportedAndUnrecognizedContracts(t *testing.T) {
	root := t.TempDir()
	if findings, check := reviewOpenAPI(root); check.Status != "skipped" || len(findings) != 0 {
		t.Fatalf("unexpected empty tree result: %+v %v", check, findings)
	}
	if err := os.WriteFile(filepath.Join(root, "openapi.yml"), []byte("openapi: 3.2.0"), 0600); err != nil {
		t.Fatal(err)
	}
	if findings, check := reviewOpenAPI(root); check.Status != "partial" || len(findings) != 0 {
		t.Fatalf("unsupported contract was not reported: %+v %v", check, findings)
	}

	token := "ghp_" + strings.Repeat("x", 36)
	source := []byte(`{"openapi":"3.0.3","paths":{"/` + token + `":{"get":{}}}}`)
	findings, count, valid, partial := analyzeOpenAPI(source, "openapi.json")
	if count != 1 || !valid || partial || len(findings) != 1 || strings.Contains(findings[0].Message, token) {
		t.Fatalf("unexpected masked finding: %+v", findings)
	}
}

func TestOpenAPIYAMLUsesSameSecuritySemantics(t *testing.T) {
	root := t.TempDir()
	spec := `openapi: 3.1.0
info: {title: Fixture, version: 1.0.0}
security: &private
  - token: []
components:
  securitySchemes:
    token: {type: http, scheme: bearer}
paths:
  /private:
    get:
      security: *private
      responses:
        200: {description: Ready}
  /health:
    get:
      security: []
      responses:
        200: {description: Ready}
  /optional:
    get:
      security:
        - {}
        - token: []
`
	if err := os.WriteFile(filepath.Join(root, "openapi.yml"), []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	report, err := Audit(Options{Root: root, Tool: openAPICheck})
	if err != nil {
		t.Fatal(err)
	}
	if report.Checks[0].Status != "completed" || len(report.Findings) != 2 {
		t.Fatalf("unexpected YAML results: %+v", report)
	}
	for _, finding := range report.Findings {
		if finding.Rule != "anonymous-operation" || strings.Contains(finding.Message, "/private") {
			t.Fatalf("incorrect anonymous access lead: %+v", finding)
		}
	}
}

func TestOpenAPIYAMLRejectsAmbiguousOrRecursiveInput(t *testing.T) {
	for name, source := range map[string]string{
		"duplicate":      "paths: {}\npaths: {}\n",
		"multi-document": "paths: {}\n---\npaths: {}\n",
		"alias-cycle":    "paths: &paths {loop: *paths}\n",
		"merge":          "base: &base {key: value}\npaths: {<<: *base}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseYAMLAsJSON([]byte(source)); err == nil {
				t.Fatal("ambiguous YAML was accepted")
			}
		})
	}
}
