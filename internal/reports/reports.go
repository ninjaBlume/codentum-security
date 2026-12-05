package reports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"path"
	"strings"

	"github.com/codentum/codentum-security/internal/engine"
)

func Supported(format string) bool {
	switch format {
	case "json", "markdown", "md", "html", "sarif":
		return true
	default:
		return false
	}
}

func Write(w io.Writer, format string, r engine.Report) error {
	switch format {
	case "json":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	case "markdown", "md":
		return markdown(w, r)
	case "html":
		return html(w, r)
	case "sarif":
		return sarif(w, r)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

var markdownSyntax = strings.NewReplacer(
	"\r", " ", "\n", " ", "&", "&amp;", "<", "&lt;", ">", "&gt;",
	"\\", "\\\\", "[", "\\[", "]", "\\]", "`", "\\`", "*", "\\*", "_", "\\_",
)

func plainMarkdown(s string) string { return markdownSyntax.Replace(s) }

func findingLabel(f engine.Finding) string {
	if f.Kind == "advisory-match" {
		return "Advisory match"
	}
	return "Review lead"
}

func evidenceText(evidence *engine.DependencyEvidence) []string {
	if evidence == nil {
		return nil
	}
	var lines []string
	if len(evidence.Advisories) > 0 {
		lines = append(lines, "Advisories: "+strings.Join(evidence.Advisories, ", "))
	}
	if len(evidence.DetectedVersions) > 0 {
		lines = append(lines, "Detected version: "+strings.Join(evidence.DetectedVersions, ", "))
	}
	if len(evidence.FixedVersions) > 0 {
		lines = append(lines, "Fixed version reported by scanner: "+strings.Join(evidence.FixedVersions, ", "))
	}
	if evidence.SuggestedVersion != "" {
		lines = append(lines, "Suggested upgrade: "+evidence.SuggestedVersion)
	}
	return lines
}

func markdown(w io.Writer, r engine.Report) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Codentum Security report\n\n- Created: %s\n- Technologies: %s\n\n## Checks\n\n", r.CreatedAt.Format("2006-01-02 15:04 UTC"), plainMarkdown(strings.Join(r.Technologies, ", ")))
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "- **%s: %s** — %s\n", plainMarkdown(c.Name), plainMarkdown(c.Status), plainMarkdown(c.Detail))
	}
	b.WriteString("\n## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings reported. Review skipped, partial and failed checks before drawing conclusions.\n")
	}
	for _, f := range r.Findings {
		location := f.Path
		if location != "" && f.Line > 0 {
			location = fmt.Sprintf("%s:%d", f.Path, f.Line)
		}
		if location != "" {
			location = ", " + plainMarkdown(location)
		}
		fmt.Fprintf(&b, "- **%s / %s** (%s, %s)%s — %s\n", plainMarkdown(f.Tool), plainMarkdown(f.Rule), findingLabel(f), plainMarkdown(f.Severity), location, plainMarkdown(f.Message))
		for _, evidence := range evidenceText(f.Evidence) {
			fmt.Fprintf(&b, "  - %s\n", plainMarkdown(evidence))
		}
	}
	b.WriteString("\n## Remediation guidance (review before applying)\n\n")
	for _, g := range r.Guidance {
		fmt.Fprintf(&b, "- **%s** (%s): %s\n  - Verify: %s\n", plainMarkdown(g.Rule), plainMarkdown(g.Severity), plainMarkdown(g.Action), plainMarkdown(g.Verify))
	}
	b.WriteString("\n## Limitations\n\n")
	for _, l := range r.Limitations {
		fmt.Fprintf(&b, "- %s\n", plainMarkdown(l))
	}
	_, e := w.Write(b.Bytes())
	return e
}

const htmlTemplate = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Codentum Security report</title><style>body{font:16px system-ui;max-width:70rem;margin:3rem auto;padding:0 1rem;line-height:1.5}table{border-collapse:collapse;width:100%}td,th{padding:.6rem;border-bottom:1px solid #ccc;text-align:left}code{overflow-wrap:anywhere}</style></head><body><h1>Codentum Security report</h1><p>Created: {{.CreatedAt}} · Technologies: {{range .Technologies}}{{.}} {{end}}</p><h2>Checks</h2><ul>{{range .Checks}}<li><strong>{{.Name}}: {{.Status}}</strong> — {{.Detail}}</li>{{end}}</ul><h2>Findings</h2>{{if .Findings}}<table><tr><th>Tool / rule</th><th>Type</th><th>Severity</th><th>Location</th><th>Details</th></tr>{{range .Findings}}<tr><td>{{.Tool}} / {{.Rule}}</td><td>{{findingLabel .}}</td><td>{{.Severity}}</td><td><code>{{.Path}}{{if gt .Line 0}}:{{.Line}}{{end}}</code></td><td>{{.Message}}{{with evidenceText .Evidence}}<ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}</td></tr>{{end}}</table>{{else}}<p>No findings reported. Review skipped, partial and failed checks before drawing conclusions.</p>{{end}}<h2>Remediation guidance</h2><ul>{{range .Guidance}}<li><strong>{{.Rule}}</strong>: {{.Action}} Verify: {{.Verify}}</li>{{end}}</ul><h2>Limitations</h2><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul></body></html>`

func html(w io.Writer, r engine.Report) error {
	t, e := template.New("report").Funcs(template.FuncMap{"findingLabel": findingLabel, "evidenceText": evidenceText}).Parse(htmlTemplate)
	if e != nil {
		return e
	}
	return t.Execute(w, r)
}
func sarif(w io.Writer, r engine.Report) error {
	results := []any{}
	rules := []map[string]string{}
	ruleIndexes := map[string]int{}
	for _, f := range r.Findings {
		level := "warning"
		switch strings.ToLower(f.Severity) {
		case "critical", "high", "error":
			level = "error"
		case "low", "info", "note":
			level = "note"
		}
		ruleID := f.Tool + "/" + f.Rule
		index, exists := ruleIndexes[ruleID]
		if !exists {
			index = len(rules)
			ruleIndexes[ruleID] = index
			rules = append(rules, map[string]string{"id": ruleID})
		}
		message := findingLabel(f) + ": " + f.Message
		if evidence := evidenceText(f.Evidence); len(evidence) > 0 {
			message += "\n" + strings.Join(evidence, "\n")
		}
		item := map[string]any{"ruleId": ruleID, "ruleIndex": index, "level": level, "message": map[string]string{"text": message}}
		clean := path.Clean(f.Path)
		if f.Path != "" && f.Path != "redacted" && clean == f.Path && !path.IsAbs(clean) && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../") && !strings.ContainsAny(clean, ":\\") {
			u := url.URL{Path: f.Path}
			location := map[string]any{"artifactLocation": map[string]string{"uri": u.EscapedPath()}}
			if f.Line > 0 {
				location["region"] = map[string]int{"startLine": f.Line}
			}
			item["locations"] = []any{map[string]any{"physicalLocation": location}}
		}
		results = append(results, item)
	}
	obj := map[string]any{"version": "2.1.0", "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "Codentum Security", "version": r.Version, "rules": rules}}, "results": results, "properties": map[string]any{"checks": r.Checks, "limitations": r.Limitations, "guidance": r.Guidance}}}}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(obj)
}
