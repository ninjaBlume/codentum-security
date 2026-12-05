package engine

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// These local syntax heuristics are deliberately leads: they do not perform
// whole-program taint tracking, infer authorization, or verify exploitability.
type reviewRule struct {
	category, id, severity, message string
	pattern                         *regexp.Regexp
}

func rule(category, id, severity, message, pattern string) reviewRule {
	return reviewRule{category, id, severity, message, regexp.MustCompile(pattern)}
}

var reviewRules = []reviewRule{
	rule("api", "unverified-jwt-decode", "medium", "Decoded JWT claims may be unverified; check signature, issuer, audience and expiration before authorization.", `(?i)\b(?:jwt|jsonwebtoken)\s*\.\s*decode\s*\(`),
	rule("api", "express-wildcard-cors", "medium", "Wildcard CORS allows cross-origin reads where other conditions permit; verify intended exposure and credentials policy.", `(?i)(?:access-control-allow-origin[\x22\x27\x60]?\s*[,=:]\s*[\x22\x27\x60]\*|\borigin\s*:\s*[\x22\x27\x60]\*[\x22\x27\x60])`),
	rule("database", "node-sql-interpolation", "high", "SQL passed to a database call appears interpolated or concatenated; verify parameter binding and data provenance.", "(?i)\\b(?:query|execute|raw)\\s*\\(\\s*(?:`[^`]*\\$\\{|[\\x22\\x27][^\\x22\\x27]*[\\x22\\x27]\\s*\\+)"),
	rule("database", "laravel-raw-request", "high", "A raw database expression references request input; check parameter binding and validation.", `(?i)(?:DB::(?:raw|select|statement|unprepared)|->(?:whereRaw|orderByRaw|selectRaw))\s*\(\s*(?:\$request\b|request\s*\()`),
	rule("database", "php-sql-interpolation", "high", "SQL appears interpolated in a database operation; inspect data provenance and use bound parameters.", `(?i)(?:DB::(?:select|statement|unprepared)|->(?:query|exec))\s*\(\s*"[^"]*\$[a-z_]`),
	rule("tenant", "request-tenant-id", "medium", "Tenant identifier comes from request data; verify it is independently bound to the authenticated principal on the server.", `(?i)(?:\$request\s*->\s*(?:input|get|query)\s*\(\s*[\x22\x27]tenant_?id[\x22\x27]|\$request\s*->\s*tenant_?id\b|\breq(?:uest)?\s*\.\s*(?:body|query|params)\s*\.\s*tenant_?id\b)`),
	rule("tenant", "direct-object-lookup", "medium", "Object lookup uses a request-supplied ID; verify tenant scoping and authorization for the returned object.", `(?i)(?:\bfindById\s*\(\s*req(?:uest)?\s*\.\s*params\.|::find(?:OrFail)?\s*\(\s*\$request\s*->)`),
}

const maxReviewFindings = 10_000

func review(root string, selected func(string) bool) ([]Finding, []Check) {
	counts := map[string]int{}
	partial := false
	truncated := false
	filesRead := 0
	findings := []Finding{}
	allowed := map[string]bool{".php": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".mjs": true, ".cjs": true}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			partial = true
			return nil
		}
		if d.IsDir() {
			if path != root && skipSourceDirectory(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !allowed[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			partial = true
			return nil
		}
		if info.Size() > 2<<20 {
			partial = true
			return nil
		}
		f, e := os.Open(path)
		if e != nil {
			partial = true
			return nil
		}
		defer f.Close()
		filesRead++
		scan := bufio.NewScanner(f)
		scan.Buffer(make([]byte, 4096), 1<<20)
		line := 0
		for scan.Scan() {
			line++
			txt := scan.Text()
			trim := strings.TrimSpace(txt)
			if strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "*") {
				continue
			}
			for _, r := range reviewRules {
				if selected(r.category) && r.pattern.MatchString(txt) {
					findings = append(findings, Finding{Tool: "codentum-" + r.category, Rule: r.id, Severity: r.severity, Path: cleanPath(root, path), Line: line, Message: r.message})
					counts[r.category]++
					if len(findings) == maxReviewFindings {
						truncated = true
						return filepath.SkipAll
					}
				}
			}
		}
		if scan.Err() != nil {
			partial = true
		}
		return nil
	})
	checks := []Check{}
	for _, c := range []string{"api", "database", "tenant"} {
		if selected(c) {
			status := "completed"
			detail := fmt.Sprintf("%d heuristic lead(s) in %d PHP/JS/TS file(s); manual verification required.", counts[c], filesRead)
			if filesRead == 0 && !partial {
				status = "skipped"
				detail = "No supported PHP or JS/TS source files found."
			}
			if partial {
				status = "partial"
				detail += " Some files could not be read or exceeded limits."
			}
			if truncated {
				status = "partial"
				detail += " Stopped at the built-in findings limit."
			}
			checks = append(checks, Check{"codentum-" + c, status, detail})
		}
	}
	return findings, checks
}

func skipSourceDirectory(name string) bool {
	switch name {
	case "node_modules", "vendor", "dist", "build":
		return true
	default:
		return strings.HasPrefix(name, ".")
	}
}
