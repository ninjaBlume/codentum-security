// Package engine implements local, non-mutating security checks.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const Version = "0.12.0"

type Finding struct {
	Tool     string              `json:"tool"`
	Rule     string              `json:"rule"`
	Severity string              `json:"severity"`
	Path     string              `json:"path,omitempty"`
	Line     int                 `json:"line,omitempty"`
	Message  string              `json:"message"`
	Kind     string              `json:"kind,omitempty"`
	Evidence *DependencyEvidence `json:"evidence,omitempty"`
}
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type Report struct {
	SchemaVersion string            `json:"schema_version"`
	Version       string            `json:"version"`
	CreatedAt     time.Time         `json:"created_at"`
	Technologies  []string          `json:"technologies"`
	Checks        []Check           `json:"checks"`
	Findings      []Finding         `json:"findings"`
	Limitations   []string          `json:"limitations"`
	Guidance      []Guidance        `json:"guidance"`
	RuleDigests   map[string]string `json:"rule_digests,omitempty"`
}
type Options struct {
	Root          string
	Tool          string
	NetworkAudits bool
	TrivyCache    string
	SemgrepRules  string
	Timeout       time.Duration
}

// Redact common credential shapes even when they appear in an otherwise valid
// filename, package name or rule identifier.
var credentialLike = regexp.MustCompile(`(?i)(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{20,})`)

var safeID = regexp.MustCompile(`^[a-zA-Z0-9_.:/@+\-]{1,160}$`)

func Safe(s string) string {
	if safeID.MatchString(s) && !credentialLike.MatchString(s) {
		return s
	}
	return "redacted"
}
func cleanPath(root, s string) string {
	if s == "" {
		return ""
	}
	if !filepath.IsAbs(s) {
		s = filepath.Join(root, s)
	}
	p, e := filepath.Abs(s)
	if e != nil {
		return "redacted"
	}
	rel, e := filepath.Rel(root, p)
	if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "redacted"
	}
	return Safe(filepath.ToSlash(rel))
}
func Detect(root string) []string {
	found := map[string]bool{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && skipSourceDirectory(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		switch d.Name() {
		case "artisan":
			found["Laravel/PHP"] = true
		case "composer.json":
			found["PHP/Composer"] = true
		case "composer.lock":
			found["Composer lockfile"] = true
		case "package-lock.json":
			found["npm lockfile"] = true
		case "pnpm-lock.yaml":
			found["pnpm lockfile"] = true
		case "yarn.lock":
			found["Yarn lockfile"] = true
		case "Dockerfile", "docker-compose.yml", "compose.yaml":
			found["Docker"] = true
		case "openapi.yaml", "openapi.yml", "openapi.json", "swagger.json", "swagger.yaml", "swagger.yml":
			found["OpenAPI"] = true
		case "package.json":
			found["Node.js"] = true
			if info, err := d.Info(); err == nil && info.Size() < 2_000_000 {
				b, err := os.ReadFile(p)
				if err == nil {
					var j struct{ Dependencies, DevDependencies map[string]json.RawMessage }
					if json.Unmarshal(b, &j) == nil {
						for _, dep := range []struct{ k, v string }{{"react", "React"}, {"express", "Express"}, {"@nestjs/core", "NestJS"}} {
							if _, ok := j.Dependencies[dep.k]; ok {
								found[dep.v] = true
							}
							if _, ok := j.DevDependencies[dep.k]; ok {
								found[dep.v] = true
							}
						}
					}
				}
			}
		}
		return nil
	})
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func exists(root, name string) bool {
	f, e := os.Lstat(filepath.Join(root, name))
	return e == nil && f.Mode().IsRegular()
}
func baseReport(root string) Report {
	return Report{SchemaVersion: "1", Version: Version, CreatedAt: time.Now().UTC(), Technologies: Detect(root), Checks: []Check{}, Findings: []Finding{}, Limitations: []string{"Advisory matches identify affected dependencies. Review leads require confirmation. A report with no findings does not establish security.", "Only root npm and Composer lockfiles are audited. Nested packages and other ecosystems need separate review.", "API, database and tenant checks use limited line-based patterns on PHP and JS/TS; findings require manual verification and cannot prove authorization or safety.", "The default scan performs no DAST. Docker checks depend on installed scanner support and local rules.", "Scanner errors and raw output are suppressed to avoid leaking sensitive data. Paths and identifiers can still be sensitive.", "Coverage depends on installed tools, their versions, configuration, ignores and local vulnerability databases."}}
}
func doctor(names []string) []Check {
	out := []Check{}
	for _, name := range names {
		if _, e := exec.LookPath(name); e != nil {
			out = append(out, Check{name, "missing", "Install separately from the official source."})
		} else {
			out = append(out, Check{name, "available", "Found on PATH; version and provenance not verified."})
		}
	}
	return out
}
func Doctor() []Check {
	return doctor([]string{"semgrep", "gitleaks", "git", "trivy", "npm", "composer", "docker"})
}

const localRules = `rules:
  - id: codentum-js-eval
    languages: [javascript, typescript]
    severity: WARNING
    message: Review dynamic evaluation for untrusted input.
    pattern: eval(...)
  - id: codentum-php-eval
    languages: [php]
    severity: WARNING
    message: Review dynamic evaluation for untrusted input.
    pattern: eval(...)
  - id: codentum-js-request-to-sql
    languages: [javascript, typescript]
    severity: ERROR
    message: Request data reaches a SQL query expression. Check parameter binding.
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: $REQ.body
          - pattern: $REQ.body.$FIELD
          - pattern: $REQ.query.$FIELD
          - pattern: $REQ.params.$FIELD
    pattern-sinks:
      - patterns:
          - pattern: $DB.query($SQL, ...)
          - focus-metavariable: $SQL
  - id: codentum-js-request-to-shell
    languages: [javascript, typescript]
    severity: ERROR
    message: Request data reaches a shell command. Avoid shell execution and validate arguments.
    mode: taint
    pattern-sources:
      - pattern-either:
          - pattern: $REQ.body.$FIELD
          - pattern: $REQ.query.$FIELD
          - pattern: $REQ.params.$FIELD
    pattern-sinks:
      - pattern-either:
          - pattern: exec(...)
          - pattern: $CHILD.exec(...)
          - pattern: execSync(...)
          - pattern: $CHILD.execSync(...)
`

type limitedBuffer struct {
	b        bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	left := w.limit - w.b.Len()
	if left > 0 {
		if left > n {
			left = n
		}
		_, _ = w.b.Write(p[:left])
	}
	if n > left {
		w.overflow = true
	}
	return n, nil
}

// Child processes receive only the platform settings they need. In particular,
// application credentials and environment overrides for tool configuration stay out.
func scannerEnvironment(name, root string) []string {
	names := []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL", "TZ", "TMPDIR", "TMP", "TEMP"}
	if name == "docker" {
		names = append(names, "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
	}
	var trustedPath []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(dir) && outsideRoot(root, dir) {
			trustedPath = append(trustedPath, dir)
		}
	}
	env := []string{"PATH=" + strings.Join(trustedPath, string(os.PathListSeparator))}
	for _, key := range names {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func outsideRoot(root, candidate string) bool {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, resolved)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func command(root string, timeout time.Duration, home string, extra []string, name string, args ...string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, -1, err
	}
	absoluteRoot, err = filepath.EvalSymlinks(absoluteRoot)
	if err != nil {
		return nil, -1, err
	}
	executable, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(executable) || !outsideRoot(absoluteRoot, executable) {
		return nil, -1, fmt.Errorf("tool must be installed outside the audit target")
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir = root
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(scannerEnvironment(name, absoluteRoot), "HOME="+home, "USERPROFILE="+home, "XDG_CACHE_HOME="+home, "SEMGREP_SEND_METRICS=off", "COMPOSER_HOME="+home, "COMPOSER_NO_INTERACTION=1", "npm_config_cache="+home, "npm_config_ignore_scripts=true", "npm_config_userconfig="+filepath.Join(home, "npmrc"), "NO_COLOR=1")
	cmd.Env = append(cmd.Env, extra...)
	var out limitedBuffer
	out.limit = 30 << 20
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	err = cmd.Run()
	if out.overflow {
		return nil, -1, fmt.Errorf("output limit")
	}
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			return out.b.Bytes(), e.ExitCode(), nil
		}
		return nil, -1, err
	}
	return out.b.Bytes(), 0, nil
}
func Audit(o Options) (Report, error) {
	root, e := filepath.Abs(o.Root)
	if e != nil {
		return Report{}, e
	}
	i, e := os.Stat(root)
	if e != nil || !i.IsDir() {
		return Report{}, fmt.Errorf("target must be an existing directory")
	}
	root, e = filepath.EvalSymlinks(root)
	if e != nil {
		return Report{}, e
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	r := baseReport(root)
	home, e := os.MkdirTemp("", "codentum-security-")
	if e != nil {
		return r, e
	}
	defer os.RemoveAll(home)
	if o.Tool != "" && o.Tool != "all" {
		ok := false
		for _, x := range []string{"semgrep", "gitleaks", gitleaksHistory, workflowCheck, "trivy", "npm", "composer", "zap", "api", "openapi", "database", "tenant"} {
			if x == o.Tool {
				ok = true
			}
		}
		if !ok {
			return r, fmt.Errorf("unknown scan tool")
		}
	}
	selected := func(n string) bool { return o.Tool == "" || o.Tool == "all" || o.Tool == n }
	add := func(n, status, detail string) { r.Checks = append(r.Checks, Check{n, status, detail}) }
	run := func(n, executable string, args []string, env []string, valid map[int]bool, parse func([]byte) ([]Finding, error)) {
		if _, e := exec.LookPath(executable); e != nil {
			add(n, "skipped", "Tool is not installed.")
			return
		}
		b, code, e := command(root, o.Timeout, home, env, executable, args...)
		if e != nil || !valid[code] {
			add(n, "failed", "Execution failed or timed out; raw output suppressed.")
			return
		}
		fs, e := parse(b)
		if e != nil || (code != 0 && len(fs) == 0) {
			add(n, "failed", "Scanner output could not be parsed or reports errors.")
			return
		}
		r.Findings = append(r.Findings, fs...)
		add(n, "completed", fmt.Sprintf("%d finding(s).", len(fs)))
	}
	if selected("api") || selected("database") || selected("tenant") {
		f, c := review(root, selected)
		r.Findings = append(r.Findings, f...)
		r.Checks = append(r.Checks, c...)
	}

	if selected(openAPICheck) {
		findings, check := reviewOpenAPI(root)
		r.Findings = append(r.Findings, findings...)
		r.Checks = append(r.Checks, check)
	}

	if selected(workflowCheck) {
		findings, check := reviewWorkflows(root)
		if o.Tool == workflowCheck || check.Status != "skipped" {
			r.Findings = append(r.Findings, findings...)
			r.Checks = append(r.Checks, check)
		}
	}

	if selected("semgrep") {
		data := []byte(localRules)
		if o.SemgrepRules != "" {
			data, e = readBoundedFile(o.SemgrepRules, 8<<20)
			if e != nil {
				return r, fmt.Errorf("Semgrep rules must be a readable local file up to 8 MiB")
			}
		}
		rules := filepath.Join(home, "rules.yml")
		if e = os.WriteFile(rules, data, 0600); e != nil {
			return r, e
		}
		r.RuleDigests = map[string]string{"semgrep": fmt.Sprintf("sha256:%x", sha256.Sum256(data))}

		run("semgrep", "semgrep", []string{"scan", "--config", rules, "--metrics", "off", "--json", "--disable-version-check", "--no-rewrite-rule-ids", "."}, nil, map[int]bool{0: true, 1: true}, func(b []byte) ([]Finding, error) {
			var d struct {
				Results []struct {
					CheckID string `json:"check_id"`
					Path    string `json:"path"`
					Start   struct {
						Line int `json:"line"`
					} `json:"start"`
					Extra struct {
						Severity string `json:"severity"`
					} `json:"extra"`
				} `json:"results"`
				Errors []json.RawMessage `json:"errors"`
			}
			if e := json.Unmarshal(b, &d); e != nil || len(d.Errors) > 0 || d.Results == nil {
				return nil, fmt.Errorf("invalid")
			}
			f := []Finding{}
			for _, x := range d.Results {
				f = append(f, Finding{Tool: "semgrep", Rule: Safe(x.CheckID), Severity: Safe(x.Extra.Severity), Path: cleanPath(root, x.Path), Line: x.Start.Line, Message: "Review this potential source-code issue."})
			}
			return f, nil
		})
	}
	if selected("gitleaks") || o.Tool == gitleaksHistory {
		tool, shallow := "gitleaks", false
		var env []string
		if o.Tool == gitleaksHistory {
			tool, env = gitleaksHistory, localHistoryEnvironment
			var scope Check
			shallow, scope = historyScope(root, home, o.Timeout)
			if scope.Status != "" {
				r.Checks = append(r.Checks, scope)
				return r, nil
			}
			r.Limitations = append(r.Limitations, "Git history scanning covers local commit patches. It does not scan unreachable objects, forks, or data stored outside the checkout.")
		}
		config := filepath.Join(home, "gitleaks.toml")
		if e = os.WriteFile(config, []byte("[extend]\nuseDefault = true\n"), 0600); e != nil {
			return r, e
		}
		run(tool, "gitleaks", gitleaksArgs(tool, config, home), env, map[int]bool{0: true, 1: true}, func(b []byte) ([]Finding, error) {
			return parseGitleaks(b, tool, root)
		})
		if shallow {
			check := &r.Checks[len(r.Checks)-1]
			if check.Status == "completed" {
				check.Status = "partial"
				check.Detail += " Shallow checkout. Earlier commits were unavailable."
			}
		}
	}
	if selected("trivy") {
		cache := o.TrivyCache
		if cache == "" {
			cache = filepath.Join(home, "trivy")
		}
		ignoreFile := filepath.Join(home, "trivyignore")
		if e = os.WriteFile(ignoreFile, nil, 0600); e != nil {
			return r, e
		}
		run("trivy", "trivy", []string{"--config", "", "fs", "--ignorefile", ignoreFile, "--scanners", "vuln,misconfig", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-version-check", "--skip-vex-repo-update", "--offline-scan", "--format", "json", "--quiet", "."}, []string{"TRIVY_CACHE_DIR=" + cache}, map[int]bool{0: true}, func(data []byte) ([]Finding, error) {
			return parseTrivy(root, data)
		})
	}
	if selected("npm") {
		if !o.NetworkAudits || !exists(root, "package.json") || !exists(root, "package-lock.json") {
			add("npm", "skipped", "Requires --network-audits and root package.json + package-lock.json.")
		} else {
			run("npm", "npm", []string{"audit", "--json", "--ignore-scripts", "--no-progress"}, nil, map[int]bool{0: true, 1: true}, func(data []byte) ([]Finding, error) {
				return parseNPM(root, data)
			})
		}
	}
	if selected("composer") {
		if !o.NetworkAudits || !exists(root, "composer.json") || !exists(root, "composer.lock") {
			add("composer", "skipped", "Requires --network-audits and root composer.json + composer.lock.")
		} else {
			run("composer", "composer", []string{"--no-plugins", "--no-scripts", "audit", "--locked", "--format=json"}, nil, map[int]bool{0: true, 1: true, 2: true, 3: true}, func(data []byte) ([]Finding, error) {
				return parseComposer(root, data)
			})
		}
	}
	AddGuidance(&r)
	return r, nil
}

// Composer serializes a map with no entries as an empty JSON array.
func decodeComposerMap[T any](raw json.RawMessage, dest *map[string]T) bool {
	data := bytes.TrimSpace(raw)
	if len(data) == 0 {
		return false
	}
	if data[0] == '{' {
		return json.Unmarshal(data, dest) == nil
	}
	if data[0] != '[' {
		return false
	}
	var empty []json.RawMessage
	return json.Unmarshal(data, &empty) == nil && len(empty) == 0
}
