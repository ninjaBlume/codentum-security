package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/codentum/codentum-security/internal/engine"
	"github.com/codentum/codentum-security/internal/mcp"
	"github.com/codentum/codentum-security/internal/reports"
	"github.com/codentum/codentum-security/internal/tenantprobe"
)

type config struct {
	Format         string `json:"format"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func main() {
	if e := run(os.Args[1:]); e != nil && !errors.Is(e, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "error:", e)
		os.Exit(1)
	}
}
func usage() {
	fmt.Fprintln(os.Stderr, `codentum-security: read-only application security audits
Commands: init, doctor, audit, scan, tenant-probe, report, compare, verify-tests, install, update, version, mcp
Run codentum-security <command> -h for options.`)
}
func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println("codentum-security", engine.Version, runtime.GOOS, runtime.GOARCH)
		return nil
	case "doctor":
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(engine.Doctor())
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		path := fs.String("output", "codentum-security.json", "new config path")
		if e := parseFlags(fs, args[1:]); e != nil {
			return e
		}
		return writeOutput(*path, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(config{"markdown", 300})
		})
	case "audit", "scan":
		return auditCmd(args[0], args[1:])
	case "tenant-probe":
		return tenantProbeCmd(args[1:])
	case "compare":
		return compareCmd(args[1:])
	case "verify-tests":
		return verifyTestsCmd(args[1:])
	case "report":
		fs := flag.NewFlagSet("report", flag.ContinueOnError)
		input := fs.String("input", "", "previous JSON report")
		format := fs.String("format", "markdown", "markdown, json, sarif or html")
		output := fs.String("output", "", "output path; default stdout")
		if e := parseFlags(fs, args[1:]); e != nil {
			return e
		}
		if *input == "" {
			return errors.New("--input is required")
		}
		r, e := readReport(*input)
		if e != nil {
			return e
		}
		return writeOutput(*output, func(w io.Writer) error { return reports.Write(w, *format, r) })
	case "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		dir := fs.String("dir", "", "existing destination directory on PATH")
		if e := parseFlags(fs, args[1:]); e != nil {
			return e
		}
		if *dir == "" {
			return errors.New("supply --dir with an existing directory on PATH; no tools are downloaded")
		}
		i, e := os.Stat(*dir)
		if e != nil || !i.IsDir() {
			return errors.New("destination must be an existing directory")
		}
		source, e := os.Executable()
		if e != nil {
			return e
		}
		f, e := os.Open(source)
		if e != nil {
			return e
		}
		defer f.Close()
		name := "codentum-security"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		dest := filepath.Join(*dir, name)
		o, e := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
		if e != nil {
			return e
		}
		_, copyErr := io.Copy(o, f)
		closeErr := o.Close()
		if copyErr != nil {
			_ = os.Remove(dest)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(dest)
			return closeErr
		}
		fmt.Println("Installed:", dest)
		return nil
	case "update":
		return errors.New("automatic update is not implemented; rebuild from a reviewed source revision, then replace the binary manually")
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
		root := fs.String("root", ".", "fixed directory exposed for local audit")
		if e := parseFlags(fs, args[1:]); e != nil {
			return e
		}
		p, e := filepath.Abs(*root)
		if e != nil {
			return e
		}
		return mcp.Serve(os.Stdin, os.Stdout, p)
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		return errors.New("unknown command; see codentum-security help")
	}
}
func auditCmd(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	target := fs.String("target", ".", "local directory")
	format := fs.String("format", "", "markdown, json, sarif or html (default markdown)")
	output := fs.String("output", "", "new output file; default stdout")
	failFindings := fs.Bool("fail-on-findings", false, "exit nonzero when findings are reported")
	failAt := fs.String("fail-at", "", "exit nonzero for findings at or above critical, high, medium, low or info")
	failIncomplete := fs.Bool("fail-on-incomplete", false, "exit nonzero when checks are skipped, partial or failed")
	tool := fs.String("tool", "all", "all, api, openapi, ci-config, database, tenant, semgrep, gitleaks, gitleaks-history, trivy, npm, composer or zap")
	network := fs.Bool("network-audits", false, "authorize sending dependency metadata to registries")
	cache := fs.String("trivy-cache", "", "prepopulated Trivy cache directory")
	rules := fs.String("semgrep-rules", "", "reviewed local Semgrep rule file")
	conf := fs.String("config", "", "explicit JSON config path")
	zapURL := fs.String("zap-url", "", "staging target URL")
	zapNetwork := fs.String("zap-network", "", "existing Docker network for staging target")
	authorized := fs.Bool("authorize-zap", false, "authorize baseline requests to this exact URL")
	staging := fs.Bool("confirm-staging", false, "confirm target is non-production staging")
	if e := parseFlags(fs, args); e != nil {
		return e
	}
	if err := validateThreshold(*failAt, *failFindings, "--fail-at", "--fail-on-findings"); err != nil {
		return err
	}
	c := config{Format: "markdown", TimeoutSeconds: 300}
	if *conf != "" {
		b, e := readFile(*conf, 1<<20)
		if e != nil {
			return e
		}
		if e = json.Unmarshal(b, &c); e != nil {
			return e
		}
		if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 3600 {
			return errors.New("timeout_seconds must be 1..3600")
		}
	}
	if *format != "" {
		c.Format = *format
	}
	if c.Format == "" {
		c.Format = "markdown"
	}
	opt := engine.Options{Root: *target, Tool: *tool, NetworkAudits: *network, TrivyCache: *cache, SemgrepRules: *rules, Timeout: time.Duration(c.TimeoutSeconds) * time.Second}
	if *zapURL != "" && (!*authorized || !*staging) {
		return errors.New("ZAP needs --authorize-zap and --confirm-staging")
	}
	if *tool == "zap" && *zapURL == "" {
		return errors.New("--zap-url is required for --tool zap")
	}
	if !reports.Supported(c.Format) {
		return errors.New("unsupported report format")
	}
	if *zapURL == "" && (*authorized || *staging || *zapNetwork != "") {
		return errors.New("ZAP options require --zap-url")
	}
	var r engine.Report
	err := writeOutput(*output, func(w io.Writer) error {
		var scanErr error
		r, scanErr = engine.Audit(opt)
		if scanErr != nil {
			return scanErr
		}
		if *zapURL != "" {
			f, check := engine.Zap(*target, *zapURL, *authorized, *staging, 8*time.Minute, *zapNetwork)
			r.Checks = append(r.Checks, check)
			r.Findings = append(r.Findings, f...)
			r.Limitations = append(r.Limitations, "ZAP makes requests and may follow links or redirects. Network isolation and the staging status of the target are the operator's responsibility.")
			engine.AddGuidance(&r)
		}
		return reports.Write(w, c.Format, r)
	})
	if err != nil {
		return err
	}
	if *failIncomplete {
		for _, check := range r.Checks {
			if check.Status != "completed" {
				return errors.New("audit incomplete: check the report")
			}
		}
	}
	if *failFindings && len(r.Findings) > 0 {
		return errors.New("findings reported: review the report")
	}
	for _, finding := range r.Findings {
		if engine.SeverityAtLeast(finding.Severity, *failAt) {
			return errors.New("findings meet the severity threshold: review the report")
		}
	}
	return nil
}
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return nil
}

func compareCmd(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	before := fs.String("before", "", "JSON audit report before a change")
	after := fs.String("after", "", "JSON audit report after a change")
	format := fs.String("format", "markdown", "markdown or json")
	output := fs.String("output", "", "new report path; default stdout")
	failNew := fs.Bool("fail-on-new", false, "exit nonzero if a comparable check reports additional findings")
	failNewAt := fs.String("fail-on-new-at", "", "exit nonzero for added findings at or above critical, high, medium, low or info")
	failIncomplete := fs.Bool("fail-on-incomplete", false, "exit nonzero if any check could not be compared")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := validateThreshold(*failNewAt, *failNew, "--fail-on-new-at", "--fail-on-new"); err != nil {
		return err
	}
	if *before == "" || *after == "" {
		return errors.New("--before and --after are required")
	}
	past, err := readReport(*before)
	if err != nil {
		return err
	}
	present, err := readReport(*after)
	if err != nil {
		return err
	}
	if past.Checks == nil || present.Checks == nil {
		return errors.New("both inputs must contain audit check coverage")
	}
	comparison := reports.Compare(past, present)
	if err = writeOutput(*output, func(w io.Writer) error {
		return reports.WriteComparison(w, *format, comparison)
	}); err != nil {
		return err
	}
	if *failIncomplete && (comparison.ComparableRuns == 0 || comparison.ComparableRuns < len(comparison.Coverage)) {
		return errors.New("incomplete comparison: review check coverage")
	}
	if *failNew && comparison.AddedCount > 0 {
		return errors.New("additional findings: review the comparison")
	}
	for _, change := range comparison.Changes {
		if change.After > change.Before && engine.SeverityAtLeast(change.Severity, *failNewAt) {
			return errors.New("additional findings meet the severity threshold: review the comparison")
		}
	}
	return nil
}

func validateThreshold(value string, anyFinding bool, thresholdFlag, anyFlag string) error {
	if value == "" {
		return nil
	}
	if anyFinding {
		return fmt.Errorf("use either %s or %s", thresholdFlag, anyFlag)
	}
	if !engine.RecognizedSeverity(value) {
		return fmt.Errorf("%s must be critical, high, medium, low or info", thresholdFlag)
	}
	return nil
}

func readReport(path string) (engine.Report, error) {
	var report engine.Report
	data, err := readFile(path, 64<<20)
	if err != nil {
		return report, err
	}
	if err = json.Unmarshal(data, &report); err != nil {
		return report, errors.New("invalid JSON audit report")
	}
	if report.SchemaVersion != "1" {
		return report, errors.New("expected a Codentum Security JSON audit report (schema 1)")
	}
	return report, nil
}

func readFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("input must be a regular file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, errors.New("input exceeds size limit")
	}
	return data, err
}

func writeOutput(path string, write func(io.Writer) error) error {
	if path == "" {
		return write(os.Stdout)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = write(f)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func tenantProbeCmd(args []string) error {
	fs := flag.NewFlagSet("tenant-probe", flag.ContinueOnError)
	manifest := fs.String("manifest", "", "manifest JSON containing staging origin, test paths and credential variable names")
	authorized := fs.String("authorize-origin", "", "explicitly authorize the exact staging origin")
	staging := fs.Bool("confirm-staging", false, "confirm target is non-production staging")
	format := fs.String("format", "markdown", "markdown or json")
	output := fs.String("output", "", "new report path; default stdout")
	failFindings := fs.Bool("fail-on-findings", false, "exit nonzero when possible cross-tenant access is found")
	failIncomplete := fs.Bool("fail-on-incomplete", false, "exit nonzero for inconclusive cases")
	if e := parseFlags(fs, args); e != nil {
		return e
	}
	if *manifest == "" {
		return errors.New("--manifest is required")
	}
	if *format != "markdown" && *format != "json" {
		return errors.New("format must be markdown or json")
	}
	b, e := readFile(*manifest, 1<<20)
	if e != nil {
		return e
	}
	m, e := tenantprobe.Parse(bytes.NewReader(b))
	if e != nil {
		return e
	}
	var result tenantprobe.Result
	e = writeOutput(*output, func(w io.Writer) error {
		var err error
		result, err = tenantprobe.Run(context.Background(), m, *authorized, *staging)
		if err != nil {
			return err
		}
		return tenantprobe.Write(w, result, *format)
	})
	if e != nil {
		return e
	}
	for _, c := range result.Cases {
		if *failIncomplete && strings.HasPrefix(c.Outcome, "inconclusive") {
			return errors.New("tenant test inconclusive: check the report")
		}
		if *failFindings && c.Outcome == "possible-cross-tenant-access" {
			return errors.New("possible cross-tenant access: review the report")
		}
	}
	return nil
}
