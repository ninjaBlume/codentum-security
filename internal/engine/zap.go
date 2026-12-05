package engine

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var stageHost = regexp.MustCompile(`(^|[.\-_])(staging|stage|test|dev)([.\-_]|$)`)
var zapAlerts = regexp.MustCompile(`(?m)^(?:WARN|FAIL)(?:-NEW|-INPROG)?:[^\r\n]*?\[([0-9]+)\]`)

// Both legacy and Automation Framework baseline output end with these counters.
var zapSummary = regexp.MustCompile(`(?m)^FAIL-NEW: [0-9]+[\t ]+FAIL-INPROG: [0-9]+[\t ]+WARN-NEW: [0-9]+[\t ]+WARN-INPROG: [0-9]+`)
var dockerNetwork = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func Zap(root, target string, authorized, staging bool, timeout time.Duration, network string) ([]Finding, Check) {
	fail := func(s string) ([]Finding, Check) { return nil, Check{"zap", "skipped", s} }
	if !authorized || !staging {
		return fail("Exact target authorization and staging confirmation required.")
	}
	if network != "" && (!dockerNetwork.MatchString(network) || network == "host" || network == "none") {
		return fail("Invalid Docker network name; host and none are not supported.")
	}
	u, e := url.Parse(target)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fail("Invalid URL or URL contains credentials, query or fragment.")
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" && !stageHost.MatchString(host) {
		return fail("Host does not use a staging-like name; naming does not establish safety.")
	}
	if _, e = exec.LookPath("docker"); e != nil {
		return fail("Docker is not installed.")
	}
	if timeout <= 0 {
		timeout = 8 * time.Minute
	}
	home, e := os.MkdirTemp("", "codentum-zap-")
	if e != nil {
		return nil, Check{"zap", "failed", "Cannot create temporary directory."}
	}
	defer os.RemoveAll(home)
	args := []string{"run", "--rm", "--pull=never", "--cap-drop=ALL", "--security-opt=no-new-privileges"}
	if network != "" {
		args = append(args, "--network", network)
	}
	args = append(args, "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", target, "-m", "1", "-T", "5", "-s")
	b, code, e := command(root, timeout, home, nil, "docker", args...)
	if e != nil || (code != 0 && code != 1 && code != 2) {
		return nil, Check{"zap", "failed", "ZAP failed or timed out; check Docker and the preinstalled image."}
	}
	if !zapSummary.Match(b) {
		return nil, Check{"zap", "failed", "ZAP did not return a recognizable baseline summary. Coverage is incomplete."}
	}
	matches := zapAlerts.FindAllSubmatch(b, -1)
	seen := map[string]bool{}
	f := []Finding{}
	for _, m := range matches {
		id := string(m[1])
		if !seen[id] {
			seen[id] = true
			f = append(f, Finding{Tool: "zap", Rule: id, Severity: "unknown", Message: "Passive alert; review details privately in ZAP."})
		}
	}
	if code != 0 && len(f) == 0 {
		return nil, Check{"zap", "failed", "ZAP reported warnings or failures but no alert IDs could be parsed; coverage incomplete."}
	}
	return f, Check{"zap", "completed", fmt.Sprintf("Baseline exit %d; %d unique alert IDs extracted. Review staging coverage before drawing conclusions.", code, len(f))}
}
