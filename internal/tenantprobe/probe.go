// Package tenantprobe performs explicitly authorized, read-only HTTP access comparisons.
package tenantprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Manifest contains no credentials. Paths and identifiers should not contain secrets.
type Manifest struct {
	Origin        string `json:"origin"`
	OwnerTokenEnv string `json:"owner_token_env"`
	OtherTokenEnv string `json:"other_token_env"`
	Cases         []Case `json:"cases"`
}
type Case struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}
type CaseResult struct {
	ID              string `json:"id"`
	OwnerStatus     int    `json:"owner_status,omitempty"`
	AnonymousStatus int    `json:"anonymous_status,omitempty"`
	OtherStatus     int    `json:"other_status,omitempty"`
	Outcome         string `json:"outcome"`
}
type Result struct {
	Cases       []CaseResult `json:"cases"`
	Limitations []string     `json:"limitations"`
}

var stageName = regexp.MustCompile(`(?i)(^|[.\-_])(staging|stage|test|dev)([.\-_]|$)`)
var envName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)
var caseName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func Parse(r io.Reader) (Manifest, error) {
	var m Manifest
	b, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return m, errors.New("manifest unreadable or exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(&m); e != nil {
		return m, errors.New("invalid manifest JSON")
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return m, errors.New("manifest must contain one JSON object")
	}
	return m, nil
}
func validate(m Manifest, authorized string, confirmed bool) (*url.URL, error) {
	if !confirmed || authorized == "" || authorized != m.Origin {
		return nil, errors.New("explicit authorization of the exact origin and staging confirmation required")
	}
	u, e := url.Parse(m.Origin)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("origin must be an HTTP(S) origin without credentials, path, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if !loopback && !stageName.MatchString(host) {
		return nil, errors.New("origin must be loopback or have a staging-like hostname")
	}
	if !loopback && u.Scheme != "https" {
		return nil, errors.New("non-loopback targets require HTTPS for bearer credentials")
	}
	if !envName.MatchString(m.OwnerTokenEnv) || !envName.MatchString(m.OtherTokenEnv) || m.OwnerTokenEnv == m.OtherTokenEnv {
		return nil, errors.New("provide two different token environment variable names")
	}
	if len(m.Cases) == 0 || len(m.Cases) > 50 {
		return nil, errors.New("provide between 1 and 50 explicitly scoped cases")
	}
	seen := map[string]bool{}
	for _, c := range m.Cases {
		if !caseName.MatchString(c.ID) || seen[c.ID] {
			return nil, errors.New("case IDs must be unique and contain only letters, digits, underscore or hyphen")
		}
		seen[c.ID] = true
		if !strings.HasPrefix(c.Path, "/") || strings.HasPrefix(c.Path, "//") || strings.ContainsAny(c.Path, "?#\\\r\n") || strings.Contains(c.Path, "%") {
			return nil, errors.New("case path must be an absolute path without query, encoding, fragment or backslash")
		}
	}
	return u, nil
}

// Run sends at most three GET requests per case, does not follow redirects or use
// environment proxies, and does not retain or report response bodies or tokens.
func Run(ctx context.Context, m Manifest, authorized string, confirmed bool) (Result, error) {
	r := Result{Cases: []CaseResult{}, Limitations: []string{"A cross-tenant 2xx response is a possible authorization issue, not proof: inspect the endpoint and business rules.", "A denied result covers only the exact method, resource, two identities and responses tested; it does not establish tenant isolation.", "GET endpoints may have side effects. The operator must confirm staging, safe endpoints, test accounts, network boundaries and target identity.", "Only HTTP status codes are compared; response bodies, redirects, POST/PUT/DELETE, lists and authenticated roles are not automatically validated."}}
	u, e := validate(m, authorized, confirmed)
	if e != nil {
		return r, e
	}
	owner := os.Getenv(m.OwnerTokenEnv)
	other := os.Getenv(m.OtherTokenEnv)
	if owner == "" || other == "" || owner == other {
		return r, errors.New("two different non-empty bearer credentials must be provided through the named environment variables")
	}
	if strings.ContainsAny(owner+other, "\r\n") {
		return r, errors.New("bearer credentials contain invalid characters")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if u.Scheme == "http" {
		dialer.Control = func(_, addr string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(addr)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return errors.New("plain HTTP is restricted to loopback connections")
			}
			return nil
		}
	}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path, token string) (int, error) {
		v := *u
		v.Path = path
		v.RawPath = ""
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, v.String(), nil)
		if e != nil {
			return 0, e
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Accept", "application/json")
		res, e := client.Do(req)
		if e != nil {
			return 0, e
		}
		_ = res.Body.Close()
		return res.StatusCode, nil
	}
	for _, c := range m.Cases {
		item := CaseResult{ID: c.ID, Outcome: "inconclusive"}
		a, e := get(c.Path, owner)
		if e != nil {
			r.Cases = append(r.Cases, item)
			continue
		}
		item.OwnerStatus = a
		if a < 200 || a > 299 {
			r.Cases = append(r.Cases, item)
			continue
		}
		anon, e := get(c.Path, "")
		if e != nil {
			r.Cases = append(r.Cases, item)
			continue
		}
		item.AnonymousStatus = anon
		b, e := get(c.Path, other)
		if e != nil {
			r.Cases = append(r.Cases, item)
			continue
		}
		item.OtherStatus = b
		switch {
		case b >= 200 && b < 300 && (anon == 401 || anon == 403 || anon == 404):
			item.Outcome = "possible-cross-tenant-access"
		case b >= 200 && b < 300 && anon >= 200 && anon < 300:
			item.Outcome = "inconclusive-public-or-unauthenticated"
		case (b == 403 || b == 404) && (anon == 401 || anon == 403 || anon == 404):
			item.Outcome = "denied"
		}
		r.Cases = append(r.Cases, item)
	}
	return r, nil
}
func Write(w io.Writer, r Result, format string) error {
	switch format {
	case "json":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	case "markdown":
		var b bytes.Buffer
		fmt.Fprint(&b, "# Authorized staging tenant comparison\n\n")
		for _, c := range r.Cases {
			fmt.Fprintf(&b, "- %s: %s (owner HTTP %d, anonymous HTTP %d, other HTTP %d)\n", c.ID, c.Outcome, c.OwnerStatus, c.AnonymousStatus, c.OtherStatus)
		}
		fmt.Fprint(&b, "\n## Limitations\n\n")
		for _, l := range r.Limitations {
			fmt.Fprintln(&b, "-", l)
		}
		_, err := w.Write(b.Bytes())
		return err
	default:
		return errors.New("format must be json or markdown")
	}
}
