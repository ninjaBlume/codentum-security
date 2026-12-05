package tenantprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTenantProbeDetectsAndDeniesWithoutLeaking(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" {
			t.Error("unexpected method")
		}
		token := r.Header.Get("Authorization")
		if token == "" && r.URL.Path != "/public" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/public":
			w.WriteHeader(200)
		case "/unsafe":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("private synthetic response"))
		case "/safe":
			if token == "Bearer owner-token" {
				w.WriteHeader(200)
			} else {
				w.WriteHeader(403)
			}
		case "/expired-credential":
			if token == "Bearer owner-token" {
				w.WriteHeader(200)
			} else {
				w.WriteHeader(401)
			}
		case "/owner-broken":
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	t.Setenv("OWNER_TOKEN", "owner-token")
	t.Setenv("OTHER_TOKEN", "other-token")
	m := Manifest{Origin: srv.URL, OwnerTokenEnv: "OWNER_TOKEN", OtherTokenEnv: "OTHER_TOKEN", Cases: []Case{{"unsafe", "/unsafe"}, {"safe", "/safe"}, {"unknown", "/owner-broken"}, {"public", "/public"}, {"expired", "/expired-credential"}}}
	if _, e := Run(context.Background(), m, srv.URL, false); e == nil {
		t.Fatal("missing consent accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("requests before consent")
	}
	result, e := Run(context.Background(), m, srv.URL, true)
	if e != nil {
		t.Fatal(e)
	}
	if len(result.Cases) != 5 || result.Cases[0].Outcome != "possible-cross-tenant-access" || result.Cases[1].Outcome != "denied" || result.Cases[2].Outcome != "inconclusive" || result.Cases[3].Outcome != "inconclusive-public-or-unauthenticated" || result.Cases[4].Outcome != "inconclusive" {
		t.Fatal(result.Cases)
	}
	if calls.Load() != 13 {
		t.Fatal(calls.Load())
	}
	var out bytes.Buffer
	if e = Write(&out, result, "json"); e != nil {
		t.Fatal(e)
	}
	var decoded any
	if e = json.Unmarshal(out.Bytes(), &decoded); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"owner-token", "other-token", "private synthetic response", "/unsafe"} {
		if strings.Contains(out.String(), s) {
			t.Fatal("sensitive material in report")
		}
	}
}
func TestProbeDoesNotFollowRedirectOrUseWrongOrigin(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1); w.WriteHeader(200) }))
	defer other.Close()
	staging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }))
	defer staging.Close()
	t.Setenv("OWNER_TOKEN", "one")
	t.Setenv("OTHER_TOKEN", "two")
	m := Manifest{Origin: staging.URL, OwnerTokenEnv: "OWNER_TOKEN", OtherTokenEnv: "OTHER_TOKEN", Cases: []Case{{"redirect", "/redirect"}}}
	if _, e := Run(context.Background(), m, other.URL, true); e == nil {
		t.Fatal("wrong authorization origin accepted")
	}
	result, e := Run(context.Background(), m, staging.URL, true)
	if e != nil {
		t.Fatal(e)
	}
	if leaked.Load() != 0 || result.Cases[0].Outcome != "inconclusive" || result.Cases[0].OwnerStatus != 302 {
		t.Fatalf("redirect followed: %+v %d", result, leaked.Load())
	}
}
func TestValidationRejectsInvalidInputs(t *testing.T) {
	base := Manifest{Origin: "https://staging.example.com", OwnerTokenEnv: "OWNER_TOKEN", OtherTokenEnv: "OTHER_TOKEN", Cases: []Case{{"object", "/api/object/1"}}}
	for _, bad := range []string{"http://staging.example.com", "https://user:pass@staging.example.com", "https://prod.example.com", "https://staging.example.com/?token=foo"} {
		m := base
		m.Origin = bad
		if _, e := validate(m, bad, true); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, bad := range []string{"//other.example/", "/api?a=b", "/api/%2fsecret", "/api\\escape"} {
		m := base
		m.Cases = []Case{{"a", bad}}
		if _, e := validate(m, m.Origin, true); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, e := Parse(strings.NewReader(`{"origin":"x","unknown":"value"}`)); e == nil {
		t.Fatal("accepted unknown fields")
	}
}

func TestTLSCertificateVerificationAndProxyIsolation(t *testing.T) {
	var reached atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1); w.WriteHeader(200) }))
	defer server.Close()
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyCalls.Add(1); w.WriteHeader(200) }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("OWNER_TLS", "one")
	t.Setenv("OTHER_TLS", "two")
	m := Manifest{Origin: server.URL, OwnerTokenEnv: "OWNER_TLS", OtherTokenEnv: "OTHER_TLS", Cases: []Case{{ID: "untrusted", Path: "/"}}}
	result, e := Run(context.Background(), m, server.URL, true)
	if e != nil {
		t.Fatal(e)
	}
	if result.Cases[0].Outcome != "inconclusive" || reached.Load() != 0 || proxyCalls.Load() != 0 {
		t.Fatalf("TLS validation or proxy isolation failed: %+v", result)
	}
}
func TestManifestSizeLimit(t *testing.T) {
	if _, e := Parse(strings.NewReader(`{}` + strings.Repeat(" ", 1<<20))); e == nil {
		t.Fatal("oversized manifest accepted")
	}
}

func TestOtherTenantRedirectDoesNotForwardBearer(t *testing.T) {
	var reached atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1); w.WriteHeader(200) }))
	defer receiver.Close()
	staging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer owner":
			w.WriteHeader(200)
		case "Bearer other":
			http.Redirect(w, r, receiver.URL, 302)
		default:
			w.WriteHeader(401)
		}
	}))
	defer staging.Close()
	t.Setenv("OWNER_REDIRECT", "owner")
	t.Setenv("OTHER_REDIRECT", "other")
	m := Manifest{Origin: staging.URL, OwnerTokenEnv: "OWNER_REDIRECT", OtherTokenEnv: "OTHER_REDIRECT", Cases: []Case{{ID: "redirect", Path: "/private"}}}
	result, e := Run(context.Background(), m, staging.URL, true)
	if e != nil {
		t.Fatal(e)
	}
	if result.Cases[0].Outcome != "inconclusive" || result.Cases[0].OtherStatus != 302 || reached.Load() != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
}
