package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const handshake = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
`

func TestStdioMCP(t *testing.T) {
	in := strings.NewReader("!\n" + `{"jsonrpc":"1.0","id":0,"method":"tools/list"}
{"jsonrpc":"2.0","id":0,"method":"tools/list"}
` + handshake + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"security_audit","arguments":{"root":"/"}}}
`)
	var out bytes.Buffer
	if err := Serve(in, &out, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	expected := []string{"-32700", "-32600", "-32000", protocolVersion, "security_audit", "-32602"}
	if len(lines) != len(expected) {
		t.Fatal(out.String())
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) || !strings.Contains(line, expected[i]) {
			t.Fatalf("unexpected response: %s", line)
		}
	}
}

func TestAuditCallReturnsCoverage(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	in := strings.NewReader(handshake + `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"security_audit","arguments":{}}}
`)
	var out bytes.Buffer
	if err := Serve(in, &out, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "skipped") || !strings.Contains(out.String(), "schema_version") {
		t.Fatal(out.String())
	}
}
