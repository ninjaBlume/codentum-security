package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewFindingsAndControls(t *testing.T) {
	d := t.TempDir()
	source := "const claims = jwt.decode(token)\n" +
		"db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)\n" +
		"const tenant = req.body.tenantId\n" +
		"const user = User.findById(req.params.id)\n" +
		"// jwt.decode(commentedOut)\n" +
		"db.query('SELECT * FROM users WHERE id = ?', [req.params.id])\n" +
		"const safe = req.auth.tenantId\n"
	php := "<?php\nDB::select(\"SELECT * FROM users WHERE id = $id\");\n$id = $request->input('tenant_id');\nDB::select('SELECT * FROM users WHERE id = ?', [$id]);\n"
	if e := os.WriteFile(filepath.Join(d, "server.js"), []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "controller.php"), []byte(php), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", t.TempDir())
	r, e := Audit(Options{Root: d})
	if e != nil {
		t.Fatal(e)
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Rule]++
		if strings.Contains(f.Message, "SELECT") || strings.Contains(f.Message, "req.body") {
			t.Fatal("source included in report")
		}
	}
	for _, id := range []string{"unverified-jwt-decode", "node-sql-interpolation", "request-tenant-id", "direct-object-lookup", "php-sql-interpolation"} {
		if counts[id] == 0 {
			t.Errorf("missing %s; got %+v", id, r.Findings)
		}
	}
	if counts["unverified-jwt-decode"] != 1 || counts["node-sql-interpolation"] != 1 || counts["php-sql-interpolation"] != 1 {
		t.Fatalf("safe/commented examples matched: %+v", counts)
	}
	one, e := Audit(Options{Root: d, Tool: "tenant"})
	if e != nil {
		t.Fatal(e)
	}
	if len(one.Checks) != 1 || one.Checks[0].Name != "codentum-tenant" {
		t.Fatal(one.Checks)
	}
	for _, f := range one.Findings {
		if f.Tool != "codentum-tenant" {
			t.Fatal(f)
		}
	}
}
