// Package mcp serves a restricted stdio MCP endpoint for local audits.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/codentum/codentum-security/internal/engine"
)

const protocolVersion = "2025-06-18"

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true // Notification.
	}
	switch id[0] {
	case '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return true // The outer JSON parser has already validated the value.
	default:
		return false
	}
}

func Serve(in io.Reader, out io.Writer, root string) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	originalRoot, err := os.Stat(root)
	if err != nil || !originalRoot.IsDir() {
		return fmt.Errorf("MCP root must be an existing directory")
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 4096), 1<<20)
	enc := json.NewEncoder(out)
	reply := func(id json.RawMessage, result any, problem *rpcError) error {
		response := map[string]any{"jsonrpc": "2.0", "id": id}
		if problem != nil {
			response["error"] = problem
		} else {
			response["result"] = result
		}
		return enc.Encode(response)
	}

	initialized, ready := false, false
	for sc.Scan() {
		line := sc.Bytes()
		if !json.Valid(line) {
			if err := reply(nil, nil, &rpcError{-32700, "Parse error"}); err != nil {
				return err
			}
			continue
		}
		var q request
		if json.Unmarshal(line, &q) != nil || q.JSONRPC != "2.0" || q.Method == "" || !validID(q.ID) {
			if err := reply(nil, nil, &rpcError{-32600, "Invalid request"}); err != nil {
				return err
			}
			continue
		}
		if len(q.ID) == 0 {
			if initialized && q.Method == "notifications/initialized" {
				ready = true
			}
			continue
		}

		var result any
		var problem *rpcError
		switch {
		case q.Method == "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if initialized || json.Unmarshal(q.Params, &params) != nil || params.ProtocolVersion == "" {
				problem = &rpcError{-32602, "Invalid initialization"}
				break
			}
			initialized = true
			result = map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "codentum-security", "version": engine.Version}}
		case q.Method == "ping":
			result = map[string]any{}
		case !ready:
			problem = &rpcError{-32000, "Initialize the MCP session first"}
		case q.Method == "tools/list":
			result = map[string]any{"tools": []any{map[string]any{
				"name": "security_audit", "description": "Read-only local audit of the configured directory.",
				"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
				"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			}}}
		case q.Method == "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			decoder := json.NewDecoder(bytes.NewReader(q.Params))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&p) != nil || p.Name != "security_audit" || len(p.Arguments) > 0 {
				problem = &rpcError{-32602, "Invalid tool or arguments"}
				break
			}
			currentRoot, statErr := os.Stat(root)
			if statErr != nil || !os.SameFile(originalRoot, currentRoot) {
				result = toolResult("Audit root changed. Restart the server with the intended directory.", true)
				break
			}
			report, auditErr := engine.Audit(engine.Options{Root: root})
			if auditErr != nil {
				result = toolResult("Audit failed.", true)
				break
			}
			data, marshalErr := json.Marshal(report)
			if marshalErr != nil || len(data) > 2<<20 {
				result = toolResult("Audit report cannot be returned over MCP. Run the local CLI to save the report.", true)
				break
			}
			result = toolResult(string(data), false)
		default:
			problem = &rpcError{-32601, "Method not found"}
		}
		if err := reply(q.ID, result, problem); err != nil {
			return err
		}
	}
	return sc.Err()
}

func toolResult(message string, failed bool) map[string]any {
	return map[string]any{"isError": failed, "content": []any{map[string]string{"type": "text", "text": message}}}
}
