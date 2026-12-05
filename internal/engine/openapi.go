package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const openAPICheck = "openapi"

var templatedRoute = regexp.MustCompile(`^/[A-Za-z0-9_./{}-]{0,159}$`)
var openAPIVersion = regexp.MustCompile(`^3\.[01]\.[0-9]+$`)

var openAPIMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

type openAPIContract struct {
	Version    string                     `json:"openapi"`
	Paths      map[string]json.RawMessage `json:"paths"`
	Security   json.RawMessage            `json:"security"`
	Components struct {
		Schemes map[string]json.RawMessage `json:"securitySchemes"`
	} `json:"components"`
}

func reviewOpenAPI(root string) ([]Finding, Check) {
	findings := []Finding{}
	check := Check{Name: openAPICheck, Status: "skipped", Detail: "No OpenAPI 3.0 or 3.1 contracts found at supported filenames."}
	candidates, reviewed, operations, incomplete := 0, 0, 0, false
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			incomplete = true
			return nil
		}
		if entry.IsDir() {
			if path != root && skipSourceDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		switch strings.ToLower(entry.Name()) {
		case "openapi.json", "swagger.json", "openapi.yaml", "openapi.yml", "swagger.yaml", "swagger.yml":
		default:
			return nil
		}
		candidates++
		if candidates > 64 {
			incomplete = true
			return filepath.SkipAll
		}
		data, err := readBoundedFile(path, 4<<20)
		if err != nil {
			incomplete = true
			return nil
		}
		extension := strings.ToLower(filepath.Ext(path))
		if extension == ".yaml" || extension == ".yml" {
			data, err = parseYAMLAsJSON(data)
			if err != nil {
				incomplete = true
				return nil
			}
		}
		found, count, valid, partial := analyzeOpenAPI(data, cleanPath(root, path))
		if valid {
			reviewed++
		}
		operations += count
		incomplete = incomplete || partial || !valid
		remaining := maxReviewFindings - len(findings)
		if len(found) > remaining {
			findings = append(findings, found[:remaining]...)
			incomplete = true
			return filepath.SkipAll
		}
		findings = append(findings, found...)
		return nil
	})
	switch {
	case incomplete:
		check.Status = "partial"
		check.Detail = fmt.Sprintf("Reviewed %d operation(s) in %d contract(s). Some contracts were unsupported, invalid, unreadable, referenced, or exceeded scan limits.", operations, reviewed)
	case operations > 0:
		check.Status = "completed"
		check.Detail = fmt.Sprintf("Reviewed %d operation(s) in %d contract(s).", operations, reviewed)
	case reviewed > 0:
		check.Detail = "No HTTP operations under paths were found in the supported contracts."
	}
	return findings, check
}

func analyzeOpenAPI(data []byte, file string) (findings []Finding, operations int, valid, partial bool) {
	var contract openAPIContract
	if json.Unmarshal(data, &contract) != nil || !openAPIVersion.MatchString(contract.Version) {
		return nil, 0, false, false
	}
	paths := make([]string, 0, len(contract.Paths))
	for path := range contract.Paths {
		if strings.HasPrefix(path, "/") {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		var item map[string]json.RawMessage
		if json.Unmarshal(contract.Paths[path], &item) != nil || item == nil || item["$ref"] != nil {
			partial = true
			continue
		}
		for _, method := range openAPIMethods {
			rawOperation, exists := item[method]
			if !exists {
				continue
			}
			if operations == 5_000 {
				return findings, operations, true, true
			}
			var operation struct {
				Security json.RawMessage `json:"security"`
			}
			if trimmed := bytes.TrimSpace(rawOperation); len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &operation) != nil {
				partial = true
				continue
			}
			operations++
			security := operation.Security
			if security == nil {
				security = contract.Security
			}
			anonymous, err := permitsAnonymous(security, contract.Components.Schemes)
			target := strings.ToUpper(method) + " " + safeRoute(path)
			switch {
			case err != nil:
				partial = true
				findings = append(findings, Finding{Tool: openAPICheck, Rule: "invalid-security-requirement", Severity: "medium", Path: file, Message: target + " has a malformed requirement or references an undefined scheme."})
			case anonymous:
				findings = append(findings, Finding{Tool: openAPICheck, Rule: "anonymous-operation", Severity: "low", Path: file, Message: target + " has an anonymous access option in the API contract. Review whether public access is intended."})
			}
		}
	}
	return findings, operations, true, partial
}

func permitsAnonymous(raw json.RawMessage, schemes map[string]json.RawMessage) (bool, error) {
	if raw == nil {
		return true, nil
	}
	var alternatives []map[string][]string
	if json.Unmarshal(raw, &alternatives) != nil || alternatives == nil {
		return false, fmt.Errorf("invalid security alternatives")
	}
	anonymous := len(alternatives) == 0
	for _, alternative := range alternatives {
		if alternative == nil {
			return false, fmt.Errorf("missing security requirement")
		}
		if len(alternative) == 0 {
			anonymous = true
		}
		for scheme, scopes := range alternative {
			definition := bytes.TrimSpace(schemes[scheme])
			if scopes == nil || len(definition) == 0 || definition[0] != '{' {
				return false, fmt.Errorf("invalid security scheme")
			}
		}
	}
	return anonymous, nil
}

func safeRoute(route string) string {
	if !templatedRoute.MatchString(route) || credentialLike.MatchString(route) {
		return "[redacted path]"
	}
	return route
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected a regular file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds the size limit")
	}
	return data, err
}
