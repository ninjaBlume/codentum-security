package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

const (
	maxContractNodes = 100_000
	maxExpandedYAML  = 8 << 20
	maxYAMLDepth     = 96
)

type yamlBudget struct {
	nodes int
	bytes int
}

// parseYAMLAsJSON converts one YAML document into the JSON data model used by
// the contract checker. It bounds the expansion of aliases before serialization.
func parseYAMLAsJSON(data []byte) ([]byte, error) {
	reader := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := reader.Decode(&document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 {
		return nil, errors.New("expected one YAML document")
	}
	var extra yaml.Node
	if err := reader.Decode(&extra); err != io.EOF {
		return nil, errors.New("expected exactly one YAML document")
	}
	budget := yamlBudget{nodes: maxContractNodes, bytes: maxExpandedYAML}
	value, err := budget.convert(document.Content[0], 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func (b *yamlBudget) consume(node *yaml.Node, depth int) error {
	b.nodes--
	b.bytes -= len(node.Value)
	if b.nodes < 0 || b.bytes < 0 || depth > maxYAMLDepth {
		return errors.New("YAML exceeds expansion or nesting limits")
	}
	return nil
}

func (b *yamlBudget) convert(node *yaml.Node, depth int) (any, error) {
	if node == nil {
		return nil, errors.New("missing YAML node")
	}
	if err := b.consume(node, depth); err != nil {
		return nil, err
	}
	switch node.Kind {
	case yaml.AliasNode:
		return b.convert(node.Alias, depth+1)
	case yaml.MappingNode:
		if node.ShortTag() != "!!map" || len(node.Content)%2 != 0 {
			return nil, errors.New("unsupported YAML mapping")
		}
		value := make(map[string]any)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			// Integer response-code keys are common in generated API contracts.
			if key.Kind != yaml.ScalarNode || (key.ShortTag() != "!!str" && key.ShortTag() != "!!int") {
				return nil, errors.New("unsupported YAML mapping key")
			}
			if err := b.consume(key, depth+1); err != nil {
				return nil, err
			}
			if _, exists := value[key.Value]; exists {
				return nil, errors.New("duplicate YAML mapping key")
			}
			item, err := b.convert(node.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			value[key.Value] = item
		}
		return value, nil
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" {
			return nil, errors.New("unsupported YAML sequence")
		}
		value := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			item, err := b.convert(child, depth+1)
			if err != nil {
				return nil, err
			}
			value = append(value, item)
		}
		return value, nil
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!timestamp":
			return node.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool", "!!int", "!!float":
			var value any
			err := node.Decode(&value)
			return value, err
		}
	}
	return nil, fmt.Errorf("unsupported YAML node or tag")
}
