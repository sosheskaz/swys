package config

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// ErrInvalidConfig marks a malformed document or a schema mismatch.
var ErrInvalidConfig = errors.New("invalid configuration")

// Decode checks the TOML schema and decodes values without consulting the
// environment. Never include the decoder's source excerpts in diagnostics.
func Decode(data []byte) (*Config, error) {
	if err := checkKeys(data); err != nil {
		return nil, err
	}
	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		if detail, ok := errors.AsType[*toml.DecodeError](err); ok {
			line, col := detail.Position()
			return nil, fmt.Errorf("%w at %d:%d: invalid TOML or duplicate setting", ErrInvalidConfig, line, col)
		}
		return nil, ErrInvalidConfig
	}
	return &cfg, nil
}

// go-toml's struct decoder matches field names case-insensitively, including
// in strict mode. Check the decoded key segments exactly, so differently cased
// spellings cannot silently overwrite a setting. Retain no editor state.
func checkKeys(data []byte) error {
	var p unstable.Parser
	p.Reset(data)
	prefix := ""
	for p.NextExpression() {
		expr := p.Expression()
		if expr.Kind != unstable.KeyValue {
			prefix = ""
		}
		key, err := checkKey(&p, expr, prefix)
		if err != nil {
			return err
		}
		if expr.Kind == unstable.Table {
			prefix = key + "."
		}
	}
	if err := p.Error(); err != nil {
		if detail, ok := errors.AsType[*unstable.ParserError](err); ok {
			pos := p.Shape(p.Range(detail.Highlight)).Start
			return fmt.Errorf("%w at %d:%d: invalid TOML", ErrInvalidConfig, pos.Line, pos.Column)
		}
		return ErrInvalidConfig
	}
	return nil
}

func checkKey(p *unstable.Parser, node *unstable.Node, prefix string) (string, error) {
	var key string
	var field Field
	for keys := node.Key(); keys.Next(); {
		name := keys.Node().Data
		key = prefix + string(name)
		var ok bool
		field, ok = schema()[key]
		if !ok || bytes.IndexByte(name, '.') >= 0 {
			return "", keyError(p, node, "unknown key", key)
		}
		if !keys.IsLast() {
			prefix = key + "."
		}
	}
	if node.Kind == unstable.Table && field.Kind == "" {
		return key, nil
	}
	if node.Kind != unstable.KeyValue || !matchesKind(node.Value().Kind, field.Kind) {
		return "", keyError(p, node, "wrong TOML type for", key)
	}
	if node.Value().Kind == unstable.InlineTable {
		for member := node.Value().Children(); member.Next(); {
			if _, err := checkKey(p, member.Node(), key+"."); err != nil {
				return "", err
			}
		}
	}
	return key, nil
}

func matchesKind(kind unstable.Kind, expected string) bool {
	switch expected {
	case "":
		return kind == unstable.InlineTable
	case "string":
		return kind == unstable.String
	case "int":
		return kind == unstable.Integer
	case "bool":
		return kind == unstable.Bool
	default:
		return false
	}
}

func keyError(p *unstable.Parser, node *unstable.Node, message, key string) error {
	keys := node.Key()
	keys.Next()
	pos := p.Shape(keys.Node().Raw).Start
	return fmt.Errorf("%w at %d:%d: %s %.128q", ErrInvalidConfig, pos.Line, pos.Column, message, key)
}
