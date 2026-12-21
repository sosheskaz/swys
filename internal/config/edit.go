package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

var errUnsafeEdit = errors.New("cannot safely edit TOML setting")

// Edit updates one canonical scalar setting, or removes it when value is nil.
// The description is used only when inserting the setting or recognizing its
// generated comment on removal. A no-op returns the input unchanged.
func Edit(data []byte, key string, value any, description string) ([]byte, error) {
	parts := strings.Split(key, ".")
	expected := make(map[string]any)
	if err := toml.Unmarshal(data, &expected); err != nil {
		return nil, fmt.Errorf("decode original TOML: %w", err)
	}
	if n, ok := value.(int); ok {
		value = int64(n)
	}
	changed, err := editExpected(expected, parts, value)
	if err != nil {
		return nil, err
	}
	if !changed {
		return data, nil
	}

	source := string(data)
	newline := "\n"
	if first := strings.IndexByte(source, '\n'); first > 0 && source[first-1] == '\r' {
		newline = "\r\n"
	}
	table, err := findEditTable(data, parts)
	if err != nil {
		return nil, err
	}
	editor := documentEdit{source: source, newline: newline, description: description}
	candidate, err := editor.apply(table, parts, value)
	if err != nil {
		return nil, err
	}
	result := make(map[string]any)
	if err := toml.Unmarshal(candidate, &result); err != nil {
		return nil, fmt.Errorf("verify edited TOML: %w", err)
	}
	if value == nil {
		// Deleting the last dotted key also removes its implicit table.
		trimEmptyTables(expected, parts[:len(parts)-1])
		trimEmptyTables(result, parts[:len(parts)-1])
	}
	if !reflect.DeepEqual(expected, result) {
		return nil, fmt.Errorf("%w: unexpected change when editing %s", errUnsafeEdit, key)
	}
	return candidate, nil
}

func editExpected(table map[string]any, parts []string, value any) (bool, error) {
	for _, part := range parts {
		if part == "" || strings.Trim(part, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false, errUnsafeEdit
		}
	}
	for _, part := range parts[:len(parts)-1] {
		if _, exists := table[part]; !exists {
			if value == nil {
				return false, nil
			}
			table[part] = make(map[string]any)
		}
		child, ok := table[part].(map[string]any)
		if !ok {
			return false, errUnsafeEdit
		}
		table = child
	}
	leaf := parts[len(parts)-1]
	switch current := table[leaf].(type) {
	case nil, string, bool, int64:
		if current == value {
			return false, nil
		}
	default:
		return false, errUnsafeEdit
	}
	if value == nil {
		delete(table, leaf)
	} else {
		table[leaf] = value
	}
	return true, nil
}

func trimEmptyTables(table map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	child, ok := table[path[0]].(map[string]any)
	if ok {
		trimEmptyTables(child, path[1:])
		if len(child) == 0 {
			delete(table, path[0])
		}
	}
}

// The parser reuses nodes on every NextExpression. Keep only offsets and
// decoded key segments, never node pointers or serialized key spellings.
type editTable struct {
	prefix     []string
	fields     []editField
	start, end int // header offset, or content between inline braces
	inline     bool
}

type editField struct {
	path              []string
	start, value, end int
}

func findEditTable(data []byte, parts []string) (*editTable, error) {
	var parser unstable.Parser
	parser.Reset(data)
	current := &editTable{}
	best := current
	for parser.NextExpression() {
		node := parser.Expression()
		if node.Kind == unstable.Table {
			first := node.Child().Raw.Offset
			current = &editTable{prefix: editPath(nil, node), start: int(first)}
			if hasEditPrefix(parts, current.prefix) && len(current.prefix) > len(best.prefix) {
				best = current
			}
			continue
		}
		if node.Kind != unstable.KeyValue {
			return nil, errUnsafeEdit
		}
		if current == best {
			best = current.collect(node, parts)
		}
	}
	if err := parser.Error(); err != nil {
		return nil, fmt.Errorf("locate TOML setting: %w", err)
	}
	return best, nil
}

func editPath(prefix []string, node *unstable.Node) []string {
	path := slices.Clip(prefix)
	for keys := node.Key(); keys.Next(); {
		path = append(path, string(keys.Node().Data))
	}
	return path
}

func (t *editTable) collect(node *unstable.Node, parts []string) *editTable {
	value := node.Value()
	field := editField{path: editPath(t.prefix, node), start: int(node.Raw.Offset), value: int(value.Raw.Offset), end: int(node.Raw.Offset) + int(node.Raw.Length)}
	t.fields = append(t.fields, field)
	if value.Kind != unstable.InlineTable || !hasEditPrefix(parts, field.path) {
		return t
	}
	child := &editTable{prefix: field.path, start: field.value + 1, end: field.end - 1, inline: true}
	for entry := value.Child(); entry.Valid(); entry = entry.Next() {
		if nested := child.collect(entry, parts); nested != child {
			return nested
		}
	}
	return child
}

type documentEdit struct {
	source, newline, description string
}

func (e documentEdit) apply(t *editTable, parts []string, value any) ([]byte, error) {
	for i, field := range t.fields {
		if slices.Equal(field.path, parts) {
			if value == nil {
				return []byte(e.remove(t, i)), nil
			}
			literal, err := editLiteral(value, e.source[field.value])
			if err != nil {
				return nil, err
			}
			return []byte(e.source[:field.value] + literal + e.source[field.end:]), nil
		}
	}
	literal, err := editLiteral(value, '"')
	if err != nil {
		return nil, err
	}
	key := strings.Join(parts[len(t.prefix):], ".")
	if t.inline {
		return []byte(e.insertInline(t, key+" = "+literal)), nil
	}
	if len(t.prefix) == 0 && len(parts) > 1 && !slices.ContainsFunc(t.fields, func(field editField) bool {
		return field.path[0] == parts[0]
	}) {

		last := len(parts) - 1
		header := "[" + strings.Join(parts[:last], ".") + "]"
		block := header + e.newline + e.comment("") + parts[last] + " = " + literal
		if e.source != "" && !strings.HasSuffix(e.source, e.newline+e.newline) {
			block = e.newline + block
		}
		return []byte(e.insertLines(len(e.source), block)), nil
	}
	pos := t.start
	indent := ""
	if len(t.fields) > 0 {
		last := t.fields[len(t.fields)-1]
		pos = last.end
		indent = e.indent(last.start)
	}
	return []byte(e.insertLines(e.afterLine(pos), e.comment(indent)+indent+key+" = "+literal)), nil
}

func editLiteral(value any, quote byte) (string, error) {
	switch v := value.(type) {
	case string:
		if !utf8.ValidString(v) {
			return "", fmt.Errorf("%w: value is not valid UTF-8", errUnsafeEdit)
		}
		if quote == '\'' && !strings.ContainsAny(v, "'\r\n") && strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) < 0 {
			return "'" + v + "'", nil
		}
		// TOML basic strings accept JSON escapes but also require DEL to be escaped.
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("encode TOML string: %w", err)
		}
		return strings.ReplaceAll(string(encoded), "\x7f", `\u007f`), nil
	case bool:
		return strconv.FormatBool(v), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	default:
		return "", errUnsafeEdit
	}
}

func (e documentEdit) lineStart(pos int) int {
	return strings.LastIndexByte(e.source[:pos], '\n') + 1
}

func (e documentEdit) afterLine(pos int) int {
	if i := strings.IndexByte(e.source[pos:], '\n'); i >= 0 {
		return pos + i + 1
	}
	return len(e.source)
}

func (e documentEdit) indent(pos int) string {
	line := e.source[e.lineStart(pos):pos]
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

func (e documentEdit) comment(indent string) string {
	if e.description == "" {
		return ""
	}
	prefix := indent + "# "
	return prefix + strings.ReplaceAll(e.description, "\n", e.newline+prefix) + e.newline
}

func (e documentEdit) insertLines(pos int, block string) string {
	if pos > 0 && e.source[pos-1] != '\n' {
		return e.source[:pos] + e.newline + block + e.source[pos:]
	}
	return e.source[:pos] + block + e.newline + e.source[pos:]
}

func hasEditPrefix(path, prefix []string) bool {
	return len(path) >= len(prefix) && slices.Equal(path[:len(prefix)], prefix)
}

func (e documentEdit) insertInline(t *editTable, assignment string) string {
	base := e.indent(t.start)
	indent := base + "    "
	if !strings.Contains(e.source[t.start:t.end], "\n") {
		var out strings.Builder
		out.WriteString(e.source[:t.start])
		out.WriteString(e.newline)
		for _, field := range t.fields {
			out.WriteString(indent)
			out.WriteString(e.source[field.start:field.end])
			out.WriteString("," + e.newline)
		}
		out.WriteString(e.comment(indent) + indent + assignment + "," + e.newline)
		out.WriteString(base)
		out.WriteString(e.source[t.end:])
		return out.String()
	}

	// Keep a trailing comment next to its original entry. When needed the
	// comma goes before that comment, not at the start of the new line.
	pos := e.lineStart(t.end)
	if strings.TrimSpace(e.source[pos:t.end]) != "" {
		pos = t.end
	}
	before := e.source[:pos]
	if len(t.fields) > 0 {
		last := t.fields[len(t.fields)-1]
		if start := e.lineStart(last.start); strings.TrimSpace(e.source[start:last.start]) == "" {
			indent = e.source[start:last.start]
		}
		if gapComma(e.source[last.end:t.end]) < 0 {
			before = e.source[:last.end] + "," + e.source[last.end:pos]
		}
	}
	if pos == t.end && !strings.HasSuffix(before, "\n") {
		before += e.newline
	}
	return before + e.comment(indent) + indent + assignment + "," + e.newline + e.source[pos:]
}

// Between two parsed inline fields only whitespace, comments and a single
// separator are possible. A comma inside a comment is never a separator.
func gapComma(gap string) int {
	comment := false
	for i, r := range gap {
		switch r {
		case '#':
			comment = true
		case '\n':
			comment = false
		case ',':
			if !comment {
				return i
			}
		}
	}
	return -1
}

func (e documentEdit) inlineRemoval(t *editTable, i int) (int, int, string) {
	start, end := t.fields[i].start, t.fields[i].end
	limit := t.end
	if i+1 < len(t.fields) {
		limit = t.fields[i+1].start
	}
	gap := e.source[end:limit]
	if comma := gapComma(gap); comma >= 0 {
		end += comma + 1
		if i+1 < len(t.fields) && !strings.Contains(e.source[end:limit], "\n") {
			end = limit
		}
		return start, end, gap[:comma]
	}
	if i > 0 {
		previous := t.fields[i-1].end
		if !strings.Contains(e.source[previous:start], "\n") {
			start = previous
		}
	}
	return start, end, ""
}

func (e documentEdit) remove(t *editTable, i int) string {
	field := t.fields[i]
	start, end := field.start, field.end
	extra := ""
	if t.inline {
		start, end, extra = e.inlineRemoval(t, i)
	}
	lineStart := e.lineStart(start)
	if strings.TrimSpace(e.source[lineStart:start]) == "" {
		indent := e.source[lineStart:start]
		start = lineStart
		if desc := e.comment(indent); strings.HasSuffix(e.source[:start], desc) && e.lineStart(start-len(desc)) == start-len(desc) {
			start -= len(desc)
		}
		if lineEnd := e.afterLine(end); strings.TrimSpace(e.source[end:lineEnd]) == "" {
			end = lineEnd
		} else {
			extra += indent
		}
	}
	if end == len(e.source) && !strings.HasSuffix(e.source, "\n") {
		// The removed final assignment owned its leading line break.
		return strings.TrimSuffix(e.source[:start], e.newline)
	}
	return e.source[:start] + extra + e.source[end:]
}
