package config

import (
	"reflect"
	"slices"
	"strconv"
	"sync"
)

// Field identifies a leaf in Config by its declared TOML path.
type Field struct {
	Kind  string
	index []int
}

// Get returns the flag spelling of a supplied value and whether it was present.
func (f Field) Get(c *Config) (string, bool) {
	if c == nil || len(f.index) == 0 {
		return "", false
	}
	v := reflect.ValueOf(c).Elem().FieldByIndex(f.index)
	if v.IsNil() {
		return "", false
	}
	v = v.Elem()
	switch f.Kind {
	case "bool":
		return strconv.FormatBool(v.Bool()), true
	case "int":
		return strconv.FormatInt(v.Int(), 10), true
	default:
		return v.String(), true
	}
}

// Only type metadata is shared. Files, values and CLI bindings belong to the
// caller. No reflection is needed until the first lookup or document read.
var schema = sync.OnceValue(func() map[string]Field {
	fields := make(map[string]Field)
	addFields(fields, reflect.TypeFor[Config](), "", nil)
	return fields
})

func addFields(fields map[string]Field, t reflect.Type, prefix string, index []int) {
	for i := range t.NumField() {
		f := t.Field(i)
		name := f.Tag.Get("toml")
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			// Untagged embedded structs contribute their fields to the containing TOML table.
			addFields(fields, f.Type, prefix, append(slices.Clip(index), i))
			continue
		}
		key := prefix + name
		if _, exists := fields[key]; name == "" || exists {
			panic("missing or duplicate TOML field: " + key)
		}
		path := append(slices.Clip(index), i)
		if f.Type.Kind() == reflect.Struct {
			fields[key] = Field{} // table
			addFields(fields, f.Type, key+".", path)
			continue
		}
		kind := f.Type.Elem().Kind()
		if kind != reflect.Bool && kind != reflect.Int && kind != reflect.String {
			panic("unsupported TOML field: " + key)
		}
		fields[key] = Field{Kind: kind.String(), index: path}
	}
}

// Lookup returns a setting's field, excluding section names.
func Lookup(key string) (Field, bool) {
	field := schema()[key]
	return field, field.Kind != ""
}

// Keys returns all supported setting paths in lexical order.
func Keys() []string {
	fields := schema()
	keys := make([]string, 0, len(fields))
	for key, field := range fields {
		if field.Kind != "" {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}
