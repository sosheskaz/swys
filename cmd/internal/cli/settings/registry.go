package settings

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/pflag"

	"github.com/sosheskaz/swys/internal/config"
)

// CheckRegistry checks the link between the finished flag tree and the file
// schema. Keep this inventory walk off the ordinary invocation path.
func (m *Manager) CheckRegistry() error {
	bindings := m.bindings()
	var errs []error
	env := make(map[string]string, len(bindings))
	declared := make(map[*pflag.Flag]string, len(bindings))
	for key, b := range bindings {
		field, ok := config.Lookup(key)
		kind := b.kind()
		if kind == durationKind {
			kind = stringKind
		}
		if !ok || field.Kind != kind {
			errs = append(errs, fmt.Errorf("%w: %s expects %s, schema declares %q", errInvalid, key, kind, field.Kind))
		}
		name := envName(key)
		if other, exists := env[name]; exists {
			errs = append(errs, fmt.Errorf("%w: %s and %s share %s", errInvalid, key, other, name))
		}
		env[name] = key
		if fallback := b.fallback(); fallback != "" {
			if shared, exists := bindings[fallback]; !exists || shared.flag != nil || shared.kind() != b.kind() {
				errs = append(errs, fmt.Errorf("%w: %s has invalid fallback %s", errInvalid, key, fallback))
			}
		}
		declared[b.flag] = key
	}
	for _, key := range config.Keys() {
		if _, ok := bindings[key]; !ok {
			errs = append(errs, fmt.Errorf("%w: no binding for %s", errInvalid, key))
		}
	}
	return errors.Join(append(errs, m.checkClassification(declared))...)
}

func (m *Manager) checkClassification(declared map[*pflag.Flag]string) error {
	var errs []error
	for cmd, group := range m.commands {
		flags := cmd.LocalFlags()
		for _, name := range group.explicit {
			if flags.Lookup(name) == nil {
				errs = append(errs, fmt.Errorf("%w: unknown explicit flag %s --%s", errInvalid, cmd.CommandPath(), name))
			}
		}
		flags.VisitAll(func(f *pflag.Flag) {
			if f.Name != "help" && (declared[f] != "") == slices.Contains(group.explicit, f.Name) {
				errs = append(errs, fmt.Errorf("%w: classify %s --%s exactly once", errInvalid, cmd.CommandPath(), f.Name))
			}
		})
	}
	return errors.Join(errs...)
}
