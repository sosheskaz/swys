package settings

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/internal/config"
)

// Entry describes a default independently of the operands of a future invocation.
type Entry struct {
	Key         string  `json:"key"`
	Env         string  `json:"env"`
	Description string  `json:"description"`
	Value       string  `json:"value"`
	Source      string  `json:"source"`
	Builtin     string  `json:"builtin"`
	Layers      []Layer `json:"layers"`
}

// Keys returns the canonical settings in stable order without reading a file.
func (m *Manager) Keys() []string { return config.Keys() }

func (m *Manager) bindings() map[string]binding {
	if m.catalog != nil {
		return m.catalog
	}
	m.catalog = make(map[string]binding)
	add := func(b binding) {
		if _, ok := m.catalog[b.key]; ok {
			panic("duplicate configuration binding " + b.key)
		}
		m.catalog[b.key] = b
	}
	for cmd, group := range m.commands {
		if _, ok := m.catalog["global.style"]; !ok {
			add(globalStyle(cmd))
		}
		if err := group.visit(cmd, cmd.LocalFlags(), func(b binding) error { add(b); return nil }); err != nil {
			panic(err)
		}
	}
	for key := range sharedDefaults {
		add(sharedBinding(key))
	}
	return m.catalog
}

func (m *Manager) find(key string) (binding, error) {
	b, ok := m.bindings()[key]
	if !ok {
		return binding{}, fmt.Errorf("%w: unknown key %q", errInvalid, key)
	}
	return b, nil
}

// Choices offers completions without consulting ambient sources.
func (m *Manager) Choices(key string) []string {
	b, ok := m.bindings()[key]
	if !ok {
		return nil
	}
	if b.kind() == durationKind {
		return []string{"0", "1s", "5s", "10s", "30s"}
	}
	return b.choices()
}

// entry also reports whether any source sets this key directly, even when
// a shared environment variable takes precedence over its file value.
func (s sources) entry(b binding) (Entry, bool, error) {
	e := Entry{Key: b.key, Env: envName(b.key), Description: b.description(), Builtin: b.builtin()}
	var direct bool
	s.visit(b, func(l Layer) bool {
		direct = direct || !l.shared
		e.Layers = append(e.Layers, l)
		return true
	})
	if len(e.Layers) > 0 {
		top := e.Layers[0]
		if _, err := b.parseLayer(top); err != nil {
			return Entry{}, false, fmt.Errorf("%s: %w", top.Source, err)
		}
	}
	e.Layers = append(e.Layers, Layer{Source: "built-in", Value: e.Builtin})
	e.Source, e.Value = e.Layers[0].Source, e.Layers[0].Value
	return e, direct, nil
}

// Get reports the sources of a single key in priority order.
func (m *Manager) Get(cmd *cobra.Command, key string) (Entry, error) {
	b, err := m.find(key)
	if err != nil {
		return Entry{}, err
	}
	s, err := m.load(cmd)
	if err != nil {
		return Entry{}, err
	}
	e, _, err := s.entry(b)
	return e, err
}

// List reports the catalog from a single file read, optionally restricted to
// keys explicitly set in the file or environment.
func (m *Manager) List(cmd *cobra.Command, overridesOnly bool) ([]Entry, error) {
	s, err := m.load(cmd)
	if err != nil {
		return nil, err
	}
	keys := m.Keys()
	out := make([]Entry, 0, len(keys))
	for _, key := range keys {
		b, findErr := m.find(key)
		if findErr != nil {
			return nil, findErr
		}
		e, direct, entryErr := s.entry(b)
		if entryErr != nil {
			return nil, entryErr
		}
		if !overridesOnly || direct {
			out = append(out, e)
		}
	}
	return out, nil
}

// Validate checks the file on its own, including shadowed values, and then the
// combined settings with environment overrides. It never runs a command.
func (m *Manager) Validate(cmd *cobra.Command) error {
	s, err := m.load(cmd)
	if err != nil {
		return err
	}
	if s.env != nil && s.file != nil {
		if fileErr := m.validate(sources{file: s.file}); fileErr != nil {
			return fileErr
		}
	}
	return m.validate(s)
}

func (m *Manager) validate(s sources) error {
	bindings := m.bindings()
	for _, key := range m.Keys() {
		b, ok := bindings[key]
		if !ok {
			return fmt.Errorf("%w: unbound setting %s", errInvalid, key)
		}
		if l, set := s.winner(b); set {
			if _, err := b.parseLayer(l); err != nil {
				return fmt.Errorf("%s: %w", l.Source, err)
			}
		}
	}
	return m.checkCombinations(s, "")
}

// A file with several invalid values must be repairable one edit at a time.
// Only recheck related constraints on edits. Validate checks all constraints.
func (m *Manager) checkCombinations(s sources, changed string) error {
	bindings := m.bindings()
	for cmd, group := range m.commands {
		if len(group.checks) == 0 {
			continue
		}
		prefix := strings.ReplaceAll(strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" "), " ", ".") + "."
		if changed != "" && !strings.HasPrefix(changed, prefix) {
			continue
		}
		for _, check := range group.checks {
			affected := changed == ""
			err := check(func(name string) string {
				affected = affected || prefix+name == changed
				b := bindings[prefix+name]
				if value, set := s.winner(b); set {
					return value.Value
				}
				return cmd.Flag(name).DefValue
			})
			if affected && err != nil {
				return fmt.Errorf("%s: %w", cmd.CommandPath(), err)
			}
		}
	}
	return nil
}

// Set parses one supplied value without merging ambient overrides into the file.
func (m *Manager) Set(cmd *cobra.Command, key, value string) error {
	b, err := m.find(key)
	if err != nil {
		return err
	}
	parsed, err := b.parse(value)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return m.update(cmd, b, parsed)
}

// Unset removes just the selected file binding.
func (m *Manager) Unset(cmd *cobra.Command, key string) error {
	b, err := m.find(key)
	if err != nil {
		return err
	}
	return m.update(cmd, b, nil)
}

func (m *Manager) editPath(cmd *cobra.Command) (string, error) {
	if bypass(cmd) {
		return "", fmt.Errorf("%w: cannot edit with --no-config", errInvalid)
	}
	if !m.ambient && !cmd.Flag(configFlag).Changed {
		return "", fmt.Errorf("%w: specify --config to edit a file", errInvalid)
	}
	return m.Path(cmd)
}

func configWriter(cmd *cobra.Command) config.Writer {
	return config.Writer{OnWait: func() error {
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "swys: waiting for the configuration writer lock (Ctrl-C to cancel)"); err != nil {
			return fmt.Errorf("report configuration lock wait: %w", err)
		}
		return nil
	}}
}

func (m *Manager) update(cmd *cobra.Command, b binding, value any) error {
	path, err := m.editPath(cmd)
	if err != nil {
		return err
	}
	return configWriter(cmd).Update(cmd.Context(), path, value != nil, func(data []byte) ([]byte, error) {
		if _, decodeErr := config.Decode(data); decodeErr != nil {
			return nil, decodeErr
		}
		candidate, editErr := config.Edit(data, b.key, value, b.description())
		if editErr != nil {
			return nil, editErr
		}
		file, decodeErr := config.Decode(candidate)
		if decodeErr != nil {
			return nil, decodeErr
		}
		if checkErr := m.checkCombinations(sources{file: file}, b.key); checkErr != nil {
			return nil, checkErr
		}
		return candidate, nil
	})
}
