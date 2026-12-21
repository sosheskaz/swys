package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/internal/config"
)

type sources struct {
	file *config.Config
	env  func(string) (string, bool)
}

func bypass(cmd *cobra.Command) bool {
	f := cmd.Flag(bypassFlag)
	return f != nil && f.Value.String() == "true"
}

func (m *Manager) selectedPath(cmd *cobra.Command) (string, bool, error) {
	if f := cmd.Flag(configFlag); f != nil && f.Changed {
		if f.Value.String() == "" || bypass(cmd) {
			return "", true, fmt.Errorf("%w: --config requires a path and cannot accompany --no-config", errInvalid)
		}
		return f.Value.String(), true, nil
	}
	if m.ambient && !bypass(cmd) {
		if path, ok := m.lookup("SWYS_CONFIG"); ok {
			if path == "" {
				return "", true, fmt.Errorf("%w: SWYS_CONFIG requires a path", errInvalid)
			}
			return path, true, nil
		}
	}
	path, err := config.DefaultPath()
	return path, false, err
}

// Path returns the chosen location without opening the file.
func (m *Manager) Path(cmd *cobra.Command) (string, error) {
	path, _, err := m.selectedPath(cmd)
	return path, err
}

func (m *Manager) load(cmd *cobra.Command) (sources, error) {
	var s sources
	if bypass(cmd) || !m.ambient && !cmd.Flag(configFlag).Changed {
		if bypass(cmd) && cmd.Flag(configFlag).Changed {
			return s, fmt.Errorf("%w: --config and --no-config conflict", errInvalid)
		}
		return s, nil
	}
	if m.ambient {
		s.env = m.lookup
	}
	path, explicit, err := m.selectedPath(cmd)
	if err != nil {
		if !explicit {
			return s, nil
		}
		return s, err
	}
	data, err := m.read(path)
	if !explicit && errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.file, err = config.Decode(data)
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, protectConfig(cmd, path)
}

// Layer is a supplied default and its origin, before invocation-specific rules.
type Layer struct {
	Source string `json:"source"`
	Value  string `json:"value"`
	shared bool
}

// visit calls yield in precedence order, stopping as soon as the caller has
// enough information. Only inspection needs to keep the shadowed sources.
func (s sources) visit(b binding, yield func(Layer) bool) {
	keys := [2]string{b.key, b.fallback()}
	if s.env != nil {
		for _, key := range keys {
			if key == "" {
				break
			}
			name := envName(key)
			if value, ok := s.env(name); ok && !yield(Layer{shared: key != b.key, Source: name, Value: value}) {
				return
			}
		}
	}
	if s.file != nil {
		for _, key := range keys {
			if key == "" {
				break
			}
			field, _ := config.Lookup(key)
			if v, ok := field.Get(s.file); ok && !yield(Layer{shared: key != b.key, Source: "file " + key, Value: v}) {
				return
			}
		}
	}
}

func (s sources) winner(b binding) (Layer, bool) {
	var value Layer
	s.visit(b, func(layer Layer) bool { value = layer; return false })
	return value, value.Source != ""
}

// Shared settings must be valid across all their consumers, even if the
// selected command accepts additional values such as PEM or raw bytes.
func (b binding) parseLayer(l Layer) (any, error) {
	if l.shared {
		return sharedBinding(b.fallback()).parse(l.Value)
	}
	return b.parse(l.Value)
}

func (b binding) parse(value string) (any, error) {
	var result any = value
	switch b.kind() {
	case boolKind:
		v, err := strconv.ParseBool(value)
		if err != nil {
			return nil, fmt.Errorf("%w: expected a boolean, got %q", errInvalid, value)
		}
		result = v
	case intKind:
		v, err := strconv.Atoi(value)
		if err != nil {
			return nil, fmt.Errorf("%w: expected a decimal integer, got %q", errInvalid, value)
		}
		result = v
	case durationKind:
		d, err := time.ParseDuration(value)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("%w: expected a nonnegative duration, got %q", errInvalid, value)
		}
	}
	if isEncoding(b.rule.Name) && !encoding.Has(value) {
		return nil, fmt.Errorf("%w: expected one of %v, got %q", errInvalid, encoding.Names(), value)
	}
	if values := b.rule.Choices; len(values) > 0 && !slices.Contains(values, value) {
		return nil, fmt.Errorf("%w: expected one of %v, got %q", errInvalid, values, value)
	}
	if b.rule.Validate != nil {
		if err := b.rule.Validate(value); err != nil {
			if b.kind() == intKind {
				return nil, fmt.Errorf("%w, got %q", err, value)
			}
			return nil, err
		}
	}
	return result, nil
}

func (m *Manager) apply(cmd *cobra.Command) error {
	s, err := m.load(cmd)
	if err != nil || (s.file == nil && s.env == nil) {
		return err
	}
	visit := func(b binding) error {
		return s.applyBinding(cmd, b)
	}
	if styleErr := visit(globalStyle(cmd)); styleErr != nil {
		return styleErr
	}
	return m.commands[cmd].visit(cmd, cmd.Flags(), visit)
}

func (s sources) applyBinding(cmd *cobra.Command, b binding) error {
	if b.flag.Changed {
		return nil
	}
	var err error
	s.visit(b, func(layer Layer) bool {
		if !b.applicable(cmd) {
			return false
		}
		if layer.shared && b.rule.FallbackApplicable != nil && !b.rule.FallbackApplicable(cmd) {
			return true
		}
		parsed, parseErr := b.parseLayer(layer)
		if parseErr != nil {
			err = fmt.Errorf("%s: %w", layer.Source, parseErr)
			return false
		}
		if b.rule.Accept != nil && !b.rule.Accept(cmd, layer.Value) {
			return true
		}
		// FlagSet.Set would mark this as explicit and alter Cobra's group checks.
		if setErr := b.flag.Value.Set(fmt.Sprint(parsed)); setErr != nil {
			err = fmt.Errorf("%s: %w", layer.Source, setErr)
			return false
		}
		if b.flag.Annotations == nil {
			b.flag.Annotations = make(map[string][]string)
		}
		b.flag.Annotations[configuredAnnotation] = []string{layer.Source}
		return false
	})
	return err
}
