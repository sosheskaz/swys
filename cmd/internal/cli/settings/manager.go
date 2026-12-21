// Package settings links a single Cobra tree to SwYS configuration sources.
package settings

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/internal/config"
)

const (
	durationKind         = "duration"
	boolKind             = "bool"
	stringKind           = "string"
	intKind              = "int"
	configFlag           = "config"
	bypassFlag           = "no-config"
	styleFlag            = "style"
	encodingFlag         = "encoding"
	configuredAnnotation = "swys.config.source"
)

// Rule describes the configuration behavior that cannot be inferred from pflag.
// Applicable runs after earlier rules have been applied. Accept handles choices
// whose applicability also depends on the proposed value.
type Rule struct {
	Applicable func(*cobra.Command) bool
	// FallbackApplicable restricts the shared setting without disabling local overrides.
	FallbackApplicable func(*cobra.Command) bool
	Accept             func(*cobra.Command, string) bool
	Validate           func(string) error
	Name               string
	Fallback           string
	Builtin            string
	Description        string
	Choices            []string
	Integer            bool
}

type commandRules struct {
	checks   []func(func(string) string) error
	rules    []Rule
	explicit []string
}

// Manager is owned by one root command. Bindings are local to that tree.
type Manager struct {
	commands map[*cobra.Command]*commandRules
	lookup   func(string) (string, bool)
	read     func(string) ([]byte, error)
	catalog  map[string]binding
	ambient  bool
}

// NewManager creates a manager without reading any configuration sources.
func NewManager() *Manager {
	return &Manager{commands: make(map[*cobra.Command]*commandRules), lookup: os.LookupEnv, read: config.Read, ambient: true}
}

// WithoutAmbient disables implicit files and environment overrides.
func (m *Manager) WithoutAmbient() { m.ambient = false }

func (m *Manager) group(cmd *cobra.Command) *commandRules {
	if m.commands[cmd] == nil {
		m.commands[cmd] = &commandRules{}
	}
	return m.commands[cmd]
}

// Register associates defaultable flags with the command that owns them.
func (m *Manager) Register(cmd *cobra.Command, rules ...Rule) {
	group := m.group(cmd)
	if group.rules == nil {
		group.rules = rules
		return
	}
	group.rules = append(group.rules, rules...)
}

// Explicit classifies flags that may only be supplied on the command line.
func (m *Manager) Explicit(cmd *cobra.Command, names ...string) {
	group := m.group(cmd)
	group.explicit = append(group.explicit, names...)
}

// Check registers an additional cross-setting check for configuration edits
// and validation. Operational validation remains with the command.
func (m *Manager) Check(cmd *cobra.Command, check func(func(string) string) error) {
	group := m.group(cmd)
	group.checks = append(group.checks, check)
}

// Configured distinguishes an applied default from a flag explicitly supplied
// on the command line and from the built-in default.
func Configured(cmd *cobra.Command, name string) bool {
	f := cmd.Flags().Lookup(name)
	return f != nil && len(f.Annotations[configuredAnnotation]) != 0
}

// AddFlags also supplies the flags needed on disposable completion probes.
func AddFlags(root *cobra.Command) {
	flags := root.PersistentFlags()
	flags.String(configFlag, "", "read defaults from this TOML file (overrides SWYS_CONFIG)")
	flags.Bool(bypassFlag, false, "ignore the configuration file and SWYS setting overrides")
}

// Bind installs the resolver before the command's original argument validation.
// Cobra parses flags and handles --help and --version before calling Args.
func (m *Manager) Bind(cmd *cobra.Command) {
	m.group(cmd)
	original := cmd.Args
	cmd.Args = func(c *cobra.Command, args []string) error {
		if c.Name() != "http" || len(args) != 0 {
			if err := m.apply(c); err != nil {
				return err
			}
		}
		if original != nil {
			return original(c, args)
		}
		return nil
	}
}

type binding struct {
	flag *pflag.Flag
	rule *Rule
	key  string
}

func (b binding) fallback() string {
	if b.flag == nil || b.rule.Fallback != "" {
		return b.rule.Fallback
	}
	switch b.rule.Name {
	case "format":
		return globalFormat
	case encodingFlag:
		return globalEncoding
	case "input-encoding":
		return globalInputEncoding
	case "verbose":
		return globalVerbose
	default:
		return ""
	}
}

func (b binding) kind() string {
	if b.rule.Integer {
		return intKind
	}
	if b.flag == nil {
		return sharedDefaults[b.key].kind
	}
	return b.flag.Value.Type()
}

func (b binding) builtin() string {
	if b.rule.Builtin != "" {
		return b.rule.Builtin
	}
	if b.flag == nil {
		return "unset"
	}
	return b.flag.DefValue
}

func (b binding) description() string {
	s := b.rule.Description
	if s == "" {
		s = b.flag.Usage
	}
	if s == "" {
		return s
	}
	s = strings.ToUpper(s[:1]) + s[1:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func isEncoding(name string) bool {
	return name == encodingFlag || strings.HasSuffix(name, "-encoding")
}

func (b binding) applicable(cmd *cobra.Command) bool {
	if b.rule.Applicable != nil {
		return b.rule.Applicable(cmd)
	}
	if source, ok := strings.CutSuffix(b.rule.Name, "-encoding"); ok && source != "input" {
		f := cmd.Flags().Lookup(source)
		return f != nil && f.Value.String() != ""
	}
	return true
}

func (b binding) choices() []string {
	if isEncoding(b.rule.Name) {
		return encoding.Names()
	}
	if b.kind() == boolKind {
		return []string{"true", "false"}
	}
	return b.rule.Choices
}

// Only enumerate common encoding flags for the selected command or when the
// complete catalog is requested. Persistent HTTP flags live on the leaf itself.
func (group *commandRules) visit(cmd *cobra.Command, flags *pflag.FlagSet, visit func(binding) error) error {
	prefix := strings.ReplaceAll(strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" "), " ", ".") + "."
	for i := range group.rules {
		r := &group.rules[i]
		f := flags.Lookup(r.Name)
		if f == nil {
			return fmt.Errorf("%w: missing flag %s%s", errInvalid, prefix, r.Name)
		}
		if err := visit(binding{key: prefix + r.Name, flag: f, rule: r}); err != nil {
			return err
		}
	}
	var err error
	flags.VisitAll(func(f *pflag.Flag) {
		if err != nil || !isEncoding(f.Name) || slices.ContainsFunc(group.rules, func(r Rule) bool { return r.Name == f.Name }) {
			return
		}
		err = visit(binding{key: prefix + f.Name, flag: f, rule: &Rule{Name: f.Name}})
	})
	return err
}

func globalStyle(cmd *cobra.Command) binding {
	return binding{
		key:  "global.style",
		flag: cmd.Root().PersistentFlags().Lookup(styleFlag),
		rule: &Rule{Name: styleFlag, Choices: []string{"auto", "plain", "rich"}},
	}
}

var errInvalid = errors.New("invalid configuration")

func envName(key string) string {
	return "SWYS_" + strings.Map(func(r rune) rune {
		switch {
		case r == '.' || r == '-':
			return '_'
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		default:
			return r
		}
	}, key)
}
