// Package rpcmode selects what an RPC command does with its target argument.
//
// The selectors are booleans so that a target is always a positional argument:
// adding --describe or --template to an invocation line keeps the method in
// place and changes only what the command does with it.
package rpcmode

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
)

// Mode is what an RPC command does with its target.
type Mode uint8

const (
	// Invoke calls the target method; without a target it lists services.
	Invoke Mode = iota
	// List lists services, or the methods of the target service.
	List
	// Describe prints the descriptor of the target symbol.
	Describe
	// Template prints an editable request for the target method.
	Template
)

// Selector flag names shared by the RPC command families.
const (
	ListFlagName     = "list"
	DescribeFlagName = "describe"
	TemplateFlagName = "template"
)

// ErrSelectorValue reports a value attached to a selector, such as
// --template=SERVICE/METHOD, which named the target before selectors became
// booleans.
var ErrSelectorValue = errors.New("must be true or false; pass the target as an argument instead")

var selectors = [...]struct {
	name string
	mode Mode
}{
	{name: ListFlagName, mode: List},
	{name: DescribeFlagName, mode: Describe},
	{name: TemplateFlagName, mode: Template},
}

// Discovery reports whether the mode reads a schema instead of calling a method.
func (mode Mode) Discovery() bool { return mode != Invoke }

// FlagName returns the selector that enables the mode, or "" for Invoke.
func (mode Mode) FlagName() string {
	for _, selector := range selectors {
		if selector.mode == mode {
			return selector.name
		}
	}
	return ""
}

// Usage holds a family's help text for each selector.
type Usage struct {
	List, Describe, Template string
}

func (usage Usage) text(mode Mode) string {
	switch mode {
	case List:
		return usage.List
	case Describe:
		return usage.Describe
	case Template:
		return usage.Template
	case Invoke:
		return ""
	}
	return ""
}

// AddFlags registers the selectors on a family's flag set.
func AddFlags(flags *pflag.FlagSet, usage Usage) {
	for _, selector := range selectors {
		flag := flags.VarPF(&selectorValue{}, selector.name, "", usage.text(selector.mode))
		// pflag also infers this from IsBoolFlag; stating it keeps a bare
		// selector from consuming the target that follows it.
		flag.NoOptDefVal = "true"
	}
}

// Selected returns the enabled mode, or Invoke when no selector is enabled.
// Enabling more than one selector is an error wrapped with invalid. An
// explicit false value neither selects a mode nor conflicts.
func Selected(flags *pflag.FlagSet, invalid error) (Mode, error) {
	enabled := enabledModes(flags)
	switch len(enabled) {
	case 0:
		return Invoke, nil
	case 1:
		return enabled[0], nil
	default:
		return Invoke, fmt.Errorf("%w: --%s, --%s, and --%s are mutually exclusive",
			invalid, ListFlagName, DescribeFlagName, TemplateFlagName)
	}
}

func enabledModes(flags *pflag.FlagSet) []Mode {
	enabled := make([]Mode, 0, len(selectors))
	for _, selector := range selectors {
		if flag := flags.Lookup(selector.name); flag != nil && flag.Value.String() == "true" {
			enabled = append(enabled, selector.mode)
		}
	}
	return enabled
}

// Positionals holds an RPC command line's endpoint and target arguments.
type Positionals struct {
	Endpoint    string
	Target      string
	HasEndpoint bool
	HasTarget   bool
}

// Args assigns the positional arguments, at most two; callers enforce that
// limit during completion as well as execution. Two are the endpoint and then
// the target. A single argument is the endpoint, except with an offline schema
// in a discovery mode: discovery then needs no endpoint, so the argument is
// the target. The rule reads only flags and the argument count, never an
// argument's content.
func Args(args []string, mode Mode, offline bool) Positionals {
	switch {
	case len(args) >= 2:
		return Positionals{Endpoint: args[0], Target: args[1], HasEndpoint: true, HasTarget: true}
	case len(args) == 1 && offline && mode.Discovery():
		return Positionals{Target: args[0], HasTarget: true}
	case len(args) == 1:
		return Positionals{Endpoint: args[0], HasEndpoint: true}
	default:
		return Positionals{}
	}
}

// Target checks the target argument for mode before any I/O and returns the
// name a schema lookup expects. Invocation and template targets return
// unchanged because each family owns its method-selector grammar; a family
// that resolves the method elsewhere, such as from a procedure URL, passes it
// as a present target. A description also accepts a method's invocation
// spelling, SERVICE/METHOD or /SERVICE/METHOD, as its full name
// SERVICE.METHOD.
func Target(mode Mode, target string, present bool, invalid error) (string, error) {
	if present && target == "" {
		return "", fmt.Errorf("%w: %s must not be empty", invalid, argument(mode))
	}
	switch mode {
	case Invoke:
		return target, nil
	case List:
		return listedService(target, invalid)
	case Describe:
		if !present {
			return "", missingTarget(mode, invalid)
		}
		return describedName(target, invalid)
	case Template:
		if !present {
			return "", missingTarget(mode, invalid)
		}
		return target, nil
	}
	return target, nil
}

func argument(mode Mode) string {
	switch mode {
	case List:
		return "SERVICE"
	case Describe:
		return "SYMBOL"
	case Invoke, Template:
		return "SERVICE/METHOD"
	}
	return "SERVICE/METHOD"
}

func missingTarget(mode Mode, invalid error) error {
	return fmt.Errorf("%w: --%s requires a %s argument", invalid, mode.FlagName(), argument(mode))
}

// listedService rejects slashes, which protobuf full names never contain, and
// suggests a method selector only for input spelled as a method.
func listedService(target string, invalid error) (string, error) {
	if !strings.Contains(target, "/") {
		return target, nil
	}
	if _, _, ok := methodSpelling(target); ok {
		return "", fmt.Errorf("%w: --%s takes a SERVICE, but %q names a method; use --%s or --%s instead",
			invalid, ListFlagName, target, DescribeFlagName, TemplateFlagName)
	}
	return "", fmt.Errorf("%w: --%s takes a SERVICE, not %q", invalid, ListFlagName, target)
}

// describedName reads a method's invocation spelling as its full name.
func describedName(target string, invalid error) (string, error) {
	if !strings.Contains(target, "/") {
		return target, nil
	}
	service, method, ok := methodSpelling(target)
	if !ok {
		return "", fmt.Errorf("%w: --%s %q must be a SYMBOL or SERVICE/METHOD", invalid, DescribeFlagName, target)
	}
	return service + "." + method, nil
}

// methodSpelling splits SERVICE/METHOD or /SERVICE/METHOD. Protobuf full
// names never contain a slash, so the only slashes separate a service from
// one method. Without that separator, Cut leaves the method empty.
func methodSpelling(target string) (string, string, bool) {
	service, method, _ := strings.Cut(strings.TrimPrefix(target, "/"), "/")
	if service == "" || method == "" || strings.Contains(method, "/") {
		return "", "", false
	}
	return service, method, true
}

// HiddenForCompletion lists the selectors completion should not offer: the
// others once one is enabled, and --list beside a SERVICE/METHOD target.
// An explicit false value enables nothing, so the alternatives stay offered.
// Pass "" while the target is ambiguous: a lone argument may still be
// followed by one.
func HiddenForCompletion(flags *pflag.FlagSet, target string) []string {
	enabled := enabledModes(flags)
	hidden := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		conflicts := len(enabled) > 0 && !slices.Contains(enabled, selector.mode)
		if conflicts || (selector.mode == List && strings.Contains(target, "/")) {
			hidden = append(hidden, selector.name)
		}
	}
	return hidden
}

// selectorValue is a boolean flag whose error names the replacement for a
// selector value.
type selectorValue struct {
	enabled bool
}

// Set accepts a boolean and rejects anything else with ErrSelectorValue.
func (value *selectorValue) Set(text string) error {
	enabled, err := strconv.ParseBool(text)
	if err != nil {
		return ErrSelectorValue
	}
	value.enabled = enabled
	return nil
}

// String reports the selector's boolean value.
func (value *selectorValue) String() string { return strconv.FormatBool(value.enabled) }

// Type reports bool so help and pflag's GetBool treat selectors like other booleans.
func (*selectorValue) Type() string { return "bool" }

// IsBoolFlag lets a bare selector parse without consuming the next argument.
func (*selectorValue) IsBoolFlag() bool { return true }
