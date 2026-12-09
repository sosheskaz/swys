package rpcmode_test

import (
	"errors"
	"io"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/rpcmode"
)

var errInvalid = errors.New("invalid test options")

func newFlags() *pflag.FlagSet {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rpcmode.AddFlags(flags, rpcmode.Usage{List: "list usage", Describe: "describe usage", Template: "template usage"})
	return flags
}

func parseFlags(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	flags := newFlags()
	require.NoError(t, flags.Parse(args))
	return flags
}

func TestSelectedReadsSelectorValues(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		args     []string
		want     rpcmode.Mode
		conflict bool
	}{
		{name: "no selector invokes", want: rpcmode.Invoke},
		{name: "list", args: []string{"--list"}, want: rpcmode.List},
		{name: "explicit true", args: []string{"--list=true"}, want: rpcmode.List},
		{name: "describe", args: []string{"--describe"}, want: rpcmode.Describe},
		{name: "template", args: []string{"--template"}, want: rpcmode.Template},
		{name: "explicit false does not conflict", args: []string{"--list=false", "--describe"}, want: rpcmode.Describe},
		{name: "last value wins", args: []string{"--template", "--template=false"}, want: rpcmode.Invoke},
		{name: "two selectors conflict", args: []string{"--list", "--describe"}, conflict: true},
		{name: "three selectors conflict", args: []string{"--list", "--describe", "--template"}, conflict: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			mode, err := rpcmode.Selected(parseFlags(t, test.args...), errInvalid)
			if test.conflict {
				require.ErrorIs(t, err, errInvalid)
				assert.ErrorContains(t, err, "--list, --describe, and --template are mutually exclusive")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, mode)
		})
	}
}

func TestSelectorsLeaveTheTargetPositional(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--template", "pkg.Svc/Method"},
		{"pkg.Svc/Method", "--template"},
	} {
		flags := parseFlags(t, args...)
		mode, err := rpcmode.Selected(flags, errInvalid)
		require.NoError(t, err)
		assert.Equal(t, rpcmode.Template, mode, "args %q", args)
		assert.Equal(t, []string{"pkg.Svc/Method"}, flags.Args(), "args %q", args)
	}

	err := newFlags().Parse([]string{"--template=pkg.Svc/Method"})
	require.ErrorIs(t, err, rpcmode.ErrSelectorValue)
	assert.EqualError(t, err,
		`invalid argument "pkg.Svc/Method" for "--template" flag: must be true or false; pass the target as an argument instead`)
}

// Help, completion preflight, and GetBool callers detect booleans by type and NoOptDefVal.
func TestSelectorsBehaveAsBooleanFlags(t *testing.T) {
	t.Parallel()
	flags := newFlags()
	usages := flags.FlagUsages()
	for _, name := range []string{rpcmode.ListFlagName, rpcmode.DescribeFlagName, rpcmode.TemplateFlagName} {
		flag := flags.Lookup(name)
		require.NotNil(t, flag, name)
		assert.Equal(t, "true", flag.NoOptDefVal, name)
		assert.Contains(t, usages, "--"+name+"[=true|false]", name)
	}
	require.NoError(t, flags.Parse([]string{"--describe"}))
	enabled, err := flags.GetBool(rpcmode.DescribeFlagName)
	require.NoError(t, err)
	assert.True(t, enabled)
}

func TestArgsAssignsEndpointAndTarget(t *testing.T) {
	t.Parallel()
	endpoint := rpcmode.Positionals{Endpoint: "host:443", HasEndpoint: true}
	target := rpcmode.Positionals{Target: "pkg.Svc", HasTarget: true}
	both := rpcmode.Positionals{Endpoint: "host:443", Target: "pkg.Svc", HasEndpoint: true, HasTarget: true}
	for _, test := range []struct {
		name    string
		args    []string
		want    rpcmode.Positionals
		mode    rpcmode.Mode
		offline bool
	}{
		{name: "no arguments", want: rpcmode.Positionals{}},
		{name: "one argument is the endpoint", args: []string{"host:443"}, want: endpoint},
		{name: "discovery still needs an endpoint", args: []string{"host:443"}, mode: rpcmode.List, want: endpoint},
		{name: "offline invocation keeps the endpoint", args: []string{"host:443"}, offline: true, want: endpoint},
		{name: "offline list reads the target", args: []string{"pkg.Svc"}, mode: rpcmode.List, offline: true, want: target},
		{name: "offline describe reads the target", args: []string{"pkg.Svc"}, mode: rpcmode.Describe, offline: true, want: target},
		{name: "offline template reads the target", args: []string{"pkg.Svc"}, mode: rpcmode.Template, offline: true, want: target},
		{name: "two arguments", args: []string{"host:443", "pkg.Svc"}, mode: rpcmode.List, want: both},
		{name: "offline with both", args: []string{"host:443", "pkg.Svc"}, mode: rpcmode.Describe, offline: true, want: both},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, rpcmode.Args(test.args, test.mode, test.offline))
		})
	}
}

func TestTargetChecksEachMode(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		target  string
		want    string
		wantErr string
		mode    rpcmode.Mode
		present bool
	}{
		{name: "invoke without target", mode: rpcmode.Invoke},
		{name: "invoke keeps method", mode: rpcmode.Invoke, target: "pkg.Svc/M", present: true, want: "pkg.Svc/M"},
		{name: "empty target", mode: rpcmode.Invoke, present: true, wantErr: "SERVICE/METHOD must not be empty"},
		{name: "list without target", mode: rpcmode.List},
		{name: "list service", mode: rpcmode.List, target: "pkg.Svc", present: true, want: "pkg.Svc"},
		{name: "list rejects empty service", mode: rpcmode.List, present: true, wantErr: "SERVICE must not be empty"},
		{
			name: "list points a method elsewhere", mode: rpcmode.List, target: "pkg.Svc/M", present: true,
			wantErr: `--list takes a SERVICE, but "pkg.Svc/M" names a method; use --describe or --template instead`,
		},
		{name: "list rejects other slashes", mode: rpcmode.List, target: "https://h/api/", present: true, wantErr: `--list takes a SERVICE, not "https://h/api/"`},
		{name: "describe requires target", mode: rpcmode.Describe, wantErr: "--describe requires a SYMBOL argument"},
		{name: "describe rejects empty symbol", mode: rpcmode.Describe, present: true, wantErr: "SYMBOL must not be empty"},
		{name: "describe keeps full name", mode: rpcmode.Describe, target: "pkg.Msg", present: true, want: "pkg.Msg"},
		{name: "describe reads method spelling", mode: rpcmode.Describe, target: "pkg.Svc/M", present: true, want: "pkg.Svc.M"},
		{name: "describe reads procedure spelling", mode: rpcmode.Describe, target: "/pkg.Svc/M", present: true, want: "pkg.Svc.M"},
		{
			name: "describe rejects other slashes", mode: rpcmode.Describe, target: "pkg/Svc/M", present: true,
			wantErr: `--describe "pkg/Svc/M" must be a SYMBOL or SERVICE/METHOD`,
		},
		{
			name: "describe rejects missing method", mode: rpcmode.Describe, target: "pkg.Svc/", present: true,
			wantErr: `--describe "pkg.Svc/" must be a SYMBOL or SERVICE/METHOD`,
		},
		{
			name: "describe rejects missing service", mode: rpcmode.Describe, target: "//M", present: true,
			wantErr: `--describe "//M" must be a SYMBOL or SERVICE/METHOD`,
		},
		{
			name: "describe rejects a service-only procedure", mode: rpcmode.Describe, target: "/pkg.Svc", present: true,
			wantErr: `--describe "/pkg.Svc" must be a SYMBOL or SERVICE/METHOD`,
		},
		{name: "template requires target", mode: rpcmode.Template, wantErr: "--template requires a SERVICE/METHOD argument"},
		{name: "template keeps method", mode: rpcmode.Template, target: "/pkg.Svc/M", present: true, want: "/pkg.Svc/M"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := rpcmode.Target(test.mode, test.target, test.present, errInvalid)
			if test.wantErr != "" {
				require.ErrorIs(t, err, errInvalid)
				// The whole message, so a hint cannot be appended unnoticed.
				assert.EqualError(t, err, errInvalid.Error()+": "+test.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestHiddenForCompletion(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		target string
		args   []string
		want   []string
	}{
		{name: "nothing enabled"},
		{name: "enabled selector hides the others", args: []string{"--describe"}, want: []string{"list", "template"}},
		{name: "explicit false hides nothing", args: []string{"--list=false"}},
		{name: "method target hides list", target: "pkg.Svc/M", want: []string{"list"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, test.want, rpcmode.HiddenForCompletion(parseFlags(t, test.args...), test.target))
		})
	}
}
