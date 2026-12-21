package commandio

import (
	"context"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/sosheskaz/swys/cmd/internal/cli/encoding"
	"github.com/sosheskaz/swys/cmd/internal/cli/flagcompletion"
	"github.com/sosheskaz/swys/cmd/internal/cli/presentation"
	"github.com/sosheskaz/swys/cmd/internal/cli/settings"
)

// DestinationBehavior customizes how an output destination is secured and prepared.
type DestinationBehavior struct {
	Sensitive func(*cobra.Command) (bool, error)
	// Prepare may open a companion output before either destination is changed.
	// The file identity is nil for a non-file stdout writer.
	Prepare func(*cobra.Command, os.FileInfo) (io.Closer, error)
	// DeferredContext scopes opening and writing a streaming destination to its operation.
	DeferredContext func() context.Context
}

// Behavior describes the command-specific work around the shared I/O lifecycle.
// Registration is bound to a Cobra command instance, so a fresh root tree owns
// fresh behavior and prepared state.
type Behavior struct {
	BeforeIO     func(*cobra.Command, []string) (func(error) error, error)
	Validate     func(*cobra.Command) error
	Prepare      func(*cobra.Command, io.Reader) ([]byte, error)
	PrepareInput func(*cobra.Command) error
	Destination  *DestinationBehavior
	// UsesStdin reports conditional payload or artifact selection. By default a
	// command accepting --input reads stdin when no input file is selected.
	UsesStdin             func(*cobra.Command) bool
	OutputEncoder         func(string) (encoding.OutputEncoder, error)
	SkipIOIf              func(*cobra.Command, []string) bool
	SkipIO                bool
	InputPrepared         bool
	ClearInheritedStreams bool
	SupportsInput         bool
	SupportsOutput        bool
}

func (behavior *Behavior) destination() DestinationBehavior {
	if behavior == nil || behavior.Destination == nil {
		return DestinationBehavior{}
	}
	return *behavior.Destination
}

// Lifecycle binds command-specific behavior to one Cobra command tree.
type Lifecycle struct {
	Settings        *settings.Manager
	behaviors       map[*cobra.Command]Behavior
	completions     []func(*cobra.Command, []string)
	FlagCompletions flagcompletion.Mode
}

// RegisterCompletion adds a callback run before shell completion.
func (lifecycle *Lifecycle) RegisterCompletion(prepare func(*cobra.Command, []string)) {
	lifecycle.completions = append(lifecycle.completions, prepare)
}

// PrepareCompletion runs the tree's registered completion callbacks.
func (lifecycle *Lifecycle) PrepareCompletion(command *cobra.Command, args []string) {
	for _, prepare := range lifecycle.completions {
		prepare(command, args)
	}
}

// NewLifecycle creates behavior storage for a fresh command tree.
func NewLifecycle() *Lifecycle {
	return &Lifecycle{Settings: settings.NewManager(), behaviors: make(map[*cobra.Command]Behavior)}
}

// Register associates one command with its validation and I/O preparation.
func (lifecycle *Lifecycle) Register(command *cobra.Command, behavior Behavior) {
	if _, exists := lifecycle.behaviors[command]; exists {
		panic("command I/O behavior already registered")
	}
	lifecycle.behaviors[command] = behavior
}

// Behavior returns the behavior registered for command, if any.
func (lifecycle *Lifecycle) Behavior(command *cobra.Command) (Behavior, bool) {
	behavior, ok := lifecycle.behaviors[command]
	return behavior, ok
}

// PreRun applies the registered command behavior before opening output.
func (lifecycle *Lifecycle) PreRun(command *cobra.Command, args []string) error {
	restore, err := presentation.Resolve(command)
	if err != nil {
		return err
	}
	err = lifecycle.preRun(command, args)
	if !AppendCleanup(command, restore) {
		restore()
	}
	return err
}

// ValidateIO applies the shared I/O option checks that precede a registered
// command's operational preparation, without opening files.
func (lifecycle *Lifecycle) ValidateIO(command *cobra.Command) error {
	behavior, registered := lifecycle.Behavior(command)
	if !registered {
		return nil
	}
	if err := lifecycle.validateIOCapabilities(command); err != nil {
		return err
	}
	_, err := readIOSetup(command, &behavior)
	return err
}

func (lifecycle *Lifecycle) preRun(command *cobra.Command, args []string) error {
	if lifecycle.prepareShellCompletion(command, args) {
		return nil
	}
	lifecycle.PrepareCompletion(command, args)
	behavior, registered := lifecycle.Behavior(command)
	if !registered {
		return Configure(command, nil)
	}
	skipIO := behavior.SkipIO || behavior.SkipIOIf != nil && behavior.SkipIOIf(command, args)
	if !skipIO {
		if err := lifecycle.validateIOCapabilities(command); err != nil {
			return err
		}
	}
	var setup *ioSetup
	if behavior.BeforeIO != nil && !skipIO {
		// Operational preparation may consume input or make network requests.
		// Reject common I/O options before it starts, without opening files.
		preflight, err := readIOSetup(command, &behavior)
		if err != nil {
			return err
		}
		setup = &preflight
	}
	var afterConfigure func(error) error
	if behavior.BeforeIO != nil {
		var err error
		afterConfigure, err = setup.beforeIO(command, args, &behavior)
		if err != nil {
			return err
		}
	}
	if skipIO {
		if afterConfigure != nil {
			return afterConfigure(nil)
		}
		return nil
	}
	err := configureCommandIOWithBehavior(command, &behavior, setup)
	if afterConfigure != nil {
		return afterConfigure(err)
	}
	return err
}
