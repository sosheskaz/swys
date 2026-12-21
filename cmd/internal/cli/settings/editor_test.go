package settings

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/sosheskaz/swys/cmd/internal/cli/interrupt"
	"github.com/sosheskaz/swys/internal/config"
)

func TestInterruptedEditReportsRecoveryPath(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	c := &cobra.Command{Use: "edit"}
	c.SetContext(ctx)
	var diagnostics bytes.Buffer
	c.SetErr(&diagnostics)
	AddFlags(c)
	target := filepath.Join(t.TempDir(), "settings.toml")
	require.NoError(t, c.PersistentFlags().Set("config", target))
	c.Flags().Bool("lock", true, "")
	require.NoError(t, c.Flags().Set("lock", "true"))
	var draft string
	err := NewManager().Edit(c, config.Editor{Run: func(name string) error {
		draft = name
		t.Cleanup(func() { require.NoError(t, os.RemoveAll(filepath.Dir(name))) })
		require.NoError(t, os.WriteFile(name, []byte("http.timeout='1s'"), 0o600))
		cancel(interrupt.NewError(os.Interrupt))
		return ctx.Err()
	}})
	require.ErrorIs(t, err, context.Canceled)
	require.NoFileExists(t, target)
	require.FileExists(t, draft)
	require.Contains(t, diagnostics.String(), draft)
	require.Contains(t, diagnostics.String(), "config edit --resume ")
}
