//go:build unix

package help

import (
	"os"
	"syscall"
)

// Signal only the direct pager so its wrapper can clean up its own children.
const pagerShutdownSignal = syscall.SIGTERM

func guidePagerInterruptSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGQUIT}
}

func guidePagerTerminationSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM, syscall.SIGHUP}
}
