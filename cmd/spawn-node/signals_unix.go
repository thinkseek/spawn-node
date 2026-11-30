//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func defaultRunSignalSource() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGHUP)
	return ch, func() { signal.Stop(ch) }
}

func isDrainOnlySignal(sig os.Signal) bool {
	return sig == syscall.SIGUSR1
}

// isReloadSignal: SIGHUP (systemd ExecReload) reloads --config in place.
func isReloadSignal(sig os.Signal) bool {
	return sig == syscall.SIGHUP
}
