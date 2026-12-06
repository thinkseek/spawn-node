//go:build !unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func defaultRunSignalSource() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch, func() { signal.Stop(ch) }
}

func isDrainOnlySignal(os.Signal) bool {
	return false
}

func isReloadSignal(os.Signal) bool {
	return false
}

func isHandoverSignal(os.Signal) bool {
	return false
}
