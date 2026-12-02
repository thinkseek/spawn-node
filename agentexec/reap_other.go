//go:build !linux

package agentexec

// quiesceChildren needs a PID namespace of the jail's own (Linux): there
// is none here.
func quiesceChildren() error { return nil }
