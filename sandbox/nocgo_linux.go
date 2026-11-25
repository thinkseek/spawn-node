//go:build linux && cgo

// spawn-node must be built with CGO_ENABLED=0 on Linux. The capability drop
// (dropAllCaps, allThreads) uses syscall.AllThreadsSyscall, which returns
// ENOTSUP whenever runtime/cgo is linked, and a native Linux build links it
// by default through net and os/user. Such a binary would end every job
// wrapper_error: cap_drop_failed (a strike each, DEGRADED after three), so
// it is refused at compile time instead:
//
//	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath ./cmd/spawn-node
package sandbox

// The compiler's "undefined: ..." for this name is the message.
const _ = spawn_node_needs_CGO_ENABLED_0_on_Linux_because_syscall_AllThreadsSyscall_returns_ENOTSUP_when_cgo_is_linked
