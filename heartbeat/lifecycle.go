package heartbeat

import (
	"fmt"
	"sync"
	"time"
)

const (
	// DefaultDrainTimeout bounds how long `spawn-node run` waits for in-flight
	// jobs and pending result acknowledgements after receiving SIGUSR1/SIGTERM.
	DefaultDrainTimeout = 5 * time.Minute

	// ExitDrainTimeout is returned when graceful epoch drain exceeds its deadline
	// with running or unacknowledged leases remaining (distinct from ExitOK=0,
	// ExitStaleBoot=76, ExitRevoked=78).
	ExitDrainTimeout = 124
)

// WorkerState is the closed monotonic lifecycle state of a worker node daemon:
// Running -> Draining -> Stopped.
type WorkerState uint8

const (
	WorkerRunning WorkerState = iota
	WorkerDraining
	WorkerStopped
)

// String returns the canonical lowercase name of s.
func (s WorkerState) String() string {
	switch s {
	case WorkerRunning:
		return "running"
	case WorkerDraining:
		return "draining"
	case WorkerStopped:
		return "stopped"
	default:
		return fmt.Sprintf("unknown(%d)", s)
	}
}

// Lifecycle tracks monotonic worker transitions (Running -> Draining -> Stopped).
type Lifecycle struct {
	mu     sync.Mutex
	state  WorkerState
	reason string
}

// NewLifecycle constructs a Lifecycle starting in WorkerRunning.
func NewLifecycle() *Lifecycle {
	return &Lifecycle{state: WorkerRunning}
}

// State returns the current closed WorkerState.
func (l *Lifecycle) State() WorkerState {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

// DrainReason returns the reason supplied when entering WorkerDraining (if any).
func (l *Lifecycle) DrainReason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reason
}

// BeginDrain transitions WorkerRunning -> WorkerDraining.
// Subsequent calls when already Draining or Stopped are no-ops and return false.
func (l *Lifecycle) BeginDrain(reason string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state != WorkerRunning {
		return false
	}
	l.state = WorkerDraining
	l.reason = reason
	return true
}

// MarkStopped transitions the lifecycle into WorkerStopped. Repeated calls return false.
func (l *Lifecycle) MarkStopped() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state == WorkerStopped {
		return false
	}
	l.state = WorkerStopped
	return true
}
