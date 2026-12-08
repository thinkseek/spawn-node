package sandbox

// GateOOMScoreAdj is the oom_score_adj floor of every namespace-sandboxed
// gate: the helper raises itself to it before anything runs, and the gate
// inherits it. Raising needs no privilege, so the gradient below the daemon
// (which keeps its unit's score) holds even under an unprivileged
// systemd --user manager that ignores a negative OOMScoreAdjust: under
// memory pressure the kernel kills a gate before the daemon that runs it.
const GateOOMScoreAdj = 500
