//go:build !linux && !darwin

package agentexec

import "os"

// heldPath is the held directory f's path as opened (no portable way to
// ask the kernel where it is now; openAt refuses it if moved).
func heldPath(f *os.File) (string, error) { return f.Name(), nil }
