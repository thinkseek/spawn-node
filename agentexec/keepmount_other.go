//go:build !linux

package agentexec

// checkKeepLeaseMounts is Linux-only: elsewhere the inode alias checks in
// validateKeepLeaseHome remain in force.
func checkKeepLeaseMounts(leaseDir string, leaseForms, paths []string) error { return nil }
