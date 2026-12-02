//go:build !linux

package sandbox

// CheckJailMaskAliases needs Linux's mountinfo (the agent jail is bwrap,
// Linux only): elsewhere there is nothing to check.
func CheckJailMaskAliases(masks, exposed []string) error { return nil }
