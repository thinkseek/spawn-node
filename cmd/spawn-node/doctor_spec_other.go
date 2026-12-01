//go:build !unix

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/thinkseek/spawn-node/enroll"
)

// readEnrolledSpec reads state/spec.json (nil, nil when there is none);
// anything but a regular file there is an error before it is opened.
func readEnrolledSpec(stateDir string) ([]byte, error) {
	p := filepath.Join(stateDir, enroll.SpecFile)
	fi, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("state/%s is not a regular file (%s)", enroll.SpecFile, fi.Mode().Type())
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readOpenedSpec(f)
}
