package agentexec

import (
	"errors"
	"os"
)

// syncParentDir fsyncs the directory holding a just-renamed file so the
// rename itself is durable.
func syncParentDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
