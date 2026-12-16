//go:build !unix

package gatetoolchain

func lockFile(string) (func(), error) {
	return func() {}, nil
}
