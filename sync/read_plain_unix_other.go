//go:build unix && !linux

package nodesync

func readPlainRegularParts(path string, parents []string, base string, maxBytes int64) ([]byte, error) {
	return readPlainRegularRoot("/", parents, base, path, maxBytes)
}
