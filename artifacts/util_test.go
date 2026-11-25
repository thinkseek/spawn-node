package artifacts_test

import (
	"fmt"
	"strconv"
)

func fmtSscan(rangeHeader string, start *int) (int, error) {
	return fmt.Sscanf(rangeHeader, "bytes=%d-", start)
}

func itoa(n int) string { return strconv.Itoa(n) }
