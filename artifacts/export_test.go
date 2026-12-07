package artifacts

import (
	"context"
	"net/http"
)

func HTTPSClientForTest(f *Fetcher) *http.Client {
	return f.httpsClient()
}

func OpenForTest(f *Fetcher, ctx context.Context, raw string, extra http.Header) (*http.Response, error) {
	return f.open(ctx, raw, extra)
}

func NewDefaultHTTPSClientForTest(rt http.RoundTripper) *http.Client {
	return newDefaultHTTPSClient(rt)
}
