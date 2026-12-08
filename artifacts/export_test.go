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

func PeerClientForTest(f *Fetcher) *http.Client {
	return f.peerClient()
}

func OpenPeerForTest(f *Fetcher, ctx context.Context, raw string, extra http.Header) (*http.Response, error) {
	return f.openPeer(ctx, raw, extra)
}

func NewDefaultPeerClientForTest(rt http.RoundTripper) *http.Client {
	return newDefaultPeerClient(rt)
}
