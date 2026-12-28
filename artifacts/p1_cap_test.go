package artifacts_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
)

func undeclared(data []byte) proto.ArtifactURL {
	d := cas.SHA256Of(data).String()
	return proto.ArtifactURL{Role: "delta_bundle", Digest: d, URL: "/node/v1/artifacts/" + d}
}

func TestFetchUndeclaredSizeEnforcesHardCap(t *testing.T) {
	if artifacts.MaxArtifactBytes <= 0 {
		t.Fatal("MaxArtifactBytes must be non-zero")
	}
	for _, tc := range []struct {
		name string
		peer bool
	}{{"gateway", false}, {"peer", true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t)
			e.fetcher.MaxBytes, e.fetcher.Attempts = 1024, 1
			data := blob(4096)
			a := undeclared(data)
			if tc.peer {
				mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) }))
				defer mirror.Close()
				e.fetcher.SetPeerMirrors([]string{mirror.URL})
			} else {
				e.gw.PutArtifact(a.Digest, data)
			}
			if _, err := e.fetcher.Fetch(context.Background(), cas.NSArtifacts, a); err == nil {
				t.Fatal("accepted overflow")
			}
			d := cas.MustDigest(a.Digest)
			if _, err := os.Stat(e.store.PartialPath(d)); !errors.Is(err, os.ErrNotExist) || e.store.Has(d) {
				t.Fatal("overflow partial/commit left")
			}
		})
	}
}
