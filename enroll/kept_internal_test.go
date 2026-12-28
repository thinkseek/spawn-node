package enroll

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
)

// keptIfStaged keeps a candidate (ErrReplacementPending) only while a
// key is staged: a failed staging that left none, or a discard that
// removed it before failing, is returned plain. Without a pinned primary
// it never advises removing the staging unconfirmed.
func TestKeptIfStaged(t *testing.T) {
	st, err := identity.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pinned, priv, _ := ed25519.GenerateKey(nil)
	cause := errors.New("cause")

	if got := keptIfStaged(st, priv, pinned, cause); got != cause {
		t.Fatalf("nothing staged: %v, want the plain error", got)
	}
	if err := st.StageReplacement(&identity.Replacement{Key: priv, Spec: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	got := keptIfStaged(st, priv, pinned, cause)
	if !errors.Is(got, ErrReplacementPending) || !errors.Is(got, cause) {
		t.Fatalf("staged: %v, want ErrReplacementPending wrapping the cause", got)
	}
	got = keptIfStaged(st, priv, nil, cause)
	if !errors.Is(got, ErrReplacementPending) || !errors.Is(got, cause) ||
		!strings.Contains(got.Error(), identity.NodeID(priv)) || !strings.Contains(got.Error(), "do NOT remove") ||
		strings.Contains(got.Error(), "abandon") {
		t.Fatalf("staged, unverifiable: %q, want the node_id and a warning against removing it", got)
	}
	if err := os.RemoveAll(filepath.Join(st.Dir, identity.ReplaceDir)); err != nil {
		t.Fatal(err)
	}
	if got := keptIfStaged(st, priv, pinned, cause); got != cause {
		t.Fatalf("discarded: %v, want the plain error", got)
	}
}
