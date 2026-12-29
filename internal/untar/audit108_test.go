package untar

import (
	"archive/tar"
	"fmt"
	"strings"
	"testing"
)

// Audit 108 P1-2: the chained in-tree symlinks l0->., l1->l0/.., ...,
// l12->l11/.. each clean to "." alone, but expanding the chain leaves the
// extraction root; the web lockfile link through l12 must be refused.
func TestExtractRejectsSymlinkChainRootEscapeAudit108(t *testing.T) {
	es := []entry{{name: "l0", typ: tar.TypeSymlink, link: "."}}
	for i := 1; i <= 12; i++ {
		es = append(es, entry{name: fmt.Sprintf("l%d", i), typ: tar.TypeSymlink, link: fmt.Sprintf("l%d/..", i-1)})
	}
	es = append(es, entry{name: "web/package-lock.json", typ: tar.TypeSymlink, link: "../l12/etc/hostname"})
	err := Extract(pack(t, es), t.TempDir(), Options{})
	if err == nil {
		t.Fatal("symlink chain escaping the extraction root was accepted")
	}
	if !strings.Contains(err.Error(), "leaves the root") {
		t.Fatalf("err = %v, want root escape refusal", err)
	}
}

func TestExtractRejectsSymlinkLoopAudit108(t *testing.T) {
	es := []entry{
		{name: "a", typ: tar.TypeSymlink, link: "b"},
		{name: "b", typ: tar.TypeSymlink, link: "a"},
	}
	err := Extract(pack(t, es), t.TempDir(), Options{})
	if err == nil || !strings.Contains(err.Error(), "loop") {
		t.Fatalf("err = %v, want symlink loop refusal", err)
	}
}

func TestExtractAcceptsInTreeSymlinkChainAudit108(t *testing.T) {
	es := []entry{
		{name: "d/", typ: tar.TypeDir},
		{name: "d/f", typ: tar.TypeReg, body: "x"},
		{name: "a", typ: tar.TypeSymlink, link: "d"},
		{name: "b", typ: tar.TypeSymlink, link: "a/f"},
		{name: "web/x", typ: tar.TypeSymlink, link: "../d/f"},
	}
	if err := Extract(pack(t, es), t.TempDir(), Options{}); err != nil {
		t.Fatalf("in-root symlink chain refused: %v", err)
	}
}
