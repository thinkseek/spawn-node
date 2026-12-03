package untar

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

type entry struct {
	name, link string
	typ        byte
	body       string
	mode       int64
}

func pack(t *testing.T, es []entry) *bytes.Reader {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.body)), Format: tar.FormatUSTAR}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	w.Close()
	return bytes.NewReader(b.Bytes())
}

func TestExtract(t *testing.T) {
	dst := t.TempDir()
	err := Extract(pack(t, []entry{
		{name: "scripts/", typ: tar.TypeDir},
		{name: "scripts/rsi/gate.sh", typ: tar.TypeReg, body: "exit 0\n", mode: 0o755},
		{name: "web/package-lock.json", typ: tar.TypeReg, body: "{}"},
		{name: "scripts/link", typ: tar.TypeSymlink, link: "rsi/gate.sh"},
	}), dst, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dst, "scripts/rsi/gate.sh"))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("%v %v", fi, err)
	}
}

func TestExtractRefuses(t *testing.T) {
	cases := map[string][]entry{
		"dotdot":       {{name: "a/../../x", typ: tar.TypeReg, body: "x"}},
		"absolute":     {{name: "/etc/x", typ: tar.TypeReg, body: "x"}},
		"link-escape":  {{name: "l", typ: tar.TypeSymlink, link: "../outside"}},
		"link-abs":     {{name: "l", typ: tar.TypeSymlink, link: "/etc"}},
		"through-link": {{name: "d/", typ: tar.TypeDir}, {name: "l", typ: tar.TypeSymlink, link: "d"}, {name: "l/x", typ: tar.TypeReg, body: "x"}},
		"hardlink":     {{name: "h", typ: tar.TypeLink, link: "x"}},
		"device":       {{name: "c", typ: tar.TypeChar}},
		"twice":        {{name: "x", typ: tar.TypeReg, body: "1"}, {name: "x", typ: tar.TypeReg, body: "2"}},
	}
	for name, es := range cases {
		if err := Extract(pack(t, es), t.TempDir(), Options{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Extract(pack(t, []entry{{name: "big", typ: tar.TypeReg, body: "0123456789"}}), t.TempDir(), Options{MaxBytes: 5}); err == nil {
		t.Error("over the size cap: accepted")
	}
}

// NoSymlinks refuses a symbolic link even inside the root; regular files
// and directories still extract.
func TestExtractNoSymlinks(t *testing.T) {
	es := []entry{{name: "d/", typ: tar.TypeDir}, {name: "d/x", typ: tar.TypeReg, body: "x"}}
	if err := Extract(pack(t, es), t.TempDir(), Options{NoSymlinks: true}); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	err := Extract(pack(t, append(es, entry{name: "l", typ: tar.TypeSymlink, link: "d/x"})), dst, Options{NoSymlinks: true})
	if err == nil {
		t.Fatal("an inside link accepted with NoSymlinks")
	}
	if _, err := os.Lstat(filepath.Join(dst, "l")); !os.IsNotExist(err) {
		t.Fatalf("the refused link was made: %v", err)
	}
}
