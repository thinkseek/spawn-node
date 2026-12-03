package untar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// rawBlock is one hand-made ustar header block: typ, name and size (the
// writer refuses the headers these tests need).
func rawBlock(name string, typ byte, size int) []byte {
	b := make([]byte, 512)
	copy(b[0:100], name)
	copy(b[100:108], "0000644\x00")
	copy(b[108:116], "0000000\x00")
	copy(b[116:124], "0000000\x00")
	copy(b[124:136], fmt.Sprintf("%011o\x00", size))
	copy(b[136:148], "00000000000\x00")
	b[156] = typ
	copy(b[257:263], "ustar\x00")
	copy(b[263:265], "00")
	for i := 148; i < 156; i++ {
		b[i] = ' '
	}
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// padded is b padded to whole 512-byte blocks.
func padded(b []byte) []byte {
	if r := len(b) % 512; r != 0 {
		b = append(b, make([]byte, 512-r)...)
	}
	return b
}

// paxRecord is one "<len> key=value\n" record.
func paxRecord(k, v string) string {
	body := " " + k + "=" + v + "\n"
	n := len(body) + 1
	for len(strconv.Itoa(n))+len(body) != n {
		n++
	}
	return strconv.Itoa(n) + body
}

// CR R1 P1-5: a size that would overflow the running total is over the
// cap (compared before adding), never wrapped round to pass it.
func TestExtractSizeOverflow(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}); err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("x"))
	if err := w.WriteHeader(&tar.Header{Name: "huge", Typeflag: tar.TypeReg, Mode: 0o644, Size: math.MaxInt64, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	// No body, no Close: the header alone is what Extract reads.
	err := Extract(bytes.NewReader(b.Bytes()), t.TempDir(), Options{MaxBytes: 1 << 20})
	if err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Fatalf("err %v, want the size cap", err)
	}
}

// CR R1 P1-5: a sparse file is refused: one PAX GNU.sparse.* records
// describe (a version the reader passes through as a plain file) and an
// old GNU one.
func TestExtractRefusesSparse(t *testing.T) {
	pax := paxRecord("GNU.sparse.major", "2") + paxRecord("GNU.sparse.minor", "0")
	var stream []byte
	stream = append(stream, rawBlock("PaxHeaders/f", 'x', len(pax))...)
	stream = append(stream, padded([]byte(pax))...)
	stream = append(stream, rawBlock("f", '0', 1)...)
	stream = append(stream, padded([]byte("x"))...)
	stream = append(stream, make([]byte, 1024)...)
	dst := t.TempDir()
	err := Extract(bytes.NewReader(stream), dst, Options{})
	if err == nil || !strings.Contains(err.Error(), "sparse") {
		t.Fatalf("PAX sparse: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "f")); !os.IsNotExist(err) {
		t.Fatalf("the sparse file was written: %v", err)
	}
	old := append(rawBlock("s", 'S', 0), make([]byte, 1024)...)
	if err := Extract(bytes.NewReader(old), t.TempDir(), Options{}); err == nil {
		t.Fatal("old GNU sparse accepted")
	}
}
