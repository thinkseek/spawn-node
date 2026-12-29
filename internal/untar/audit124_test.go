package untar

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

func rawTarHeader(t *testing.T, name string, typ byte, size int64) []byte {
	t.Helper()
	hdr := make([]byte, 512)
	copy(hdr[0:100], name)
	copy(hdr[100:108], "0000755\x00")
	copy(hdr[108:116], "0000000\x00")
	copy(hdr[116:124], "0000000\x00")
	sizefield := fmt.Sprintf("%011o\x00", size)
	if len(sizefield) != 12 {
		t.Fatalf("size field %q overflows 12 bytes", sizefield)
	}
	copy(hdr[124:136], sizefield)
	copy(hdr[136:148], "00000000000\x00")
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	hdr[156] = typ
	copy(hdr[257:263], "ustar\x00")
	copy(hdr[263:265], "00")
	var sum int
	for _, b := range hdr {
		sum += int(b)
	}
	chk := fmt.Sprintf("%06o\x00 ", sum)
	if len(chk) != 8 {
		t.Fatalf("checksum field %q overflows 8 bytes", chk)
	}
	copy(hdr[148:156], chk)
	return hdr
}

// Audit 124 P1-1: a compressed TypeDir header carrying an 8 MiB payload must
// be refused cleanly under MaxBytes (all headers are charged against the cap
// and non-regular entries may not carry payloads), never skipped or extracted.
func TestExtractRejectsDirPayloadUnderMaxBytesAudit124(t *testing.T) {
	const payloadLen = 8 << 20
	raw := bytes.NewBuffer(nil)
	raw.Write(rawTarHeader(t, "evil/", '5', payloadLen))
	raw.Write(make([]byte, payloadLen))
	raw.Write(make([]byte, 1024)) // tar EOF blocks
	gz := gzipBytes(t, raw.Bytes())

	dst := t.TempDir()
	err := Extract(bytes.NewReader(gz), dst, Options{MaxBytes: 1 << 20})
	if err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Fatalf("Extract(dir 8 MiB payload, MaxBytes 1 MiB) = %v, want over the size cap", err)
	}
	if entries, rerr := os.ReadDir(dst); rerr != nil || len(entries) != 0 {
		t.Fatalf("rejected extraction wrote entries: %v (%v)", entries, rerr)
	}

	// Even under a large cap the non-regular payload is refused outright.
	err = Extract(bytes.NewReader(gz), t.TempDir(), Options{MaxBytes: 64 << 20})
	if err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("Extract(dir 8 MiB payload, MaxBytes 64 MiB) = %v, want non-regular refusal", err)
	}
}

// Audit 124 P1-1: unnamed entries and payload-carrying non-regular entries
// are refused.
func TestExtractRejectsUnnamedAndNonRegularPayloadsAudit124(t *testing.T) {
	raw := bytes.NewBuffer(nil)
	raw.Write(rawTarHeader(t, "./", '5', 4))
	raw.Write([]byte("abcd"))
	raw.Write(make([]byte, 1024))
	if err := Extract(bytes.NewReader(raw.Bytes()), t.TempDir(), Options{}); err == nil || !strings.Contains(err.Error(), "unnamed") {
		t.Fatalf("Extract(unnamed payload) = %v, want unnamed refusal", err)
	}

	raw.Reset()
	raw.Write(rawTarHeader(t, "link", '2', 3))
	raw.Write([]byte("abc"))
	raw.Write(make([]byte, 1024))
	if err := Extract(bytes.NewReader(raw.Bytes()), t.TempDir(), Options{}); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("Extract(symlink payload) = %v, want non-regular refusal", err)
	}

	// A regular file under the cap still extracts (control case).
	if err := Extract(pack(t, []entry{{name: "ok.txt", typ: tar.TypeReg, body: "hello"}}), t.TempDir(), Options{}); err != nil {
		t.Fatalf("Extract(valid regular) = %v", err)
	}
}
