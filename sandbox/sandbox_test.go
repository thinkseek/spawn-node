package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func TestPlanValidate(t *testing.T) {
	ok := Plan{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/verdict", Mkdirs: []string{"c", "t"}, Mask: []string{"/data00/spawn-postgres"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Plan{
		{Slot: "w/g00", Argv: []string{"sh"}, Verdict: "o/v"},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "../v"},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Binds: []Bind{{Src: "/x", Dst: "c/../../etc"}}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Materialize: []Materialize{{CASRoot: "rel/cas", Tree: "sha256:" + strings.Repeat("a", 64), Dst: "c"}}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Materialize: []Materialize{{CASRoot: "/", Tree: "sha256:" + strings.Repeat("a", 64), Dst: "c"}}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Materialize: []Materialize{{CASRoot: "/cas", Tree: "bad-digest", Dst: "c"}}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Materialize: []Materialize{{CASRoot: "/cas", Tree: "sha256:" + strings.Repeat("a", 64), Dst: "../escape"}}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Mask: []string{"/"}},
		{Slot: "/w/g00", Argv: []string{"sh"}, Verdict: "o/v", Mask: []string{"rel"}},
		{Slot: "/w/g00", Verdict: "o/v"},
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("plan %d accepted", i)
		}
	}
}

func TestCheckStatus(t *testing.T) {
	good := "Name:\tsh\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
	if err := CheckStatus([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, "CapEff:\t0000000000000000", "CapEff:\t0000000000200000", 1),
		strings.Replace(good, "CapBnd:\t0000000000000000", "CapBnd:\t000001ffffffffff", 1),
		strings.Replace(good, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		strings.Replace(good, "CapPrm:\t0000000000000000\n", "", 1),
	} {
		if err := CheckStatus([]byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestParseStatus(t *testing.T) {
	o, ok := parseStatus([]byte(`{"started":true}` + "\n"))
	if !ok || !o.Started {
		t.Fatal(o)
	}
	o, ok = parseStatus([]byte(`{"started":true}` + "\n" + `{"started":true,"exit_code":4,"has_verdict":false}` + "\n" + "garbage"))
	if !ok || o.ExitCode == nil || *o.ExitCode != 4 {
		t.Fatal(o)
	}
	if _, ok := parseStatus(nil); ok {
		t.Fatal("empty status parsed")
	}
}

// The Direct launcher (no isolation) runs a plan: the gate's exit, its
// streams and its verdict come back.
func TestDirectRunsPlan(t *testing.T) {
	slot := filepath.Join(t.TempDir(), "g00")
	plan := &Plan{
		Slot: slot, Mkdirs: []string{"o", "t"},
		Argv:    []string{"sh", "-c", `echo out; echo err >&2; printf '{"v":1}\n' > o/verdict; exit 3`},
		Env:     []string{"PATH=" + os.Getenv("PATH")},
		Verdict: "o/verdict",
	}
	var out, errb bytes.Buffer
	p, err := Direct{}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	<-p.Done()
	o := p.Outcome()
	if !o.Started || o.ExitCode == nil || *o.ExitCode != 3 || string(o.Verdict) != "{\"v\":1}\n" || out.String() != "out\n" || errb.String() != "err\n" {
		t.Fatalf("%+v %q %q", o, out.String(), errb.String())
	}
	// A child killed by a signal reports the signal, not an exit code.
	plan.Argv = []string{"sh", "-c", "kill -9 $$"}
	p, _ = Direct{}.Start(context.Background(), plan, &out, &errb)
	<-p.Done()
	if o := p.Outcome(); o.Signal == nil || *o.Signal != 9 || o.ExitCode != nil {
		t.Fatalf("%+v", o)
	}
}

func TestLookPathUsesJobPath(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tool"), []byte("#!/bin/sh\n"), 0o755)
	if p, err := LookPath("tool", []string{"PATH=/nonexistent:" + dir}); err != nil || p != filepath.Join(dir, "tool") {
		t.Fatal(p, err)
	}
	if _, err := LookPath("tool", []string{"PATH=/nonexistent"}); err == nil {
		t.Fatal("found outside the job's PATH")
	}
}

func buildTestCASTree(t *testing.T, casDir string) (treeDigest d6cas.Digest, blobDigest d6cas.Digest) {
	t.Helper()
	st, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatalf("d6cas.Open: %v", err)
	}
	big := bytes.Repeat([]byte("chunked-payload-"), (4*1024*1024+16384)/16)
	bigBlob, err := st.PutBlob(d6cas.NSBlob, bytes.NewReader(big))
	if err != nil {
		t.Fatalf("PutBlob(big): %v", err)
	}
	scriptBody := []byte("#!/bin/sh\nset -eu\ntest -f c/data/big.bin\ntest \"$(readlink c/link.sh)\" = \"run.sh\"\necho mat-ok\nprintf '{\"v\":1,\"verdict\":\"accepted\"}\\n' > o/verdict\n")
	scriptBlob, err := st.PutBlob(d6cas.NSBlob, bytes.NewReader(scriptBody))
	if err != nil {
		t.Fatalf("PutBlob(script): %v", err)
	}
	symTarget := []byte("run.sh")
	symBlob, err := st.PutBlob(d6cas.NSBlob, bytes.NewReader(symTarget))
	if err != nil {
		t.Fatalf("PutBlob(sym): %v", err)
	}
	subTree, err := d6cas.NewTree([]d6cas.TreeEntry{
		d6cas.NewFileEntry([]byte("big.bin"), bigBlob.Digest, uint64(len(big))),
	})
	if err != nil {
		t.Fatalf("NewTree(sub): %v", err)
	}
	subDigest, err := st.PutTree(subTree)
	if err != nil {
		t.Fatalf("PutTree(sub): %v", err)
	}
	rootTree, err := d6cas.NewTree([]d6cas.TreeEntry{
		d6cas.NewDirEntry([]byte("data"), subDigest),
		d6cas.NewSymlinkEntry([]byte("link.sh"), symBlob.Digest, uint64(len(symTarget))),
		d6cas.NewExecutableEntry([]byte("run.sh"), scriptBlob.Digest, uint64(len(scriptBody))),
	})
	if err != nil {
		t.Fatalf("NewTree(root): %v", err)
	}
	rootDigest, err := st.PutTree(rootTree)
	if err != nil {
		t.Fatalf("PutTree(root): %v", err)
	}
	return rootDigest, scriptBlob.Digest
}

func TestDirectMaterializesCASTreeAndFailsClosedOnCorrupt(t *testing.T) {
	casDir := filepath.Join(t.TempDir(), "cas")
	treeDigest, scriptDigest := buildTestCASTree(t, casDir)

	slot := filepath.Join(t.TempDir(), "g00")
	plan := &Plan{
		Slot:        slot,
		Mkdirs:      []string{"c", "o", "t"},
		Materialize: []Materialize{{CASRoot: casDir, Tree: treeDigest.String(), Dst: "c"}},
		Argv:        []string{filepath.Join(slot, "c", "run.sh")},
		Env:         []string{"PATH=" + os.Getenv("PATH")},
		Verdict:     "o/verdict",
	}
	var out, errb bytes.Buffer
	p, err := Direct{}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	<-p.Done()
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 || out.String() != "mat-ok\n" || string(o.Verdict) != "{\"v\":1,\"verdict\":\"accepted\"}\n" {
		t.Fatalf("unexpected outcome=%+v stdout=%q stderr=%q", o, out.String(), errb.String())
	}
	if ents, err := os.ReadDir(filepath.Join(casDir, "tmp")); err != nil || len(ents) != 0 {
		t.Fatalf("CAS tmp/ mutated: ents=%v err=%v", ents, err)
	}

	// Corrupt a CAS object; Direct must fail closed with ErrPopulate without removing/mutating CAS.
	stRO, err := d6cas.OpenReadOnly(casDir)
	if err != nil {
		t.Fatal(err)
	}
	objPath := stRO.ObjectPath(scriptDigest)
	if err := os.Chmod(objPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(objPath, []byte("tampered"), 0o444); err != nil {
		t.Fatal(err)
	}
	slot2 := filepath.Join(t.TempDir(), "g01")
	plan2 := &Plan{
		Slot:        slot2,
		Mkdirs:      []string{"c", "o", "t"},
		Materialize: []Materialize{{CASRoot: casDir, Tree: treeDigest.String(), Dst: "c"}},
		Argv:        []string{filepath.Join(slot2, "c", "run.sh")},
		Env:         []string{"PATH=" + os.Getenv("PATH")},
		Verdict:     "o/verdict",
	}
	out.Reset()
	errb.Reset()
	p2, err := Direct{}.Start(context.Background(), plan2, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	<-p2.Done()
	if o2 := p2.Outcome(); o2.WrapperError != ErrPopulate || o2.Started {
		t.Fatalf("expected ErrPopulate on tampered CAS object, got %+v", o2)
	}
	if _, err := os.Lstat(objPath); err != nil {
		t.Fatalf("read-only materialize should not delete tampered object: %v", err)
	}
}

func TestPlanValidateRejectsDatabaseEnv(t *testing.T) {
	const canary = "postgres://user:SECRET_CANARY_42@127.0.0.1/spawn"
	for _, key := range []string{"DATABASE_URL", "SPAWN_DATABASE_URL", "PGPASSWORD", "PGPASSFILE"} {
		p := Plan{
			Slot:    "/w/g00",
			Argv:    []string{"sh"},
			Verdict: "o/v",
			Env:     []string{"PATH=/usr/bin:/bin", key + "=" + canary},
		}
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s: want error naming %s, got %v", key, key, err)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("%s: error leaked value: %v", key, err)
		}
	}
	ok := Plan{
		Slot:    "/w/g00",
		Argv:    []string{"sh"},
		Verdict: "o/v",
		Env:     []string{"PATH=/usr/bin:/bin", "SPAWN_GATE_PG_BIN=/data00/spawn-toolchain/bin-m2-pg", "SPAWN_GATE_PG_IMAGE=postgres:16-alpine"},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid worker env rejected: %v", err)
	}
}

func TestReadVerdictRejectsSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	hostFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(hostFile, []byte("secret-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.verdict")
	if err := os.Symlink(hostFile, sym); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(dir, "sym.verdict"); ok || len(b) != 0 {
		t.Fatalf("symlink verdict should be rejected, got (%q, %v)", b, ok)
	}

	fifo := filepath.Join(dir, "fifo.verdict")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(dir, "fifo.verdict"); ok || len(b) != 0 {
		t.Fatalf("FIFO verdict should be rejected without blocking, got (%q, %v)", b, ok)
	}
}

// Audit 188 P2-11: a symlinked intermediate directory (slot/o -> ...) is
// never followed when reading the verdict.
func TestReadVerdictRejectsIntermediateSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "verdict"), []byte(`{"v":1,"verdict":"accepted"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(base, "slot")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(slot, "o")); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(slot, "o/verdict"); ok || len(b) != 0 {
		t.Fatalf("verdict through symlinked intermediate dir accepted: (%q, %v)", b, ok)
	}
	// A real o directory below the slot still reads normally.
	if err := os.Remove(filepath.Join(slot, "o")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(slot, "o"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slot, "o", "verdict"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(slot, "o/verdict"); !ok || string(b) != "ok" {
		t.Fatalf("plain slot/o/verdict: (%q, %v), want ok", b, ok)
	}
	// Traversal out of the slot is rejected.
	if b, ok := readVerdict(slot, "../outside/verdict"); ok || len(b) != 0 {
		t.Fatalf("traversal verdict accepted: (%q, %v)", b, ok)
	}
}

// Audit 181 P2-3: a verdict of exactly MaxVerdict bytes is accepted; one byte
// more is rejected and reported as no verdict.
func TestReadVerdictMaxCap(t *testing.T) {
	dir := t.TempDir()
	exact := filepath.Join(dir, "exact.verdict")
	if err := os.WriteFile(exact, bytes.Repeat([]byte("a"), MaxVerdict), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(dir, "exact.verdict"); !ok || len(b) != MaxVerdict {
		t.Fatalf("exact-cap verdict: len=%d ok=%v, want len=%d ok=true", len(b), ok, MaxVerdict)
	}
	over := filepath.Join(dir, "over.verdict")
	if err := os.WriteFile(over, bytes.Repeat([]byte("a"), MaxVerdict+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := readVerdict(dir, "over.verdict"); ok || len(b) != 0 {
		t.Fatalf("over-cap verdict: len=%d ok=%v, want rejected", len(b), ok)
	}

	slot := filepath.Join(dir, "g00")
	verdict := filepath.Join(slot, "o", "verdict")
	if err := os.MkdirAll(filepath.Dir(verdict), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verdict, bytes.Repeat([]byte("a"), MaxVerdict+1), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	p, err := Direct{}.Start(context.Background(), &Plan{
		Slot: slot, Mkdirs: []string{"o"},
		Argv:    []string{"sh", "-c", "exit 0"},
		Env:     []string{"PATH=" + os.Getenv("PATH")},
		Verdict: "o/verdict",
	}, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	<-p.Done()
	if o := p.Outcome(); o.HasVerdict || len(o.Verdict) != 0 {
		t.Fatalf("over-cap verdict outcome: HasVerdict=%v len=%d, want false/0", o.HasVerdict, len(o.Verdict))
	}
}

// Review rounds 12-13 (P1-3): optional masks and keeps are absolute and
// clean; a shield is absolute, clean, not "/", and never the slot or a
// keep or above one.
func TestPlanOptionalMasksAndShieldValidated(t *testing.T) {
	base := func(mod func(*Plan)) Plan {
		p := Plan{Slot: "/home/u/w/g00", Argv: []string{"sh"}, Verdict: "o/verdict"}
		mod(&p)
		return p
	}
	for name, p := range map[string]Plan{
		"relative mask":     base(func(p *Plan) { p.OptionalMasks = []string{"rel/.netrc"} }),
		"unclean mask":      base(func(p *Plan) { p.OptionalMasks = []string{"/a/../.netrc"} }),
		"root mask":         base(func(p *Plan) { p.OptionalMasks = []string{"/"} }),
		"relative keep":     base(func(p *Plan) { p.Keep = []string{"bin"} }),
		"root shield":       base(func(p *Plan) { p.Shields = []string{"/"} }),
		"shield the slot":   base(func(p *Plan) { p.Shields = []string{"/home/u/w/g00"} }),
		"shield below slot": base(func(p *Plan) { p.Shields = []string{"/tmp", "/home/u/w/g00/c"} }),
		"shield below keep": base(func(p *Plan) { p.Shields, p.Keep = []string{"/home/u/.cargo/x"}, []string{"/home/u/.cargo"} }),
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s validated", name)
		}
	}
	ok := base(func(p *Plan) {
		p.OptionalMasks, p.Shields, p.Keep = []string{"/home/u/.netrc"}, []string{"/home/u", "/tmp"}, []string{"/home/u/.cargo", "/usr/bin"}
	})
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}
