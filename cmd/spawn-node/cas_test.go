package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func TestCASInspectReadOnlyAndJSON(t *testing.T) {
	root := t.TempDir()
	missingCAS := filepath.Join(root, "cas")

	var out, errb bytes.Buffer
	if code := run([]string{"cas", "inspect", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas inspect missing exit=%d stderr=%s", code, errb.String())
	}
	if _, err := os.Lstat(missingCAS); !os.IsNotExist(err) {
		t.Fatalf("cas inspect created missing directory %s", missingCAS)
	}
	var insp d6cas.InspectReport
	if err := json.Unmarshal(out.Bytes(), &insp); err != nil {
		t.Fatalf("decode inspect JSON: %v\n%s", err, out.String())
	}
	if insp.Exists || insp.Initialized || insp.Healthy {
		t.Fatalf("missing CAS report unexpected: %+v", insp)
	}

	// Initialized CAS inspection counts objects, chunk indexes, and pins accurately.
	store, err := d6cas.Open(missingCAS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("small blob"))); err != nil {
		t.Fatal(err)
	}
	large, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader(bytes.Repeat([]byte("Z"), d6cas.ChunkMax+128)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.PinsDir(), "snap_head"), []byte(large.Digest.String()+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "inspect", "--cas", missingCAS}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas inspect initialized text exit=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "healthy=true") {
		t.Fatalf("unexpected inspect output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "objects=3 chunk_indexes=1 pins=1") {
		t.Fatalf("missing object/chunk_index/pin count in inspect output:\n%s", out.String())
	}
}

func TestCASVerifyReadOnlyDoesNotModifyOrDeleteCorruptFiles(t *testing.T) {
	casDir := filepath.Join(t.TempDir(), "cas")
	store, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	small, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("verified payload")))
	if err != nil {
		t.Fatal(err)
	}
	chunkedPayload := bytes.Repeat([]byte{0x5a}, d6cas.ChunkMax+1024)
	chunked, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader(chunkedPayload))
	if err != nil {
		t.Fatal(err)
	}

	// Healthy --all and --digest succeed.
	var out, errb bytes.Buffer
	if code := run([]string{"cas", "verify", "--cas", casDir, "--all", "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas verify --all exit=%d out=%s err=%s", code, out.String(), errb.String())
	}
	var allRep d6cas.VerifyReport
	if err := json.Unmarshal(out.Bytes(), &allRep); err != nil {
		t.Fatalf("unmarshal VerifyReport: %v", err)
	}
	if !allRep.OK || allRep.ObjectsChecked < 3 || allRep.ChunkIndexesChecked != 1 {
		t.Fatalf("unexpected verify --all report: %+v", allRep)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "verify", "--cas", casDir, "--digest", chunked.Digest.String(), "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas verify --digest chunked exit=%d out=%s err=%s", code, out.String(), errb.String())
	}

	// Corrupt the small object on disk; verify must fail AND keep the corrupt file intact.
	corruptPath := store.ObjectPath(small.Digest)
	raw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	if err := os.Chmod(corruptPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, raw, 0o444); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "verify", "--cas", casDir, "--digest", small.Digest.String(), "--json"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("cas verify corrupt digest exit=%d, want %d\nout=%s", code, exitFailure, out.String())
	}
	var failRep d6cas.VerifyReport
	if err := json.Unmarshal(out.Bytes(), &failRep); err != nil {
		t.Fatalf("unmarshal corrupt VerifyReport: %v\n%s", err, out.String())
	}
	if failRep.OK || len(failRep.Failures) == 0 || !strings.Contains(failRep.Failures[0].Path, small.Digest.Hex()) {
		t.Fatalf("unexpected failure report: %+v", failRep)
	}

	// Crucial read-only invariant: corrupt file MUST NOT have been deleted by verify!
	afterRaw, err := os.ReadFile(corruptPath)
	if err != nil || !bytes.Equal(afterRaw, raw) {
		t.Fatalf("cas verify modified or removed corrupt file %s: err=%v", corruptPath, err)
	}

	// Symlinked chunk-index must also fail verify --all without altering the filesystem.
	symIdxDigest := d6cas.SHA256Of([]byte("symlink-idx-cli"))
	idxPath := store.ChunkIndexPath(symIdxDigest)
	if err := os.MkdirAll(filepath.Dir(idxPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(corruptPath, idxPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "verify", "--cas", casDir, "--all"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("cas verify --all with corrupt+symlink exit=%d, want %d", code, exitFailure)
	}
	if !strings.Contains(out.String(), "failure [object]") || !strings.Contains(out.String(), "failure [chunk-index]") {
		t.Fatalf("expected both object and chunk-index failures in output:\n%s", out.String())
	}
	if _, err := os.Lstat(idxPath); err != nil {
		t.Fatalf("cas verify removed symlink %s", idxPath)
	}

	// Missing CAS dir stays absent and returns exitFailure.
	absentCAS := filepath.Join(t.TempDir(), "absent-cas")
	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "verify", "--cas", absentCAS}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("cas verify absent CAS exit=%d, want %d", code, exitFailure)
	}
	if _, err := os.Lstat(absentCAS); !os.IsNotExist(err) {
		t.Fatalf("cas verify created missing directory %s", absentCAS)
	}
}

func TestCASProjectOIDMatchesGoldenVectorsAndStaysReadOnly(t *testing.T) {
	goldenDir, err := filepath.Abs(filepath.Join("..", "..", "testdata", "d6-cas-v1"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ChildTreeBinSHA256 string `json:"child_tree_bin_sha256"`
		TreeBinSHA256      string `json:"tree_bin_sha256"`
		ChildTreeGitOID    string `json:"child_tree_git_oid"`
		TreeGitOID         string `json:"tree_git_oid"`
	}
	rawMan, err := os.ReadFile(filepath.Join(goldenDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawMan, &manifest); err != nil {
		t.Fatal(err)
	}

	casDir := filepath.Join(t.TempDir(), "cas")
	store, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	zBlob, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("z content\n")))
	if err != nil {
		t.Fatal(err)
	}
	aFile, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("hello\n")))
	if err != nil {
		t.Fatal(err)
	}
	dotFile, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("world\n")))
	if err != nil {
		t.Fatal(err)
	}
	sym, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("a/z.txt")))
	if err != nil {
		t.Fatal(err)
	}
	runSh, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("#!/bin/sh\necho ok\n")))
	if err != nil {
		t.Fatal(err)
	}
	_ = aFile
	_ = dotFile
	_ = sym
	_ = runSh

	childBin, err := os.ReadFile(filepath.Join(goldenDir, "child_tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	childDigest, err := store.PutBytes(d6cas.NSTree, childBin)
	if err != nil {
		t.Fatal(err)
	}
	if childDigest.String() != manifest.ChildTreeBinSHA256 {
		t.Fatalf("childDigest = %s, want %s", childDigest, manifest.ChildTreeBinSHA256)
	}
	treeBin, err := os.ReadFile(filepath.Join(goldenDir, "tree.bin"))
	if err != nil {
		t.Fatal(err)
	}
	treeDigest, err := store.PutBytes(d6cas.NSTree, treeBin)
	if err != nil {
		t.Fatal(err)
	}
	if treeDigest.String() != manifest.TreeBinSHA256 {
		t.Fatalf("treeDigest = %s, want %s", treeDigest, manifest.TreeBinSHA256)
	}

	var out, errb bytes.Buffer
	if code := run([]string{"cas", "project-oid", "--cas", casDir, "--tree", treeDigest.String(), "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas project-oid exit=%d stderr=%s", code, errb.String())
	}
	var got projectOIDReport
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal project-oid JSON: %v", err)
	}
	if got.Tree != manifest.TreeBinSHA256 || got.GitOID != manifest.TreeGitOID {
		t.Fatalf("project-oid = %+v, want tree=%s oid=%s", got, manifest.TreeBinSHA256, manifest.TreeGitOID)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "project-oid", "--cas", casDir, "--tree", childDigest.String()}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas project-oid text exit=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "git_oid: "+manifest.ChildTreeGitOID) {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}

	// Corrupt a leaf blob; project-oid must fail AND leave the corrupt file intact (OpenReadOnly invariant).
	zPath := store.ObjectPath(zBlob.Digest)
	zRaw, err := os.ReadFile(zPath)
	if err != nil {
		t.Fatal(err)
	}
	zRaw[0] ^= 0x01
	if err := os.Chmod(zPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zPath, zRaw, 0o444); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "project-oid", "--cas", casDir, "--tree", treeDigest.String()}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("corrupt project-oid exit=%d, want %d", code, exitFailure)
	}
	if _, err := os.Lstat(zPath); err != nil {
		t.Fatalf("read-only project-oid deleted corrupt leaf object %s: %v", zPath, err)
	}

	// OpenReadOnly refuses mutations.
	ro, err := d6cas.OpenReadOnly(casDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ro.PutBytes(d6cas.NSBlob, []byte("x")); !errors.Is(err, d6cas.ErrReadOnly) {
		t.Fatalf("ro.PutBytes = %v, want ErrReadOnly", err)
	}
	if err := ro.Touch(d6cas.NSBlob, treeDigest); !errors.Is(err, d6cas.ErrReadOnly) {
		t.Fatalf("ro.Touch = %v, want ErrReadOnly", err)
	}
}

func TestCASUsageHelpAndZeroSecretLeakage(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	casDir := filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatal(err)
	}

	keyCanary := "CANARY_CAS_NODE_KEY_SECRET"
	envTokCanary := "CANARY_CAS_SERVE_TOKEN_SECRET"
	envDBCanary := "postgres://user:CANARY_CAS_DB_SECRET@127.0.0.1/spawn"
	envTypesafeCanary := "CANARY_CAS_TYPESAFE_SECRET"
	if err := os.WriteFile(filepath.Join(stateDir, "node.key"), []byte(keyCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPAWN_SERVE_TOKEN", envTokCanary)
	t.Setenv("SPAWN_DATABASE_URL", envDBCanary)
	t.Setenv("TYPESAFE_API_KEY", envTypesafeCanary)

	canaries := []string{keyCanary, envTokCanary, envDBCanary, envTypesafeCanary}
	for _, args := range [][]string{
		{"cas", "inspect", "--root", root},
		{"cas", "inspect", "--root", root, "--json"},
		{"cas", "verify", "--root", root, "--all"},
		{"cas", "verify", "--root", root, "--all", "--json"},
		{"cas", "project-oid", "--root", root, "--tree", d6cas.EmptyTreeDigest().String()},
		{"cas", "materialize", "--root", root, "--tree", d6cas.EmptyTreeDigest().String(), "--dest", filepath.Join(t.TempDir(), "out")},
	} {
		var out, errb bytes.Buffer
		_ = run(args, nil, &out, &errb)
		combined := out.String() + errb.String()
		for _, c := range canaries {
			if strings.Contains(combined, c) {
				t.Fatalf("command %v leaked canary %q:\n%s", args, c, combined)
			}
		}
	}

	// Usage & help coverage.
	var out, errb bytes.Buffer
	if code := run([]string{"cas"}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("cas without subcommand = %d, want %d", code, exitUsage)
	}
	for _, badArgs := range [][]string{
		{"cas", "bogus"},
		{"cas", "inspect", "extra"},
		{"cas", "verify", "--all", "--digest", d6cas.EmptyTreeDigest().String()},
		{"cas", "verify", "--digest", "not-a-digest"},
		{"cas", "project-oid"},
		{"cas", "project-oid", "--tree", "bad"},
		{"cas", "materialize"},
		{"cas", "materialize", "--tree", d6cas.EmptyTreeDigest().String()},
		{"cas", "materialize", "--tree", "bad", "--dest", t.TempDir()},
	} {
		out.Reset()
		errb.Reset()
		if code := run(badArgs, nil, &out, &errb); code != exitUsage {
			t.Fatalf("%v exit=%d, want %d (stderr=%s)", badArgs, code, exitUsage, errb.String())
		}
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"--help"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("--help = %d", code)
	}
	if !strings.Contains(out.String(), "spawn-node cas inspect") ||
		!strings.Contains(out.String(), "spawn-node cas verify") ||
		!strings.Contains(out.String(), "spawn-node cas project-oid") ||
		!strings.Contains(out.String(), "spawn-node cas materialize") {
		t.Fatalf("--help missing cas subcommands:\n%s", out.String())
	}
}

func TestCASMaterializeCLIEndToEnd(t *testing.T) {
	casDir := filepath.Join(t.TempDir(), "cas")
	store, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte{0x4b, 0x5c, 0x6d, 0x7e}, (d6cas.ChunkMax+4096)/4)
	bigBlob, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	script := []byte("#!/bin/sh\nexit 0\n")
	scriptBlob, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader(script))
	if err != nil {
		t.Fatal(err)
	}
	tree, err := d6cas.NewTree([]d6cas.TreeEntry{
		d6cas.NewFileEntry([]byte("big.bin"), bigBlob.Digest, bigBlob.Size),
		d6cas.NewExecutableEntry([]byte("go.sh"), scriptBlob.Digest, scriptBlob.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	treeDigest, err := store.PutTree(tree)
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "out")
	var out, errb bytes.Buffer
	if code := run([]string{"cas", "materialize", "--cas", casDir, "--tree", treeDigest.String(), "--dest", dest, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas materialize --json exit=%d stderr=%s", code, errb.String())
	}
	var rep d6cas.MaterializeReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal MaterializeReport: %v\n%s", err, out.String())
	}
	if rep.Files != 2 || rep.Bytes != bigBlob.Size+scriptBlob.Size {
		t.Fatalf("unexpected materialize report: %+v", rep)
	}
	gotBig, err := os.ReadFile(filepath.Join(dest, "big.bin"))
	if err != nil || !bytes.Equal(gotBig, big) {
		t.Fatalf("big.bin mismatch: err=%v len=%d", err, len(gotBig))
	}
	fi, err := os.Stat(filepath.Join(dest, "go.sh"))
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("go.sh not executable: fi=%v err=%v", fi, err)
	}

	// Refuses non-empty dest without altering pre-existing file.
	if code := run([]string{"cas", "materialize", "--cas", casDir, "--tree", treeDigest.String(), "--dest", dest}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("cas materialize on non-empty dest exit=%d, want %d", code, exitFailure)
	}

	// Text mode into fresh empty pre-created dir succeeds.
	emptyDest := t.TempDir()
	out.Reset()
	errb.Reset()
	if code := run([]string{"cas", "materialize", "--cas", casDir, "--tree", treeDigest.String(), "--dest", emptyDest}, nil, &out, &errb); code != exitOK {
		t.Fatalf("cas materialize text exit=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "cas materialize:") || !strings.Contains(out.String(), "files=2") {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}
}
