package agentexec

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
)

// ctxEntry is one entry of a test context pack.
type ctxEntry struct {
	name, link, body string
	typ              byte
}

// contextTar is a plain ustar pack of es and its digest.
func contextTar(t *testing.T, es ...ctxEntry) ([]byte, string) {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.typ, Mode: 0o644, Format: tar.FormatUSTAR}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if e.typ == tar.TypeDir {
			h.Mode = 0o755
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b.Bytes())
	return b.Bytes(), "sha256:" + hex.EncodeToString(sum[:])
}

// writePack writes pack to a fresh file and returns its path.
func writePack(t *testing.T, pack []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pack.tar")
	if err := os.WriteFile(p, pack, 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

// goodContext is a pack with a directory and two files.
func goodContext(t *testing.T) ([]byte, string) {
	return contextTar(t,
		ctxEntry{name: "notes/", typ: tar.TypeDir},
		ctxEntry{name: "notes/plan.md", typ: tar.TypeReg, body: "the plan\n"},
		ctxEntry{name: "handoff.md", typ: tar.TypeReg, body: "from the last agent\n"})
}

// The pack is unpacked into a fresh .spawn/context of the checkout and
// .spawn/context/ is kept in .git/info/exclude.
func TestUnpackContext(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws")
	gitRepo(t, ws)
	pack, d := goodContext(t)
	if err := unpackContext(ws, writePack(t, pack), d); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{"notes/plan.md": "the plan\n", "handoff.md": "from the last agent\n"} {
		if b, err := os.ReadFile(filepath.Join(ws, ".spawn", "context", rel)); err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", rel, b, err)
		}
	}
	for _, rel := range []string{".spawn", ".spawn/context"} {
		if fi, err := os.Lstat(filepath.Join(ws, rel)); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", rel, fi, err)
		}
	}
	ex, err := os.ReadFile(filepath.Join(ws, ".git", "info", "exclude"))
	if err != nil || strings.Count("\n"+string(ex), "\n"+ContextExclude+"\n") != 1 {
		t.Fatalf("exclude %q %v", ex, err)
	}
	// What git sees: the context ignored, the rest of .spawn not.
	if err := os.WriteFile(filepath.Join(ws, ".spawn", "handoff.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := exec.Command("git", "-C", ws, "status", "--porcelain", "--untracked-files=all").Output()
	if err != nil || strings.Contains(string(st), ".spawn/context") || !strings.Contains(string(st), ".spawn/handoff.json") {
		t.Fatalf("git status %q %v", st, err)
	}
	if err := exec.Command("git", "-C", ws, "check-ignore", "-q", ".spawn/handoff.json").Run(); err == nil {
		t.Fatal(".spawn/handoff.json is ignored")
	}
	if err := exec.Command("git", "-C", ws, "check-ignore", "-q", ".spawn/context/handoff.md").Run(); err != nil {
		t.Fatalf(".spawn/context/handoff.md not ignored: %v", err)
	}
}

// Every unsafe pack, a pack that is not the digest's, and a workspace
// that would send the context elsewhere fail closed, nothing written
// outside the workspace's .spawn/context.
func TestUnpackContextRefuses(t *testing.T) {
	good, goodDigest := goodContext(t)
	cases := map[string]struct {
		entries []ctxEntry
		digest  string // "": the pack's own
		prepare func(t *testing.T, ws, outside string)
		pack    func(t *testing.T, pack []byte) string // nil: writePack
	}{
		"digest mismatch": {entries: []ctxEntry{{name: "a", typ: tar.TypeReg, body: "a"}}, digest: goodDigest},
		"dotdot":          {entries: []ctxEntry{{name: "../../escape", typ: tar.TypeReg, body: "x"}}},
		"dotdot inside":   {entries: []ctxEntry{{name: "a/../../escape", typ: tar.TypeReg, body: "x"}}},
		"absolute":        {entries: []ctxEntry{{name: "/etc/spawn-context-escape", typ: tar.TypeReg, body: "x"}}},
		"symlink inside":  {entries: []ctxEntry{{name: "a", typ: tar.TypeReg, body: "a"}, {name: "l", typ: tar.TypeSymlink, link: "a"}}},
		"symlink out":     {entries: []ctxEntry{{name: "l", typ: tar.TypeSymlink, link: "/etc"}}},
		"hardlink":        {entries: []ctxEntry{{name: "a", typ: tar.TypeReg, body: "a"}, {name: "h", typ: tar.TypeLink, link: "a"}}},
		"device":          {entries: []ctxEntry{{name: "c", typ: tar.TypeChar}}},
		"fifo":            {entries: []ctxEntry{{name: "p", typ: tar.TypeFifo}}},
		"same name twice": {entries: []ctxEntry{{name: "a", typ: tar.TypeReg, body: "1"}, {name: "a", typ: tar.TypeReg, body: "2"}}},
		"symlinked .spawn": {prepare: func(t *testing.T, ws, outside string) {
			if err := os.Symlink(outside, filepath.Join(ws, ".spawn")); err != nil {
				t.Fatal(err)
			}
		}},
		".spawn a file": {prepare: func(t *testing.T, ws, outside string) {
			if err := os.WriteFile(filepath.Join(ws, ".spawn"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"checkout has .spawn/context": {prepare: func(t *testing.T, ws, outside string) {
			if err := os.MkdirAll(filepath.Join(ws, ".spawn", "context"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		"symlinked .spawn/context": {prepare: func(t *testing.T, ws, outside string) {
			_ = os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
			if err := os.Symlink(outside, filepath.Join(ws, ".spawn", "context")); err != nil {
				t.Fatal(err)
			}
		}},
		"pack is a symlink": {pack: func(t *testing.T, pack []byte) string {
			l := filepath.Join(t.TempDir(), "link.tar")
			if err := os.Symlink(writePack(t, pack), l); err != nil {
				t.Fatal(err)
			}
			return l
		}},
		"symlinked exclude": {prepare: func(t *testing.T, ws, outside string) {
			target := filepath.Join(outside, "exclude")
			_ = os.WriteFile(target, nil, 0o600)
			_ = os.Remove(filepath.Join(ws, ".git", "info", "exclude"))
			_ = os.MkdirAll(filepath.Join(ws, ".git", "info"), 0o755)
			if err := os.Symlink(target, filepath.Join(ws, ".git", "info", "exclude")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			outside := t.TempDir()
			ws := filepath.Join(t.TempDir(), "ws")
			gitRepo(t, ws)
			pack, d := good, goodDigest
			if c.entries != nil {
				pack, d = contextTar(t, c.entries...)
			}
			if c.digest != "" {
				d = c.digest
			}
			if c.prepare != nil {
				c.prepare(t, ws, outside)
			}
			p := writePack(t, pack)
			if c.pack != nil {
				p = c.pack(t, pack)
			}
			if err := unpackContext(ws, p, d); err == nil {
				t.Fatal("accepted")
			}
			if ents, _ := os.ReadDir(outside); len(ents) > 1 || len(ents) == 1 && ents[0].Name() != "exclude" {
				t.Fatalf("wrote outside the workspace: %v", ents)
			}
			if b, _ := os.ReadFile(filepath.Join(outside, "exclude")); len(b) != 0 {
				t.Fatalf("wrote through a symlinked exclude: %q", b)
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(ws), "escape")); !os.IsNotExist(err) {
				t.Fatalf("a traversal escaped: %v", err)
			}
		})
	}
	// A digest mismatch is caught before anything is made.
	ws := filepath.Join(t.TempDir(), "ws")
	gitRepo(t, ws)
	if err := unpackContext(ws, writePack(t, []byte("not the pack")), goodDigest); err == nil {
		t.Fatal("mismatch accepted")
	}
	if _, err := os.Lstat(filepath.Join(ws, ".spawn")); !os.IsNotExist(err) {
		t.Fatalf("a mismatched pack made .spawn: %v", err)
	}
}

// excludeContext is idempotent: the line once, on a line of its own, an
// unterminated last line ended first; .git/info made when missing.
func TestExcludeContextIdempotent(t *testing.T) {
	for name, c := range map[string]struct{ before, want string }{
		"none":           {"", ContextExclude + "\n"},
		"unterminated":   {"*.log", "*.log\n" + ContextExclude + "\n"},
		"terminated":     {"# git ls-files\n*.log\n", "# git ls-files\n*.log\n" + ContextExclude + "\n"},
		"already listed": {"*.log\n" + ContextExclude + "\n", "*.log\n" + ContextExclude + "\n"},
		"no info dir":    {"-", ContextExclude + "\n"},
	} {
		ws := filepath.Join(t.TempDir(), "ws")
		gitRepo(t, ws)
		info := filepath.Join(ws, ".git", "info")
		if err := os.RemoveAll(info); err != nil {
			t.Fatal(err)
		}
		if c.before != "-" {
			_ = os.MkdirAll(info, 0o755)
			if c.before != "" {
				if err := os.WriteFile(filepath.Join(info, "exclude"), []byte(c.before), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		r, err := os.OpenRoot(ws)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if err := excludeContext(r); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		r.Close()
		if b, err := os.ReadFile(filepath.Join(info, "exclude")); err != nil || string(b) != c.want {
			t.Errorf("%s: %q %v, want %q", name, b, err, c.want)
		}
	}
}

// The node's copy: a 0700 context directory, a 0400 pack of the digest; a
// store file that no longer hashes to it is a digest mismatch, no copy
// left.
func TestStageContextPack(t *testing.T) {
	pack, d := goodContext(t)
	src := writePack(t, pack)
	jobDir := t.TempDir()
	if err := stageContextPack(src, jobDir, d); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(ContextPackFile(jobDir)); err != nil || !bytes.Equal(b, pack) {
		t.Fatalf("staged %d bytes %v", len(b), err)
	}
	if fi, _ := os.Stat(ContextDir(jobDir)); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("context dir %v", fi)
	}
	if fi, _ := os.Lstat(ContextPackFile(jobDir)); fi == nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("pack %v", fi)
	}
	if err := stageContextPack(src, jobDir, d); err == nil {
		t.Fatal("staged over an existing context directory")
	}
	jobDir = t.TempDir()
	err := stageContextPack(writePack(t, []byte("changed")), jobDir, d)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeDigestMismatch {
		t.Fatalf("mismatch: %v", err)
	}
	if _, err := os.Lstat(ContextPackFile(jobDir)); !os.IsNotExist(err) {
		t.Fatalf("a mismatched copy left: %v", err)
	}
}

// agent-wrap takes --context with --context-digest (both or neither,
// absolute, sha256:<64 hex>).
func TestParseWrapArgsContext(t *testing.T) {
	base := strings.Repeat("a", 40)
	d := "sha256:" + strings.Repeat("b", 64)
	args := func(extra ...string) []string {
		return append(append([]string{"--dir", "/d", "--out", "/o", "--mirror", "/m", "--base", base}, extra...), "--", "claude")
	}
	o, err := ParseWrapArgs(args("--context", "/j/context/pack.tar", "--context-digest", d))
	if err != nil || o.Context != "/j/context/pack.tar" || o.ContextDigest != d {
		t.Fatalf("%+v %v", o, err)
	}
	if o, err := ParseWrapArgs(args()); err != nil || o.Context != "" || o.ContextDigest != "" {
		t.Fatalf("no context: %+v %v", o, err)
	}
	for _, bad := range [][]string{
		{"--context", "/j/context/pack.tar"},
		{"--context-digest", d},
		{"--context", "rel/pack.tar", "--context-digest", d},
		{"--context", "/j/context/pack.tar", "--context-digest", strings.Repeat("b", 64)},
		{"--context", "/j/context/pack.tar", "--context-digest", "sha256:" + strings.Repeat("B", 64)},
	} {
		if _, err := ParseWrapArgs(args(bad...)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// The wrapper end to end: the engine reads the unpacked context and runs
// its own `git add -A` + commit; the context never enters a commit, a
// .spawn/handoff.json it wrote does; a pack not of its digest fails the
// launch before the engine runs (no hand-back).
func TestWrapUnpacksContext(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	pack, d := goodContext(t)
	packPath := writePack(t, pack)
	script := `set -e
cp .spawn/context/notes/plan.md seen.txt
printf '{"next":"x"}' > .spawn/handoff.json
git add -A && git commit -qm "engine's own commit"`
	dir, out := t.TempDir(), t.TempDir()
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base, Context: packPath, ContextDigest: d,
		Engine: []string{"/bin/sh", "-c", script}, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatal(err)
	}
	var h Handoff
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(dir, "ws")
	tree, err := exec.Command("git", "-C", ws, "ls-tree", "-r", "--name-only", h.Head).Output()
	if err != nil || strings.Contains(string(tree), ".spawn/context") || !strings.Contains(string(tree), "seen.txt") ||
		!strings.Contains(string(tree), ".spawn/handoff.json") {
		t.Fatalf("committed tree %q %v", tree, err)
	}
	if b, _ := exec.Command("git", "-C", ws, "show", h.Head+":seen.txt").Output(); string(b) != "the plan\n" {
		t.Fatalf("seen.txt %q", b)
	}
	if heads, err := exec.Command("git", "bundle", "list-heads", filepath.Join(out, BundleFile)).Output(); err != nil || !strings.Contains(string(heads), h.Head) {
		t.Fatalf("bundle heads %s %v", heads, err)
	}

	// Fail closed: another pack at the path, or another digest.
	other, _ := contextTar(t, ctxEntry{name: "x", typ: tar.TypeReg, body: "x"})
	for name, o := range map[string]WrapOptions{
		"pack changed": {Context: writePack(t, other), ContextDigest: d},
		"no pack":      {Context: filepath.Join(t.TempDir(), "missing.tar"), ContextDigest: d},
		"unsafe pack": func() WrapOptions {
			p, pd := contextTar(t, ctxEntry{name: "../escape", typ: tar.TypeReg, body: "x"})
			return WrapOptions{Context: writePack(t, p), ContextDigest: pd}
		}(),
	} {
		dir, out := t.TempDir(), t.TempDir()
		marker := filepath.Join(t.TempDir(), "engine-ran")
		var stderr bytes.Buffer
		o.Dir, o.Out, o.Mirror, o.Base = dir, out, mirror, base
		o.Engine = []string{"/bin/sh", "-c", "touch " + marker}
		o.Stdin, o.Stdout, o.Stderr = strings.NewReader(""), &bytes.Buffer{}, &stderr
		if code := Wrap(o); code != WrapFailedExit || !strings.Contains(stderr.String(), "context pack") {
			t.Errorf("%s: code %d %q", name, code, stderr.String())
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("%s: the engine ran", name)
		}
		if _, err := os.Stat(filepath.Join(out, HandoffFile)); !os.IsNotExist(err) {
			t.Errorf("%s: a hand-back", name)
		}
	}
}

// fixedArtifacts serves one stored pack (or an error) and counts releases.
type fixedArtifacts struct {
	path     string
	err      error
	released *atomic.Int32
}

func (f fixedArtifacts) FetchArtifact(_ context.Context, holder string, a proto.ArtifactURL) (string, func(), error) {
	if f.err != nil {
		return "", nil, f.err
	}
	if !strings.HasSuffix(holder, ".context") || a.Role != proto.ArtifactRoleContextPack {
		return "", nil, errors.New("unexpected fetch")
	}
	return f.path, func() { f.released.Add(1) }, nil
}

// runR2Context runs an attended runtime-2 job whose grant names a context
// pack of digest d and size, its store answering with art, and returns the
// result meta, the spawn-hc request, the job directory and the result
// directory. The grant goes the wire's way: JSON, signed, VerifyGrant
// (ParseAgentGrantInputs, Grant.ContextPack), then Start (stageContext).
func runR2Context(t *testing.T, art Artifacts, d string, size int64) (result.Meta, *procHerdr, string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	r2EngineExtra = `cp .spawn/context/notes/plan.md ctx.txt`
	defer func() { r2EngineExtra = "" }()
	root, mirror, base, home, engine := r2Setup(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gitPath, _ := exec.LookPath("git")
	h := &procHerdr{}
	e, err := New(Config{
		WorkRoot: filepath.Join(root, "agent-work"), Node: "n1", BootID: "b00tb00t-0000",
		Capacities: map[string]int64{"agent_claude": 1}, Engines: map[string]string{"claude": engine},
		EngineHomes: map[string]string{"claude": home}, Mirrors: fixedMirror{mirror}, Artifacts: art, Self: self,
		Path: filepath.Dir(gitPath) + ":/usr/bin:/bin", Herdr: h, PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	g := signedContextGrant(t, base, d, size)
	resDir := filepath.Join(root, "results", "agent-0123456789.2")
	job, err := e.Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("job did not finish")
	}
	line, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	if err != nil {
		t.Fatalf("no meta: %v\n%s", err, h.out.String())
	}
	var meta result.Meta
	if err := json.Unmarshal(line, &meta); err != nil {
		t.Fatal(err)
	}
	return meta, h, filepath.Join(root, "agent-work", "agent-0123456789.2"), resDir
}

// Runtime 2 end to end with a context pack: fetched through the store,
// staged in the job directory, handed to agent-wrap by path and digest,
// read by the engine from .spawn/context, never in the bundle; the staged
// copy and the store pin are gone with the job.
func TestRuntime2ContextPack(t *testing.T) {
	pack, d := goodContext(t)
	var released atomic.Int32
	meta, h, jobDir, resDir := runR2Context(t, fixedArtifacts{path: writePack(t, pack), released: &released}, d, int64(len(pack)))
	argv := strings.Join(h.req.Argv, " ")
	if !strings.Contains(argv, " --context "+ContextPackFile(jobDir)+" --context-digest "+d+" -- ") {
		t.Fatalf("argv: %s", argv)
	}
	if meta.ExitCode == nil || *meta.ExitCode != 3 || meta.WrapperError != "" || meta.AgentReturn == nil {
		t.Fatalf("meta: %+v\n%s", meta, h.out.String())
	}
	ret := meta.AgentReturn
	mirror := fixedMirrorDir(t, h)
	bundle := filepath.Join(resDir, result.BundleFile)
	git(t, mirror, "fetch", "-q", bundle, "HEAD:refs/heads/agent")
	if got := git(t, mirror, "show", ret.Head+":ctx.txt"); got != "the plan" {
		t.Fatalf("ctx.txt at head: %q", got)
	}
	if out := git(t, mirror, "ls-tree", "-r", "--name-only", ret.Head); strings.Contains(out, ".spawn") {
		t.Fatalf("tree: %s", out)
	}
	if released.Load() != 1 {
		t.Fatalf("store pin released %d times", released.Load())
	}
	if _, err := os.Lstat(ContextDir(jobDir)); !os.IsNotExist(err) {
		t.Fatalf("staged context left: %v", err)
	}
}

// signedContextGrant is an attended workspace grant with a context pack,
// as the node takes it off the wire: its JSON signed by a primary and
// opened with VerifyGrant.
func signedContextGrant(t *testing.T, base, d string, size int64) *proto.Grant {
	t.Helper()
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const node = "node-ctx"
	now := uint64(time.Now().UnixMilli())
	raw := []byte(`{"v":1,"job_id":"agent-0123456789","lease_epoch":2,"node_id":"` + node + `","kind":"agent",` +
		`"expires_ms":` + strconv.FormatUint(now+600_000, 10) + `,"attempt":1,"cost":{"agent_claude":1},"timeout_s":600,` +
		`"inputs":{"engine":"claude","workspace":{"repo":"spawn","base":"` + base + `"},"prompt_mode":"interactive","context_digest":"` + d + `"},` +
		`"env":{},"requires":{},"artifact_urls":[{"role":"context_pack","digest":"` + d + `","size":` + strconv.FormatInt(size, 10) +
		`,"url":"/node/v1/artifacts/` + d + `"}]}`)
	sg := proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(primPriv, proto.GrantSigningInput(raw)))}
	g, _, err := proto.VerifyGrant(primPub, sg, node, now)
	if err != nil {
		t.Fatalf("VerifyGrant: %v\n%s", err, raw)
	}
	return g
}

// fixedMirrorDir is the --mirror agent-wrap ran with.
func fixedMirrorDir(t *testing.T, h *procHerdr) string {
	t.Helper()
	for i, a := range h.req.Argv {
		if a == "--mirror" && i+1 < len(h.req.Argv) {
			return h.req.Argv[i+1]
		}
	}
	t.Fatalf("no --mirror in %v", h.req.Argv)
	return ""
}

// A context pack the store cannot verify, or one whose staged copy is not
// the digest's, fails the job before the engine starts: digest_mismatch
// or fetch_failed, no agent_return, nothing staged left.
func TestRuntime2ContextPackFailsClosed(t *testing.T) {
	pack, d := goodContext(t)
	for name, c := range map[string]struct {
		art  fixedArtifacts
		want string
	}{
		"store mismatch": {fixedArtifacts{err: &artifacts.Error{Code: artifacts.CodeDigestMismatch, Digest: d, Err: errors.New("bad bytes")}}, result.WrapDigestMismatch},
		"fetch failed":   {fixedArtifacts{err: &artifacts.Error{Code: artifacts.CodeFetchFailed, Digest: d, Err: errors.New("503")}}, result.WrapFetchFailed},
		"copy mismatch":  {fixedArtifacts{path: writePack(t, append(bytes.Clone(pack), 0)), released: new(atomic.Int32)}, result.WrapDigestMismatch},
	} {
		meta, h, jobDir, _ := runR2Context(t, c.art, d, int64(len(pack)))
		if meta.WrapperError != c.want || meta.AgentReturn != nil || meta.ExitCode != nil {
			t.Errorf("%s: meta %+v", name, meta)
		}
		if len(h.req.Argv) != 0 {
			t.Errorf("%s: launched %v", name, h.req.Argv)
		}
		if _, err := os.Lstat(ContextDir(jobDir)); !os.IsNotExist(err) {
			t.Errorf("%s: staged context left: %v", name, err)
		}
	}
	// A node with no artifact store refuses the pack (inputs_missing).
	meta, _, _, _ := runR2Context(t, nil, d, int64(len(pack)))
	if meta.WrapperError != result.WrapInputsMissing {
		t.Fatalf("no store: %+v", meta)
	}
}

// The jail binds the job's context directory read-only at its own path
// (its mount point made in the masked agent root's shell before that is
// read-only, the bind after the writable ones) and hands agent-wrap the
// pack; a launch without a context pack binds nothing of it, and one whose
// context directory is missing is refused.
func TestJailContextBind(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	agentRoot := mk("data01/spawn-node/agent")
	dir := mk("data01/spawn-node/agent/agent-0123456789.2")
	home := mk("homes/claude")
	mirror := mk("repos/spawn.git")
	self := filepath.Join(mk("bin"), "spawn-node")
	if err := os.WriteFile(self, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	empty, emptyDir := filepath.Join(root, "empty"), filepath.Join(root, "empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	j := Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir, Masks: []string{agentRoot}}
	d := "sha256:" + strings.Repeat("ab", 32)
	l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 1024}, Dir: dir, Home: home, Self: self, Mirror: mirror,
		Base: strings.Repeat("a", 40), Engine: []string{"claude"}, Env: map[string]string{}}

	argv, err := j.Argv(l)
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(argv, " "); strings.Contains(s, ContextDir(dir)) || strings.Contains(s, "--context") {
		t.Fatalf("no context pack, yet: %s", s)
	}

	l.ContextDigest = d
	if _, err := j.Argv(l); err == nil {
		t.Fatal("a missing context directory accepted")
	}
	if err := os.Mkdir(ContextDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	argv, err = j.Argv(l)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(argv, " ")
	ctx := ContextDir(dir)
	mountPoint := strings.Index(s, "--dir "+ctx+" ")
	shellRO := strings.Index(s, "--remount-ro "+agentRoot+" ")
	homeBind := strings.Index(s, "--bind "+home+" "+home+" ")
	roBind := strings.Index(s, "--ro-bind "+ctx+" "+ctx+" ")
	if mountPoint < 0 || shellRO < mountPoint || homeBind < shellRO || roBind < homeBind || strings.Contains(s, "--bind "+ctx+" ") {
		t.Fatalf("context mounts: %s", s)
	}
	if !strings.Contains(s, " --base "+l.Base+" --context "+ContextPackFile(dir)+" --context-digest "+d+" -- claude") {
		t.Fatalf("agent-wrap: %s", s)
	}
}

// wrapContext runs agent-wrap with the good context pack around the shell
// script, and returns its status, the out directory, the workspace and
// stderr.
func wrapContext(t *testing.T, script string) (int, string, string, string) {
	t.Helper()
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	pack, d := goodContext(t)
	dir, out := t.TempDir(), t.TempDir()
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base, Context: writePack(t, pack), ContextDigest: d,
		Engine: []string{"/bin/sh", "-c", script}, Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	return code, out, filepath.Join(dir, "ws"), stderr.String()
}

// handedBack is the head handoff.json names and its committed tree.
func handedBack(t *testing.T, out, ws string) (string, string) {
	t.Helper()
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatal(err)
	}
	var h Handoff
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	tree, err := exec.Command("git", "-C", ws, "ls-tree", "-r", "--name-only", h.Head).Output()
	if err != nil {
		t.Fatal(err)
	}
	return h.Head, string(tree)
}

// CR R1 P1-2: no commit of the hand-back may carry the context pack, even
// one the engine made itself and undid later, or one a .gitignore let in;
// a history the engine rewrote (a graft) is refused too. The wrapper then
// hands nothing back.
func TestWrapRefusesContextInHistory(t *testing.T) {
	for name, script := range map[string]string{
		"gitignore re-include": `set -e
printf '!.spawn/context/\n!.spawn/context/**\n' > .gitignore
git add -A && git commit -qm "re-included"`,
		"added then removed": `set -e
git add -f .spawn/context && git commit -qm leak
git rm -rq --cached .spawn/context && git commit -qm unleak`,
		"merged in": `set -e
b=$(git rev-parse HEAD)
git checkout -q -b side && git add -f .spawn/context && git commit -qm side
git checkout -q --detach "$b" && printf x > x.txt && git add x.txt && git commit -qm main
git merge -q --no-edit -s ours side`,
		"graft": `set -e
printf w > w.txt && git add w.txt && git commit -qm w
git rev-parse HEAD > .git/info/grafts`,
	} {
		code, out, _, stderr := wrapContext(t, script)
		if code != WrapFailedExit {
			t.Errorf("%s: code %d %s", name, code, stderr)
		}
		if _, err := os.Stat(filepath.Join(out, HandoffFile)); !os.IsNotExist(err) {
			t.Errorf("%s: handed back (%v) %s", name, err, stderr)
		}
		if _, err := os.Stat(filepath.Join(out, BundleFile)); !os.IsNotExist(err) {
			t.Errorf("%s: a bundle was made (%v)", name, err)
		}
	}
}

// CR R1 P1-3: a context job that exits 0 without committing hands its
// .spawn/handoff.json back in the wrapper's commit, alone of .spawn (no
// report, no context); a failed exit does not; a symlinked or oversized
// handoff.json fails the hand-back.
func TestWrapCommitsHandoffOnCleanExit(t *testing.T) {
	write := `printf work > work.txt && printf '{"next":"x"}' > .spawn/handoff.json && printf R > .spawn/report.md`
	code, out, ws, stderr := wrapContext(t, write)
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr)
	}
	head, tree := handedBack(t, out, ws)
	if !strings.Contains(tree, "work.txt") || !strings.Contains(tree, SpawnHandoffPath) ||
		strings.Contains(tree, ".spawn/report.md") || strings.Contains(tree, ".spawn/context") {
		t.Fatalf("tree %q", tree)
	}
	if b, _ := exec.Command("git", "-C", ws, "show", head+":"+SpawnHandoffPath).Output(); string(b) != `{"next":"x"}` {
		t.Fatalf("handoff.json %q", b)
	}
	if r, _ := os.ReadFile(filepath.Join(out, ReportFile)); string(r) != "R" {
		t.Fatalf("report %q", r)
	}

	code, out, ws, stderr = wrapContext(t, write+"; exit 3")
	if code != 3 {
		t.Fatalf("exit 3: code %d %s", code, stderr)
	}
	if _, tree := handedBack(t, out, ws); strings.Contains(tree, ".spawn") || !strings.Contains(tree, "work.txt") {
		t.Fatalf("exit 3: tree %q", tree)
	}

	for name, script := range map[string]string{
		"symlink":  `printf secret > secret.txt && ln -s ../secret.txt .spawn/handoff.json`,
		"oversize": `head -c 1048577 /dev/zero > .spawn/handoff.json`,
	} {
		code, out, _, stderr := wrapContext(t, script)
		if code != WrapFailedExit || !strings.Contains(stderr, SpawnHandoffPath) {
			t.Errorf("%s: code %d %s", name, code, stderr)
		}
		if _, err := os.Stat(filepath.Join(out, HandoffFile)); !os.IsNotExist(err) {
			t.Errorf("%s: handed back", name)
		}
	}
}
