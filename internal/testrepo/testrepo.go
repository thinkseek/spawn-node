// Package testrepo builds deterministic inputs for tests: a two-commit git
// repository with fixed authors and dates (so commit ids never change), the
// bundles the primary would publish, and deterministic ustar packs. It is
// test support only; nothing in the daemon imports it.
package testrepo

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Repo is a scratch repository with a base and a candidate commit.
type Repo struct {
	Dir       string
	Base      string
	Candidate string
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=spawn", "GIT_AUTHOR_EMAIL=spawn@localhost", "GIT_AUTHOR_DATE=1795600000 +0000",
		"GIT_COMMITTER_NAME=spawn", "GIT_COMMITTER_EMAIL=spawn@localhost", "GIT_COMMITTER_DATE=1795600000 +0000",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

// Make creates the repository in dir: base adds README, candidate edits it.
func Make(dir string) (*Repo, error) {
	steps := [][]string{{"init", "-q", "-b", "main"}, {"config", "commit.gpgsign", "false"}}
	for _, s := range steps {
		if _, err := git(dir, s...); err != nil {
			return nil, err
		}
	}
	commit := func(content, msg string) (string, error) {
		if err := os.WriteFile(filepath.Join(dir, "README"), []byte(content), 0o644); err != nil {
			return "", err
		}
		if _, err := git(dir, "add", "README"); err != nil {
			return "", err
		}
		if _, err := git(dir, "commit", "-q", "-m", msg); err != nil {
			return "", err
		}
		return git(dir, "rev-parse", "HEAD")
	}
	base, err := commit("base\n", "base")
	if err != nil {
		return nil, err
	}
	cand, err := commit("candidate\n", "candidate")
	if err != nil {
		return nil, err
	}
	if _, err := git(dir, "branch", "spawn-base", base); err != nil {
		return nil, err
	}
	if _, err := git(dir, "branch", "spawn-candidate", cand); err != nil {
		return nil, err
	}
	return &Repo{dir, base, cand}, nil
}

// Baseline is a full bundle of the base (the deploy/gate-runner.sh recipe:
// bundles want refs, not bare ids).
func (r *Repo) Baseline(out string) ([]byte, error) {
	if _, err := git(r.Dir, "bundle", "create", out, "spawn-base"); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}

// Delta is the candidate with the base as prerequisite.
func (r *Repo) Delta(out string) ([]byte, error) {
	if _, err := git(r.Dir, "bundle", "create", out, "spawn-base..spawn-candidate"); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}

// File is one entry of a pack.
type File struct {
	Body string
	Exec bool
}

// Pack is a deterministic ustar of files (sorted names, mtime 0, owner 0,
// directories implied), as `tar --sort=name --mtime=@0 --owner=0 --group=0
// --numeric-owner --format=ustar` makes it.
func Pack(files map[string]File) []byte {
	names := make([]string, 0, len(files))
	dirs := map[string]bool{}
	for n := range files {
		names = append(names, n)
		for d := filepath.Dir(n); d != "." && d != "/"; d = filepath.Dir(d) {
			dirs[d+"/"] = true
		}
	}
	for d := range dirs {
		names = append(names, d)
	}
	sort.Strings(names)
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, n := range names {
		h := &tar.Header{Name: n, Format: tar.FormatUSTAR, Uname: "", Gname: ""}
		if strings.HasSuffix(n, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		} else {
			f := files[n]
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o644, int64(len(f.Body))
			if f.Exec {
				h.Mode = 0o755
			}
		}
		if err := w.WriteHeader(h); err != nil {
			panic(err)
		}
		if h.Typeflag == tar.TypeReg {
			w.Write([]byte(files[n].Body))
		}
	}
	w.Close()
	return b.Bytes()
}

// FixtureTree reads testdata/node-protocol-v1/tree (whose tree_sha256_v1
// is a golden value) as pack files under prefix.
func FixtureTree(fixtureDir, prefix string) (map[string]File, error) {
	out := map[string]File{}
	root := filepath.Join(fixtureDir, "tree")
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		b, err := os.ReadFile(p)
		out[prefix+"/"+filepath.ToSlash(rel)] = File{Body: string(b), Exec: fi.Mode()&0o111 != 0}
		return err
	})
	return out, err
}
