package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func init() {
	commands["cas"] = cmdCAS
	extraUsage = append(extraUsage, `
  spawn-node cas inspect [--cas <dir>] [--root <dir>] [--json]
      Read-only summary of d6-cas-v1 layout health and object counts.
  spawn-node cas verify [--cas <dir>] [--root <dir>] [--digest <sha256:...> | --all] [--json]
      Strictly read-only SHA-256 and format verification of CAS objects and chunk indexes.
  spawn-node cas project-oid [--cas <dir>] [--root <dir>] --tree <sha256:...> [--json]
      Project a canonical spawn-tree-v1 digest into its deterministic Git SHA-1 tree OID.
  spawn-node cas materialize [--cas <dir>] [--root <dir>] --tree <sha256:...> --dest <empty-dir> [--json]
      Verify and materialize a canonical spawn-tree-v1 snapshot tree into an empty directory read-only from CAS.
`)
}

type projectOIDReport struct {
	CAS    string `json:"cas"`
	Tree   string `json:"tree"`
	GitOID string `json:"git_oid"`
}

func cmdCAS(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "spawn-node cas: subcommand required (inspect, verify, project-oid, materialize)")
		return exitUsage
	}
	switch args[0] {
	case "inspect":
		return cmdCASInspect(args[1:], stdout, stderr)
	case "verify":
		return cmdCASVerify(args[1:], stdout, stderr)
	case "project-oid":
		return cmdCASProjectOID(args[1:], stdout, stderr)
	case "materialize":
		return cmdCASMaterialize(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "spawn-node cas: unknown subcommand %q (want inspect, verify, project-oid, or materialize)\n", args[0])
		return exitUsage
	}
}

func resolveCASDir(casFlag, rootFlag string) (string, error) {
	if casFlag != "" {
		return filepath.Abs(casFlag)
	}
	dir, err := rootDir(rootFlag)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cas"), nil
}

func cmdCASInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	casRoot := fs.String("cas", "", "CAS root directory (default <root>/cas)")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node cas inspect: unexpected positional arguments")
		return exitUsage
	}
	casDir, err := resolveCASDir(*casRoot, *root)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas inspect:", err)
		return exitFailure
	}

	rep := d6cas.Inspect(casDir)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "spawn-node cas inspect:", err)
			return exitFailure
		}
		return exitOK
	}

	fmt.Fprintf(stdout, "cas: path=%s exists=%t initialized=%t marker_valid=%t healthy=%t objects=%d chunk_indexes=%d pins=%d tmp=%d\n",
		rep.Path, rep.Exists, rep.Initialized, rep.MarkerValid, rep.Healthy,
		rep.ObjectCount, rep.ChunkIndexCount, rep.PinCount, rep.TmpCount)
	if len(rep.Issues) > 0 {
		fmt.Fprintf(stdout, "issues: %s\n", strings.Join(rep.Issues, "; "))
	}
	return exitOK
}

func cmdCASVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	casRoot := fs.String("cas", "", "CAS root directory (default <root>/cas)")
	digestFlag := fs.String("digest", "", "single sha256:<64 hex> digest to verify")
	allFlag := fs.Bool("all", false, "verify all objects and chunk indexes (default)")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node cas verify: unexpected positional arguments")
		return exitUsage
	}
	if *digestFlag != "" && *allFlag {
		fmt.Fprintln(stderr, "spawn-node cas verify: --digest and --all are mutually exclusive")
		return exitUsage
	}

	var targetDigest d6cas.Digest
	mode := "all"
	if *digestFlag != "" {
		mode = "digest"
		parsed, err := d6cas.ParseDigest(*digestFlag)
		if err != nil {
			fmt.Fprintln(stderr, "spawn-node cas verify:", err)
			return exitUsage
		}
		targetDigest = parsed
	}

	casDir, err := resolveCASDir(*casRoot, *root)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas verify:", err)
		return exitFailure
	}

	store, err := d6cas.OpenReadOnly(casDir)
	if err != nil {
		if *asJSON {
			rep := d6cas.VerifyReport{
				Path:   casDir,
				Mode:   mode,
				Digest: *digestFlag,
				OK:     false,
				Failures: []d6cas.VerifyFailure{{
					Kind:  "store",
					Path:  casDir,
					Error: err.Error(),
				}},
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Fprintln(stderr, "spawn-node cas verify:", err)
		}
		return exitFailure
	}

	var rep d6cas.VerifyReport
	if mode == "digest" {
		rep = store.VerifyDigest(targetDigest)
	} else {
		rep = store.VerifyAll()
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "spawn-node cas verify:", err)
			return exitFailure
		}
	} else {
		fmt.Fprintf(stdout, "cas verify (%s): path=%s ok=%t objects=%d chunk_indexes=%d failures=%d\n",
			rep.Mode, rep.Path, rep.OK, rep.ObjectsChecked, rep.ChunkIndexesChecked, len(rep.Failures))
		for _, f := range rep.Failures {
			if f.Digest != "" {
				fmt.Fprintf(stdout, "failure [%s] %s (%s): %s\n", f.Kind, f.Path, f.Digest, f.Error)
			} else {
				fmt.Fprintf(stdout, "failure [%s] %s: %s\n", f.Kind, f.Path, f.Error)
			}
		}
	}
	if !rep.OK {
		return exitFailure
	}
	return exitOK
}

func cmdCASProjectOID(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas project-oid", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	casRoot := fs.String("cas", "", "CAS root directory (default <root>/cas)")
	treeFlag := fs.String("tree", "", "canonical spawn-tree-v1 digest (sha256:<64 hex>)")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *treeFlag == "" {
		fmt.Fprintln(stderr, "spawn-node cas project-oid: --tree <sha256:...> is required")
		return exitUsage
	}
	treeDigest, err := d6cas.ParseDigest(*treeFlag)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas project-oid:", err)
		return exitUsage
	}
	casDir, err := resolveCASDir(*casRoot, *root)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas project-oid:", err)
		return exitFailure
	}

	store, err := d6cas.OpenReadOnly(casDir)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas project-oid:", err)
		return exitFailure
	}
	oid, err := store.ProjectTreeOID(treeDigest, d6cas.NewGitOidCache())
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas project-oid:", err)
		return exitFailure
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(projectOIDReport{
			CAS:    store.Root(),
			Tree:   treeDigest.String(),
			GitOID: oid.Hex(),
		}); err != nil {
			fmt.Fprintln(stderr, "spawn-node cas project-oid:", err)
			return exitFailure
		}
		return exitOK
	}

	fmt.Fprintf(stdout, "cas: %s\n", store.Root())
	fmt.Fprintf(stdout, "tree: %s\n", treeDigest)
	fmt.Fprintf(stdout, "git_oid: %s\n", oid.Hex())
	return exitOK
}

func cmdCASMaterialize(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cas materialize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	casRoot := fs.String("cas", "", "CAS root directory (default <root>/cas)")
	treeFlag := fs.String("tree", "", "canonical spawn-tree-v1 digest (sha256:<64 hex>)")
	destFlag := fs.String("dest", "", "empty or new destination directory")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 || *treeFlag == "" || strings.TrimSpace(*destFlag) == "" {
		fmt.Fprintln(stderr, "spawn-node cas materialize: --tree <sha256:...> and --dest <empty-dir> are required")
		return exitUsage
	}
	treeDigest, err := d6cas.ParseDigest(*treeFlag)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas materialize:", err)
		return exitUsage
	}
	casDir, err := resolveCASDir(*casRoot, *root)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas materialize:", err)
		return exitFailure
	}

	store, err := d6cas.OpenReadOnly(casDir)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas materialize:", err)
		return exitFailure
	}
	rep, err := store.MaterializeTree(treeDigest, *destFlag)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node cas materialize:", err)
		return exitFailure
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "spawn-node cas materialize:", err)
			return exitFailure
		}
		return exitOK
	}

	fmt.Fprintf(stdout, "cas materialize: tree=%s dest=%s files=%d dirs=%d symlinks=%d gitlinks=%d bytes=%d\n",
		rep.Tree, rep.Dest, rep.Files, rep.Dirs, rep.Symlinks, len(rep.Gitlinks), rep.Bytes)
	return exitOK
}
