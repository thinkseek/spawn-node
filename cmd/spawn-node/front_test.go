package main

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/front"
)

func TestFrontCLIParsesRolesAndFlags(t *testing.T) {
	var errb bytes.Buffer
	roles, opts, err := parseFrontFlags([]string{
		"--serve", "edge,node,outbound",
		"--core-sock", "/tmp/c.sock",
		"--listen", "127.0.0.1:8788",
		"--node-listen", "127.0.0.1:18097",
		"--node-key-file", "/tmp/gw.pk8",
		"--cas", "/tmp/cas",
		"--artifacts", "/tmp/art",
		"--results", "/tmp/res",
		"--out-sock", "/tmp/o.sock",
		"--jev-base-url", "https://api.typesafe.ai",
	}, &errb)
	if err != nil {
		t.Fatalf("parseFrontFlags failed: %v (%s)", err, errb.String())
	}
	if !reflect.DeepEqual(roles, []string{"edge", "node", "outbound"}) {
		t.Fatalf("roles = %v", roles)
	}
	if opts.edgeListen != "127.0.0.1:8788" || opts.nodeListen != "127.0.0.1:18097" || opts.outSock != "/tmp/o.sock" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if opts.bindRetryTimeout != front.DefaultBindRetryTimeout {
		t.Fatalf("default bindRetryTimeout = %v, want %v", opts.bindRetryTimeout, front.DefaultBindRetryTimeout)
	}

	_, explicitOpts, err := parseFrontFlags([]string{
		"--serve", "edge",
		"--bind-retry-timeout", "250ms",
	}, &errb)
	if err != nil || explicitOpts.bindRetryTimeout != 250*time.Millisecond {
		t.Fatalf("explicit --bind-retry-timeout = (%v, %v), want 250ms", explicitOpts.bindRetryTimeout, err)
	}
	_, zeroOpts, err := parseFrontFlags([]string{
		"--serve", "edge",
		"--bind-retry-timeout", "0s",
	}, &errb)
	if err != nil || zeroOpts.bindRetryTimeout != 0 {
		t.Fatalf("zero --bind-retry-timeout = (%v, %v), want 0", zeroOpts.bindRetryTimeout, err)
	}
	if code := run([]string{"front", "--serve", "edge", "--bind-retry-timeout", "-1s"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("negative --bind-retry-timeout exit = %d, want exitUsage", code)
	}

	if code := run([]string{"front", "--serve", "bogus"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("bogus role exit = %d, want exitUsage", code)
	}
	if code := run([]string{"front", "--serve", "edge,edge"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("duplicate role exit = %d, want exitUsage", code)
	}
	if code := run([]string{"front", "--serve", "node", "--core-sock", "/tmp/missing.sock"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("node without --node-key-file exit = %d, want exitUsage", code)
	}
	if code := run([]string{"coord", "--max-envelope-bytes", "0"}, nil, &errb, &errb); code != exitUsage {
		t.Fatalf("coord zero cap exit = %d, want exitUsage", code)
	}

	// Refuse zero-DB env cleanly across front and coord entrypoints.
	t.Setenv("SPAWN_DATABASE_URL", "postgres://forbidden")
	errb.Reset()
	tmpKey := filepath.Join(t.TempDir(), "k.pk8")
	if code := run([]string{"front", "--serve", "node", "--core-sock", "/tmp/c.sock", "--node-key-file", tmpKey}, nil, &errb, &errb); code != exitFailure || !strings.Contains(errb.String(), "DATABASE_URL") {
		t.Fatalf("front with DATABASE_URL exit=%d err=%q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"coord"}, nil, &errb, &errb); code != exitFailure || !strings.Contains(errb.String(), "DATABASE_URL") {
		t.Fatalf("coord with DATABASE_URL exit=%d err=%q", code, errb.String())
	}
}
