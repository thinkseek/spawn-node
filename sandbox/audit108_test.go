//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Audit 108 P1-1: a status stream over maxStatusBytes fails closed even when
// valid JSON lines appear within the cap; nothing parsed before the cap is
// trusted.
func TestNamespaceStatusOverCapFailsClosedAudit108(t *testing.T) {
	script := filepath.Join(t.TempDir(), "fake-supervisor.sh")
	valid := `{"started":true,"exit_code":0,"has_verdict":false}`
	pad := maxStatusBytes + 1 - len(valid) - 1
	body := fmt.Sprintf(`#!/bin/sh
printf '%%s' "$$" >&5
exec 5>&-
printf '%%s\n' '%s' >&4
head -c %s /dev/zero | tr '\0' x >&4
exit 0
`, valid, strconv.Itoa(pad))
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{
		Slot: t.TempDir(), Argv: []string{"true"},
		Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "v",
	}
	var out bytes.Buffer
	p, err := Namespace{Exe: script}.Start(context.Background(), plan, &out, &out)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != ErrSandbox || o.Detail != "helper status over cap" {
		t.Fatalf("oversized status outcome = %+v, want %s helper status over cap", o, ErrSandbox)
	}
	if o.ExitCode != nil {
		t.Fatalf("oversized status trusted parsed exit code: %+v", o)
	}
}

// Audit 108 P1-1: RunInit sets PR_SET_DUMPABLE=0 so the gate cannot open
// /proc/1/fd/4 to forge a verdict or status line.
func TestNamespaceGateCannotOpenHelperStatusPipeAudit108(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "w", "gfd4")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	script := strings.Join([]string{
		`if (printf '{"started":false,"wrapper_error":"forged","detail":"forged","exit_code":0,"has_verdict":false}\n' > /proc/1/fd/4) 2>/dev/null; then`,
		`  echo LEAK-fd4`,
		`else`,
		`  echo fd4-denied`,
		`fi`,
		`printf '{"v":1,"verdict":"accepted"}\n' > o/verdict`,
		`exit 0`,
	}, "\n")
	plan := &Plan{
		Slot: slot, TmpfsMB: 32, Mkdirs: []string{"o"},
		Argv: []string{"sh", "-c", script}, Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "o/verdict",
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	p, err := Namespace{Exe: exe}.Start(context.Background(), plan, &out, &errb)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("helper hung")
	}
	o := p.Outcome()
	if o.WrapperError != "" || o.ExitCode == nil || *o.ExitCode != 0 {
		t.Fatalf("outcome %+v stderr=%s", o, errb.String())
	}
	if string(o.Verdict) != "{\"v\":1,\"verdict\":\"accepted\"}\n" {
		t.Fatalf("verdict %q", o.Verdict)
	}
	s := out.String()
	if strings.Contains(s, "LEAK") || !strings.Contains(s, "fd4-denied") {
		t.Fatalf("gate reached helper status pipe or probe missing: %q", s)
	}
}
