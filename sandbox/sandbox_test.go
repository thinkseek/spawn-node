package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
