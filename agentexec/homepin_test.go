package agentexec

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Review round 17 (P1-4): a pinned engine home is checked by walking its
// path from / with no symlink followed: an ancestor or the home swapped
// for a symlink (even to the very same directory), or another directory
// in its place, is ErrHomeMoved.
func TestHomePinDetectsSwaps(t *testing.T) {
	root := realDir(t)
	homes := filepath.Join(root, "homes")
	home := filepath.Join(homes, "claude")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	if !pin.Pinned() || pin.Check(home) != nil {
		t.Fatalf("pinned %+v: %v", pin, pin.Check(home))
	}
	moved := func(what string) {
		t.Helper()
		if err := pin.Check(home); !errors.Is(err, ErrHomeMoved) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	// An ancestor swapped for a symlink to itself.
	if err := os.Rename(homes, homes+"-real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(homes+"-real", homes); err != nil {
		t.Fatal(err)
	}
	moved("ancestor symlinked")
	os.Remove(homes)
	os.Rename(homes+"-real", homes)
	if err := pin.Check(home); err != nil {
		t.Fatalf("restored: %v", err)
	}
	// The home itself a symlink to where it was moved.
	os.Rename(home, home+"-moved")
	os.Symlink(home+"-moved", home)
	moved("home symlinked")
	os.Remove(home)
	// Another directory in its place.
	os.Mkdir(home, 0o700)
	moved("another directory")
	if _, err := PinHome(homes + "/../homes/claude"); err == nil {
		t.Fatal("an unclean path pinned")
	}
	os.Symlink(homes, filepath.Join(root, "alias"))
	if _, err := PinHome(filepath.Join(root, "alias", "claude")); !errors.Is(err, ErrHomeMoved) {
		t.Fatalf("a path through a symlink pinned: %v", err)
	}
	if (HomePin{}).Pinned() || (HomePin{}).Check("/nonexistent") == nil {
		t.Fatal("the zero pin")
	}
}

// Review round 17 (P1-4): agent-wrap gets the pin (--home, --home-dev,
// --home-ino) only when there is one; it checks it before touching the
// workspace and fails closed, the engine never started.
func TestWrapChecksHomePin(t *testing.T) {
	l := Launch{Ask: tiers.Ask{Tier: tiers.L1}, Dir: "/d", Home: "/h", Self: "/s", Mirror: "/m", Base: strings.Repeat("a", 40), Engine: []string{"claude", "-p"}}
	if a := WrapArgv(l); slices.Contains(a, "--home") {
		t.Fatalf("no pin, still --home: %v", a)
	}
	l.HomeDev, l.HomeIno = 7, 42
	a := WrapArgv(l)
	o, err := ParseWrapArgs(a[2:])
	if err != nil || o.Home != "/h" || o.HomeDev != 7 || o.HomeIno != 42 || !slices.Equal(o.Engine, []string{"claude", "-p"}) {
		t.Fatalf("%v: %+v %v", a, o, err)
	}
	for _, bad := range [][]string{{"--home", "/h"}, {"--home-dev", "1", "--home-ino", "2"}, {"--home", "rel", "--home-dev", "1", "--home-ino", "2"}} {
		args := append([]string{"--dir", "/d", "--out", "/o", "--mirror", "/m", "--base", strings.Repeat("a", 40)}, bad...)
		if _, err := ParseWrapArgs(append(args, "--", "e")); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	root := realDir(t)
	home := filepath.Join(root, "home")
	os.MkdirAll(home, 0o700)
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	os.Rename(home, home+"-old")
	os.Mkdir(home, 0o700) // swapped after the node's last check
	marker := filepath.Join(root, "engine-ran")
	var stderr strings.Builder
	code := Wrap(WrapOptions{Dir: filepath.Join(root, "scratch"), Out: filepath.Join(root, "out"), Mirror: filepath.Join(root, "m"),
		Base: strings.Repeat("a", 40), Home: home, HomeDev: pin.Dev, HomeIno: pin.Ino,
		Engine: []string{"/bin/sh", "-c", "touch " + marker}, Stderr: &stderr})
	if code != WrapFailedExit || !strings.Contains(stderr.String(), "engine home moved") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("the engine ran")
	}
	if _, err := os.Stat(filepath.Join(root, "scratch")); !os.IsNotExist(err) {
		t.Fatal("the workspace was touched")
	}
}

// Review round 17 (P1-4): a runtime-2 grant is refused at admission when
// its engine home is no longer the directory pinned (swapped, or an
// ancestor symlinked); no slot is kept.
func TestRuntime2RefusesMovedPinnedHome(t *testing.T) {
	root := realDir(t)
	homes := filepath.Join(root, "homes")
	home := filepath.Join(homes, "claude")
	os.MkdirAll(home, 0o700)
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	e, err := New(Config{WorkRoot: root, Capacities: map[string]int64{"agent_claude": 2}, Herdr: &procHerdr{},
		EngineHomes: map[string]string{"claude": home}, HomePins: map[string]HomePin{"claude": pin}})
	if err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}, PromptMode: "interactive"})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_claude": 1}, Inputs: in}
	swaps := []func(){
		func() { os.Rename(home, home+"-old"); os.Mkdir(home, 0o700) },
		func() {
			os.RemoveAll(home)
			os.Rename(home+"-old", home)
			os.Rename(homes, homes+"-real")
			os.Symlink(homes+"-real", homes)
		},
	}
	for i, swap := range swaps {
		swap()
		if _, err := e.Start(g, filepath.Join(root, "r")); err == nil || !strings.Contains(err.Error(), "engine home moved") {
			t.Fatalf("swap %d: %v", i, err)
		}
		if e.used["agent_claude"] != 0 {
			t.Fatalf("swap %d: a refusal kept a slot: %v", i, e.used)
		}
	}
}

// Review round 17 (P1-4): right before the launch the pin is checked
// again: a home swapped after admission builds no argv, and a launch
// still the staged home carries the pin to agent-wrap.
func TestRuntime2LaunchChecksHomePin(t *testing.T) {
	root := realDir(t)
	home := filepath.Join(root, "claude")
	os.MkdirAll(home, 0o700)
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	e, err := New(Config{WorkRoot: root, Capacities: map[string]int64{"agent_claude": 1}, Herdr: &procHerdr{}, Self: "/bin/spawn-node",
		EngineHomes: map[string]string{"claude": home}, HomePins: map[string]HomePin{"claude": pin}, Mirrors: fixedMirror{filepath.Join(root, "m")}})
	if err != nil {
		t.Fatal(err)
	}
	j := &Job{e: e, g: &proto.Grant{JobID: "agent-0123456789", LeaseEpoch: 1},
		in: proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}},
		r2: &r2{ask: tiers.Ask{Tier: tiers.L1}, dir: filepath.Join(root, "job"), home: home, pin: pin}}
	j.ctx = t.Context()
	argv, err := j.r2Argv(nil)
	if err != nil || !slices.Contains(argv, "--home-ino") {
		t.Fatalf("staged home: %v %v", argv, err)
	}
	os.Rename(home, home+"-old")
	os.Mkdir(home, 0o700)
	if _, err := j.r2Argv(nil); !errors.Is(err, ErrHomeMoved) {
		t.Fatalf("swapped home: %v", err)
	}
}

// within runs f and fails t unless it returns within d (a step that waits
// on a FIFO would hang).
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("blocked")
	}
}

// Review round 18 (P2-3): a component of an engine home's path replaced
// by a FIFO fails at once (never waited on): ErrHomeMoved.
func TestHomePinFIFONeverBlocks(t *testing.T) {
	root := realDir(t)
	home := filepath.Join(root, "homes", "claude")
	os.MkdirAll(home, 0o700)
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	for _, p := range []string{home, filepath.Join(root, "homes")} {
		os.RemoveAll(p)
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		within(t, 2*time.Second, func() {
			if err := pin.Check(home); !errors.Is(err, ErrHomeMoved) {
				t.Errorf("FIFO at %s: %v", p, err)
			}
			if _, err := PinHome(home); !errors.Is(err, ErrHomeMoved) {
				t.Errorf("pinned through a FIFO at %s: %v", p, err)
			}
		})
	}
}
