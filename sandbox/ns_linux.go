//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Linux constants not all present in package syscall.
const (
	prCapbsetDrop           = 24
	prSetNoNewPrivs         = 38
	prCapAmbient            = 47
	prCapAmbientClear       = 4
	capSetpcap              = 8
	capSysAdmin             = 21
	linuxCapVersion3        = 0x20080522
	msRDOnly                = syscall.MS_RDONLY
	ro000Flags              = syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC
	ro000Data               = "size=4k,mode=0000"
	statusFD, planFD        = 4, 3
	defaultCapLastCap       = 40
	maxPlanBytes            = 1 << 20
	maxStatusBytes          = 256 << 10
	helperSubcommand        = "sandbox-init"
	helperExecutable        = "/proc/self/exe"
	stRelatime              = 4096
	stNoatime, stNodiratime = 1024, 2048
)

// Namespace is the real Tier 1 launcher.
type Namespace struct {
	// Exe is the spawn-node binary re-executed as the helper
	// (default /proc/self/exe).
	Exe string
}

// Isolated is true.
func (Namespace) Isolated() bool { return true }

// Supported reports whether this build has the namespace launcher.
func Supported() bool { return true }

// Start re-executes the daemon as `sandbox-init` in a new user and mount
// namespace and hands it the plan.
func (n Namespace) Start(ctx context.Context, plan *Plan, stdout, stderr io.Writer) (*Process, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(plan.Slot); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("sandbox: slot %s is not a directory", plan.Slot)
	}
	planJSON, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	planR, planW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	statusR, statusW, err := os.Pipe()
	if err != nil {
		planR.Close()
		planW.Close()
		return nil, err
	}
	exe := n.Exe
	if exe == "" {
		exe = helperExecutable
	}
	uid, gid := os.Getuid(), os.Getgid()
	cmd := &exec.Cmd{
		Path:       exe,
		Args:       []string{"spawn-node", helperSubcommand},
		Env:        helperEnv(),
		Stdout:     stdout,
		Stderr:     stderr,
		ExtraFiles: []*os.File{planR, statusW}, // fd 3, fd 4
		WaitDelay:  waitDelay,
		SysProcAttr: &syscall.SysProcAttr{
			// A new IPC namespace: the gate (its ephemeral PG16's System V
			// and POSIX shared memory) never meets the host's.
			Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC,
			UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
			GidMappingsEnableSetgroups: false, // writes "deny" to /proc/<pid>/setgroups
			AmbientCaps:                []uintptr{capSysAdmin, capSetpcap},
			Setpgid:                    true,
			Pdeathsig:                  syscall.SIGKILL,
		},
	}
	if err := cmd.Start(); err != nil {
		planR.Close()
		planW.Close()
		statusR.Close()
		statusW.Close()
		return nil, fmt.Errorf("sandbox: start helper: %w", err)
	}
	planR.Close()
	statusW.Close()
	p := newProcess()
	p.setPid(cmd.Process.Pid)
	go func() {
		planW.Write(planJSON)
		planW.Close()
	}()
	statusCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(statusR, maxStatusBytes))
		statusR.Close()
		statusCh <- b
	}()
	go func() {
		werr := cmd.Wait()
		st := <-statusCh
		o, ok := parseStatus(st)
		if sig, killed := signalOf(cmd.ProcessState); killed {
			// The helper itself died (the group was killed): its last
			// status line says whether the gate had started.
			o.Signal, o.ExitCode = &sig, nil
			o.Verdict, o.HasVerdict = nil, false
		} else if !ok {
			o = Outcome{WrapperError: ErrSandbox, Detail: fmt.Sprintf("helper exited without a status: %v", werr)}
		}
		p.finish(o)
	}()
	return p, nil
}

func helperEnv() []string {
	env := []string{"LC_ALL=C"}
	for _, k := range []string{"PATH", "HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// RunInit is `spawn-node sandbox-init`: the helper inside the namespace.
// It returns the helper's exit status.
func RunInit() int {
	runtime.LockOSThread()
	// Nothing the gate starts may inherit the plan or the status pipe.
	syscall.CloseOnExec(planFD)
	syscall.CloseOnExec(statusFD)
	status := os.NewFile(statusFD, "status")
	report := func(o Outcome) {
		b, _ := json.Marshal(o)
		status.Write(append(b, '\n'))
	}
	fail := func(code string, format string, a ...any) int {
		report(Outcome{WrapperError: code, Detail: fmt.Sprintf(format, a...)})
		return 1
	}
	planB, err := io.ReadAll(io.LimitReader(os.NewFile(planFD, "plan"), maxPlanBytes))
	if err != nil {
		return fail(ErrSandbox, "read plan: %v", err)
	}
	var plan Plan
	if err := json.Unmarshal(planB, &plan); err != nil {
		return fail(ErrSandbox, "plan: %v", err)
	}
	if err := plan.Validate(); err != nil {
		return fail(ErrSandbox, "%v", err)
	}
	// Survive a SIGTERM to the group long enough to report; a handled
	// signal is reset to its default in the gate at exec.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	// 1. Private mounts: nothing below propagates to the host.
	if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fail(ErrMount, "make / private: %v", err)
	}
	// 1b. The optional masks as they resolve now (before the shield hides
	// a raw path below it), then the shield over the node's home: of it
	// only the slot and the Keep paths are bound back.
	optional := resolveOptional(plan.OptionalMasks)
	if plan.Shield != "" {
		if err := shield(&plan); err != nil {
			return fail(ErrMount, "shield %s: %v", plan.Shield, err)
		}
	}
	// 2. The sized tmpfs on the slot (L0); a slot of tmpfs_mb 0 is the
	// job's own directory on an L1 data mount, bound onto itself: a mount
	// of its own, which stays writable when the data mount is made
	// read-only (4b).
	if plan.TmpfsMB > 0 {
		if err := syscall.Mount("tmpfs", plan.Slot, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV,
			"size="+strconv.FormatInt(plan.TmpfsMB, 10)+"m,mode=0700"); err != nil {
			return fail(ErrMount, "tmpfs on %s: %v", plan.Slot, err)
		}
	} else if err := syscall.Mount(plan.Slot, plan.Slot, "", syscall.MS_BIND, ""); err != nil {
		return fail(ErrMount, "bind %s onto itself: %v", plan.Slot, err)
	}
	// 3. ro000 masks, then the assertion.
	for _, m := range plan.Mask {
		fi, err := os.Lstat(m)
		if errors.Is(err, os.ErrNotExist) {
			continue // a path that does not exist passes
		}
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				// Not even reachable: unreadable already; mask what we can.
				continue
			}
			return fail(ErrMount, "mask %s: %v", m, err)
		}
		if !fi.IsDir() {
			return fail(ErrMount, "mask %s: not a directory", m)
		}
		if err := syscall.Mount("tmpfs", m, "tmpfs", ro000Flags, ro000Data); err != nil {
			return fail(ErrMount, "ro000 over %s: %v", m, err)
		}
	}
	// 3b. The optional masks (credentials, spawn-hc's socket directories,
	// engine homes), then a private empty /dev/shm: the host's POSIX
	// shared memory is a filesystem a new IPC namespace does not hide.
	if err := maskOptional(&plan, optional); err != nil {
		return fail(ErrMount, "%v", err)
	}
	if err := privateShm(plan.Slot); err != nil {
		return fail(ErrMount, "/dev/shm: %v", err)
	}
	if p, err := assertMasked(plan.Mask); err != nil {
		return fail(ErrForbidden, "%s: %v", p, err)
	}
	if p, err := assertOptional(&plan, optional); err != nil {
		return fail(ErrForbidden, "%s: %v", p, err)
	}
	// 4. Children get no capability; populate; bind node_modules.
	if err := allThreads(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClear, 0); err != nil {
		return fail(ErrCapDrop, "clear ambient: %v", err)
	}
	ctx := context.Background()
	if err := populate(ctx, &plan); err != nil {
		return fail(ErrPopulate, "%v", err)
	}
	for _, b := range plan.Binds {
		if err := bindReadOnly(b.Src, plan.at(b.Dst)); err != nil {
			return fail(ErrMount, "bind %s: %v", b.Dst, err)
		}
	}
	// 4b. Read-only (§1.5): "/" and every other writable mount but the
	// slot's own (and the masks): the gate writes only its slot, never the
	// root device, another tmpfs or the rest of an L1 data mount.
	if err := confineWrites(&plan); err != nil {
		return fail(ErrMount, "%v", err)
	}
	if err := assertRootReadOnly(); err != nil {
		return fail(ErrMount, "%v", err)
	}
	// 5. Drop everything; no_new_privs; verify; assert again.
	if err := dropAllCaps(); err != nil {
		return fail(ErrCapDrop, "%v", err)
	}
	if err := verifyNoCaps(); err != nil {
		return fail(ErrCapDrop, "%v", err)
	}
	if p, err := assertMasked(plan.Mask); err != nil {
		return fail(ErrForbidden, "%s (without capabilities): %v", p, err)
	}
	if p, err := assertOptional(&plan, optional); err != nil {
		return fail(ErrForbidden, "%s (without capabilities): %v", p, err)
	}
	// Become subreaper so setsid()/daemonized descendants (e.g., ephemeral PG16
	// or nested bwrap children) cannot escape reaping via PID 1.
	if err := enableChildSubreaper(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return fail(ErrSandbox, "subreaper: %v", err)
	}
	// 6. The gate, as a child; then the verdict, before the tmpfs ends.
	argv0, err := LookPath(plan.Argv[0], plan.Env)
	if err != nil {
		return fail(ErrSandbox, "%v", err)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return fail(ErrSandbox, "%v", err)
	}
	defer devnull.Close()
	cmd := &exec.Cmd{
		Path: argv0, Args: plan.Argv, Env: plan.Env, Dir: plan.Slot,
		Stdin: devnull, Stdout: os.Stdout, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
	}
	if plan.Dir != "" {
		cmd.Dir = plan.at(plan.Dir)
	}
	if err := cmd.Start(); err != nil {
		return fail(ErrSandbox, "start %s: %v", plan.Argv[0], err)
	}
	report(Outcome{Started: true})
	sigDone := make(chan struct{})
	go func() {
		for {
			select {
			case <-sigDone:
				return
			case sig := <-sigs:
				if s, ok := sig.(syscall.Signal); ok {
					_ = cmd.Process.Signal(s)
					KillProcessTree(os.Getpid(), s)
				}
			}
		}
	}()
	werr := cmd.Wait()
	close(sigDone)
	signal.Stop(sigs)
	o := waitOutcome(cmd, werr)
	// Ensure no setsid()/stray child remains inside the namespace before reading
	// verdict and dissolving tmpfs.
	ReapDescendants(os.Getpid(), 2*time.Second)
	o.Verdict, o.HasVerdict = readVerdict(plan.at(plan.Verdict))
	report(o)
	return 0
}

// stRDOnly is statfs's ST_RDONLY.
const stRDOnly = 0x1

// confineWrites remounts read-only "/" and every other writable mount of
// the namespace (/proc/self/mountinfo, unreachable mounts aside) except the
// slot's own mount, the masks and pseudo filesystems: a mount below the
// slot (a bind's replicated submounts) is made read-only too.
// "/" and the mount holding the slot's parent must be made read-only (and
// the parent is then checked so): the job's L1 data mount is no longer
// writable outside its slot. Another mount this user cannot reach (ENOENT,
// EACCES) is skipped; any other failure fails closed.
func confineWrites(plan *Plan) error {
	slotReal, err := filepath.EvalSymlinks(plan.Slot)
	if err != nil {
		return fmt.Errorf("slot: %w", err)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	ms, err := parseMountinfo(f)
	f.Close()
	if err != nil {
		return err
	}
	masks := make([]string, 0, len(plan.Mask))
	for _, m := range plan.Mask {
		if r, err := filepath.EvalSymlinks(m); err == nil {
			masks = append(masks, r)
		} else {
			masks = append(masks, filepath.Clean(m))
		}
	}
	parent := filepath.Dir(slotReal)
	parentMount := mountPointOf(ms, parent)
	for _, mp := range readOnlyTargets(ms, slotReal, masks) {
		err := remountReadOnly(mp, mp)
		var st syscall.Statfs_t
		switch {
		case err == nil:
		case mp == "/" || mp == parentMount:
			return fmt.Errorf("%s: %w", mp, err)
		case syscall.Statfs(mp, &st) == nil && st.Flags&stRDOnly != 0:
			// read-only already: nothing to write there
		case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.EACCES):
			// not reachable by this user: nothing it can write there
		default:
			return fmt.Errorf("%s: %w", mp, err)
		}
	}
	if slotReal != parent {
		var st syscall.Statfs_t
		if err := syscall.Statfs(parent, &st); err != nil {
			return fmt.Errorf("statfs %s: %w", parent, err)
		}
		if st.Flags&stRDOnly == 0 {
			return fmt.Errorf("%s (the slot's parent) is writable after the read-only remounts", parent)
		}
	}
	return nil
}

// assertRootReadOnly: making a name directly under "/" fails with EROFS
// (the mount's read-only check comes before any permission check).
func assertRootReadOnly() error {
	p := "/.spawn-node-rw-probe-" + strconv.Itoa(os.Getpid())
	err := syscall.Mkdir(p, 0o700)
	if err == nil {
		_ = syscall.Rmdir(p)
		return errors.New("/ is writable after the read-only remount")
	}
	if !errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("/ after the read-only remount: %v, want EROFS", err)
	}
	return nil
}

// needed is the slot and the Keep paths, as given and as resolved: what
// no optional mask may hide.
func needed(plan *Plan) []string {
	var out []string
	for _, p := range append([]string{plan.Slot}, plan.Keep...) {
		out = append(out, p)
		if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
			out = append(out, r)
		}
	}
	return out
}

// resolveOptional is each optional mask as it resolves now (missing or
// unreachable ones left out), deduped, deepest first.
func resolveOptional(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		r, err := filepath.EvalSymlinks(p)
		if err != nil || r == "/" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(a, b int) bool { return strings.Count(out[a], "/") > strings.Count(out[b], "/") })
	return out
}

// holdsNeeded reports p holds (is or is above) a needed path.
func holdsNeeded(p string, need []string) bool {
	for _, n := range need {
		if WithinDir(p, n) {
			return true
		}
	}
	return false
}

// maskOptional hides each resolved optional mask still reachable: a
// directory behind an ro000 tmpfs, anything else (a file, a socket, a
// FIFO) behind an empty read-only file (made in the slot, bound, then
// unlinked: the gate never reaches its inode). One holding a needed path
// is left: its known sensitive parts are listed on their own.
func maskOptional(plan *Plan, paths []string) error {
	need := needed(plan)
	empty := ""
	defer func() {
		if empty != "" {
			os.Remove(empty)
		}
	}()
	for _, m := range paths {
		if holdsNeeded(m, need) {
			continue
		}
		fi, err := os.Stat(m)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue // hidden already (the shield, a masked parent)
		}
		if err != nil {
			return fmt.Errorf("optional mask %s: %w", m, err)
		}
		if fi.IsDir() {
			if err := syscall.Mount("tmpfs", m, "tmpfs", ro000Flags, ro000Data); err != nil {
				return fmt.Errorf("ro000 over %s: %w", m, err)
			}
			continue
		}
		if empty == "" {
			empty = plan.at(".spawn-node-mask-empty")
			if err := os.WriteFile(empty, nil, 0o444); err != nil {
				return fmt.Errorf("mask file: %w", err)
			}
		}
		if err := syscall.Mount(empty, m, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("mask %s: %w", m, err)
		}
		if err := remountReadOnly(m, m); err != nil {
			return fmt.Errorf("mask %s read-only: %w", m, err)
		}
	}
	return nil
}

// assertOptional: each optional mask (but one holding a needed path) is
// unreachable, an empty directory or an empty regular file: never a
// socket, a FIFO or a file with content.
func assertOptional(plan *Plan, paths []string) (string, error) {
	need := needed(plan)
	for _, p := range paths {
		if holdsNeeded(p, need) {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		switch {
		case fi.IsDir():
			if _, err := assertMasked([]string{p}); err != nil {
				return p, err
			}
		case !fi.Mode().IsRegular() || fi.Size() != 0:
			return p, errors.New("reachable inside the sandbox")
		}
	}
	return "", nil
}

// oPath is O_PATH (amd64, arm64): a handle that binds, never reads.
const oPath = 0x200000

// shield hides plan.Shield behind an empty tmpfs, read-only once the
// needed paths below it (the slot, the Keep paths: each opened before the
// tmpfs, a nested one with its parent) are bound back at their places.
func shield(plan *Plan) error {
	dir := plan.Shield
	var keep []string
	for _, p := range append([]string{plan.Slot}, plan.Keep...) {
		if p != dir && WithinDir(dir, p) {
			keep = append(keep, p)
		}
	}
	sort.Strings(keep) // a parent before what is below it
	type held struct {
		path string
		fd   int
		dir  bool
	}
	var hs []held
	defer func() {
		for _, h := range hs {
			syscall.Close(h.fd)
		}
	}()
	for _, p := range keep {
		if len(hs) > 0 && WithinDir(hs[len(hs)-1].path, p) {
			continue // visible through its parent's bind
		}
		fd, err := syscall.Open(p, oPath|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("keep %s: %w", p, err)
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			syscall.Close(fd)
			return fmt.Errorf("keep %s: %w", p, err)
		}
		hs = append(hs, held{p, fd, st.Mode&syscall.S_IFMT == syscall.S_IFDIR})
	}
	if err := syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=1m,mode=0755"); err != nil {
		return err
	}
	for _, h := range hs {
		if h.dir {
			if err := os.MkdirAll(h.path, 0o755); err != nil {
				return err
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(h.path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(h.path, nil, 0o444); err != nil {
				return err
			}
		}
		if err := syscall.Mount("/proc/self/fd/"+strconv.Itoa(h.fd), h.path, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("bind back %s: %w", h.path, err)
		}
	}
	return remountReadOnly(dir, dir)
}

// privateShm mounts an empty ro000 tmpfs over /dev/shm (none there, or
// the slot on it: left as it is).
func privateShm(slot string) error {
	if fi, err := os.Stat("/dev/shm"); err != nil || !fi.IsDir() || WithinDir("/dev/shm", slot) {
		return nil
	}
	return syscall.Mount("tmpfs", "/dev/shm", "tmpfs", ro000Flags, ro000Data)
}

// assertMasked: each path must fail to open or list nothing.
func assertMasked(paths []string) (string, error) {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		names, _ := f.Readdirnames(1)
		f.Close()
		if len(names) > 0 {
			return p, errors.New("readable inside the sandbox")
		}
	}
	return "", nil
}

func allThreads(trap, a1, a2, a3 uintptr) error {
	if _, _, e := syscall.AllThreadsSyscall(trap, a1, a2, a3); e != 0 {
		return e
	}
	return nil
}

func capLastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return defaultCapLastCap
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 || n > 63 {
		return defaultCapLastCap
	}
	return n
}

// dropAllCaps empties the bounding set (needs CAP_SETPCAP), the ambient
// set, and effective/permitted/inheritable (capset), on every thread, then
// sets no_new_privs.
func dropAllCaps() error {
	for c := 0; c <= capLastCap(); c++ {
		if err := allThreads(syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0); err != nil && err != syscall.EINVAL {
			return fmt.Errorf("PR_CAPBSET_DROP %d: %v", c, err)
		}
	}
	if err := allThreads(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClear, 0); err != nil {
		return fmt.Errorf("PR_CAP_AMBIENT_CLEAR_ALL: %v", err)
	}
	hdr := struct {
		version uint32
		pid     int32
	}{linuxCapVersion3, 0}
	var data [2]struct{ effective, permitted, inheritable uint32 }
	if err := allThreads(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); err != nil {
		return fmt.Errorf("capset: %v", err)
	}
	runtime.KeepAlive(&hdr)
	runtime.KeepAlive(&data)
	if err := allThreads(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %v", err)
	}
	return nil
}

// verifyNoCaps reads the five capability sets and NoNewPrivs back.
func verifyNoCaps() error {
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		b, err = os.ReadFile("/proc/self/status")
	}
	if err != nil {
		return err
	}
	return CheckStatus(b)
}

// bindReadOnly binds src onto dst (created) and remounts it read-only,
// keeping the flags the kernel locks on a mount from a less privileged
// namespace.
func bindReadOnly(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	if err := syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	return remountReadOnly(dst, src)
}

// remountReadOnly makes the mount at dst read-only (nosuid, nodev), keeping
// the flags a user namespace may not clear (statfs of statPath).
func remountReadOnly(dst, statPath string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(statPath, &st); err != nil {
		return err
	}
	flags := uintptr(syscall.MS_BIND | syscall.MS_REMOUNT | msRDOnly | syscall.MS_NOSUID | syscall.MS_NODEV)
	locked := uintptr(st.Flags) & (syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
	if st.Flags&stNoatime != 0 {
		locked |= syscall.MS_NOATIME
	}
	if st.Flags&stNodiratime != 0 {
		locked |= syscall.MS_NODIRATIME
	}
	if st.Flags&stRelatime != 0 {
		locked |= syscall.MS_RELATIME
	}
	if err := syscall.Mount("", dst, "", flags|locked, ""); err != nil {
		return fmt.Errorf("remount read-only: %w", err)
	}
	return nil
}
