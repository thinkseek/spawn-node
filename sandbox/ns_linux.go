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
	"slices"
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
	prSetDumpable           = 4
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
	maxStatusBytes          = 512 << 10 // one status: a verdict (64 KiB) and a harvest (96 KiB), both base64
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

// Start launches a supervised sandbox-init and hands it the plan.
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
	cmd, pid, err := startSupervisor(exe, planR, statusW, stdout, stderr)
	planR.Close()
	statusW.Close()
	if err != nil {
		planW.Close()
		statusR.Close()
		return nil, fmt.Errorf("sandbox: start helper: %w", err)
	}
	p := newProcess()
	p.setPid(pid)
	go func() {
		planW.Write(planJSON)
		planW.Close()
	}()
	type statusRead struct {
		b   []byte
		err error
	}
	statusCh := make(chan statusRead, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(statusR, maxStatusBytes+1))
		statusR.Close()
		if len(b) > maxStatusBytes {
			err = errors.New("over cap")
		}
		statusCh <- statusRead{b: b, err: err}
	}()
	go func() {
		werr := cmd.Wait()
		sr := <-statusCh
		var o Outcome
		ok := false
		if sr.err != nil {
			// Never trust lines parsed before the cap: a forged or
			// truncated status stream fails closed.
			o = Outcome{WrapperError: ErrSandbox, Detail: "helper status over cap"}
		} else {
			o, ok = parseStatus(sr.b)
		}
		sig, killed := signalOf(cmd.ProcessState)
		if code := cmd.ProcessState.ExitCode(); code > 128 {
			sig, killed = code-128, true // supervisor relays the helper's wait status
		}
		if sr.err == nil {
			if killed {
				// The helper itself died (the group was killed): its last
				// status line says whether the gate had started.
				o.Signal, o.ExitCode = &sig, nil
				o.Verdict, o.HasVerdict = nil, false
			} else if !ok {
				o = Outcome{WrapperError: ErrSandbox, Detail: fmt.Sprintf("helper exited without a status: %v", werr)}
			}
		}
		p.finish(o)
	}()
	return p, nil
}

// Keep a per-job subreaper outside the group the lease manager signals. The
// PID returned to callers must still be the namespace helper's: it names
// both the process group to kill and the mount namespace the watchdog reads.
const supervisorEnv = "SPAWN_NODE_SANDBOX_SUPERVISOR"

func startSupervisor(exe string, plan, status *os.File, stdout, stderr io.Writer) (*exec.Cmd, int, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, 0, err
	}
	defer r.Close()
	cmd := &exec.Cmd{
		Path: exe, Args: []string{"spawn-node", helperSubcommand},
		Env: append(helperEnv(), supervisorEnv+"=1"), ExtraFiles: []*os.File{plan, status, w},
		Stdout: stdout, Stderr: stderr, WaitDelay: waitDelay,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM},
	}
	err = cmd.Start()
	w.Close()
	if err != nil {
		return nil, 0, err
	}
	msg, err := io.ReadAll(io.LimitReader(r, 4096))
	if pid, parseErr := strconv.Atoi(string(msg)); err == nil && parseErr == nil && pid > 1 {
		return cmd, pid, nil
	}
	// On an incomplete handshake the helper could still be waiting for its
	// plan. Ask the supervisor to clean it up before waiting for the error.
	_ = cmd.Process.Signal(syscall.SIGTERM)
	werr := cmd.Wait()
	return nil, 0, fmt.Errorf("supervisor startup: %q (read: %v, wait: %v)", msg, err, werr)
}

// runSupervisor is single-job: no other job's children can be adopted or
// waited for here. It never receives the job group's TERM/KILL. A TERM from
// the daemon's death, however, must also tear the job down.
func runSupervisor() int {
	ready := os.NewFile(5, "helper-pid")
	plan, status := os.NewFile(planFD, "plan"), os.NewFile(statusFD, "status")
	syscall.CloseOnExec(5)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	if err := enableChildSubreaper(); err != nil {
		fmt.Fprint(ready, err)
		return 1
	}
	uid, gid := os.Getuid(), os.Getgid()
	cmd := &exec.Cmd{
		Path: helperExecutable, Args: []string{"spawn-node", helperSubcommand},
		Env: helperEnv(), ExtraFiles: []*os.File{plan, status}, Stdout: os.Stdout, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWPID,
			UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
			GidMappingsEnableSetgroups: false, AmbientCaps: []uintptr{capSysAdmin, capSetpcap},
			Setpgid: true, Pdeathsig: syscall.SIGKILL,
		},
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprint(ready, err)
		return 1
	}
	plan.Close()
	status.Close()
	if _, err := fmt.Fprint(ready, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
	}
	ready.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-term:
			_ = cmd.Process.Kill()
		case <-done:
		}
	}()
	_ = cmd.Wait()
	close(done)
	reapAdoptedChildren()
	if sig, killed := signalOf(cmd.ProcessState); killed {
		return 128 + sig
	}
	return cmd.ProcessState.ExitCode()
}

// Once the helper is reaped, kill only our own direct children. Each killed
// generation reparents the next to us. ECHILD, not a /proc snapshot or a
// grace timer, is the completion barrier before the slot can be refunded.
func reapAdoptedChildren() {
	for {
		pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG|syscall.WALL, nil)
		if err == syscall.ECHILD {
			return
		}
		if pid > 0 || err == syscall.EINTR {
			continue
		}
		self := os.Getpid()
		for _, child := range scanDescendants(self) {
			if child.ppid == self {
				_ = syscall.Kill(child.pid, syscall.SIGKILL)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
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
	if os.Getenv(supervisorEnv) == "1" {
		return runSupervisor()
	}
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
	// 0. Below the daemon in the OOM order before anything is charged.
	if err := raiseOOMScoreAdj("/proc/self/oom_score_adj", GateOOMScoreAdj); err != nil {
		return fail(ErrSandbox, "oom_score_adj: %v", err)
	}
	// Survive a SIGTERM to the group long enough to report; a handled
	// signal is reset to its default in the gate at exec.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	// 1. Private mounts: nothing below propagates to the host. The helper
	// is PID 1 of its own PID namespace (CLONE_NEWPID in the supervisor):
	// mount a fresh procfs so it and the gate see only that namespace's
	// processes and can signal nothing of the host.
	if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fail(ErrMount, "make / private: %v", err)
	}
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fail(ErrMount, "mount proc: %v", err)
	}
	// 1b. The slot as it resolves (every mount below is made there; the
	// gate keeps its spelling), and /dev/shm as it resolves.
	rawSlot := plan.Slot
	if r, err := filepath.EvalSymlinks(plan.Slot); err == nil {
		plan.Slot = r
	}
	shm := shmDir()
	// 1c. The shields (the node's home, the temporary and runtime
	// directories): of each only the slot and the Keep paths are put
	// back, all found before any shield is mounted: each symlink met
	// inside a shield on the way to one is made again as it is, and each
	// one's real directory or file is bound back at its real path (never
	// at an alias: a mask on the target covers every way to it). Whatever
	// else is there, or appears later, stays hidden. Then /dev/shm: an
	// empty tmpfs, or shielded the same way with only the slot's path
	// (the slot in it, or spelled through an alias in it) put back. Then
	// the optional masks, as they are after them.
	shields, err := shieldRoots(plan.Shields)
	if err != nil {
		return fail(ErrMount, "%v", err)
	}
	// 1b'. Before anything is mounted (preflight): every mask resolved
	// (a shield may hide its only spelling), the shields planned, each
	// slot, kept and bound-back path opened once and read through that
	// handle, and no slot or kept path over or under a mask, no kept path
	// that is or holds a guarded path, and no mount at or below a path
	// bound back that is or holds a guarded one or is over or under a
	// mask: by path, by inode or by place in its filesystem (a bind
	// mount). The shields bind those very handles, closed once they are.
	pre, code, err := preflight(&plan, rawSlot, shields, shm)
	if err != nil {
		return fail(code, "%v", err)
	}
	defer pre.close() // on any way out; each set is closed once bound, below
	staged, err := openStagedInputs(&plan)
	if err != nil {
		return fail(ErrPopulate, "%v", err)
	}
	defer staged.releaseBestEffort()
	for _, d := range shields {
		if err := mountShield(d, pre.set.within(d), pre.held); err != nil {
			return fail(ErrMount, "shield %s: %v", d, err)
		}
	}
	err = privateShm(shm, pre.shmSet, pre.held)
	pre.held.close() // every bind made: no handle from before the shields stays open
	pre.held = nil
	if err != nil {
		return fail(ErrMount, "/dev/shm: %v", err)
	}
	// 1d. The trees bound back as they are now, in this namespace: a
	// recursive bind copies the mounts below its source as they are when
	// it is made (a rename on the host since preflight may have brought
	// one in), and that copy no longer changes with the host's (every
	// mount here is private). Checked before anything runs.
	if code, err := postBindCheck(&pre); err != nil {
		return fail(code, "%v", err)
	}
	shmSet := pre.shmSet
	need := needed(&plan, rawSlot)
	optional, optionalCheck := resolveOptional(plan.OptionalMasks)
	if pre.optionalIDs, err = optionalMaskIDs(optional, need); err != nil {
		return fail(ErrMount, "%v", err)
	}
	// 1e. Clear the ambient capability set before populate spawns any
	// subprocess (git init/fetch): children never inherit CAP_SYS_ADMIN or
	// CAP_SETPCAP, while this helper keeps its effective/permitted caps for
	// the mounts and masks below.
	if err := allThreads(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClear, 0); err != nil {
		return fail(ErrCapDrop, "clear ambient: %v", err)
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
	// 2b. Populate the slot from the inputs held before the shields: the
	// helper reads them here, so masks below can hide the CAS and tarball
	// sources from the gate itself.
	popPlan, err := staged.prepare(&plan)
	if err != nil {
		return fail(ErrPopulate, "%v", err)
	}
	if err := populate(context.Background(), popPlan); err != nil {
		return fail(ErrPopulate, "%v", err)
	}
	if err := staged.release(); err != nil {
		return fail(ErrPopulate, "release staged inputs: %v", err)
	}
	// 3. ro000 masks, deepest first (a mask below another is mounted
	// before that one's mode-000 tmpfs hides it), each at its directory as
	// resolved before the shields (one a shield hid, or a mask above
	// made unreachable, is hidden already), then the assertion.
	for _, m := range pre.masks {
		if _, err := os.Lstat(m); errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue
		}
		if err := syscall.Mount("tmpfs", m, "tmpfs", ro000Flags, ro000Data); err != nil {
			return fail(ErrMount, "ro000 over %s: %v", m, err)
		}
	}
	// 3b. The sensitive masks (credentials, spawn-hc's socket, engine
	// homes), as resolved before the shields, without exception; then the
	// optional ones (the temporary and runtime directories). (/dev/shm
	// went private in 1c: the host's POSIX shared memory is a filesystem a
	// new IPC namespace does not hide.)
	if err := maskOptional(&plan, nil, pre.sensitive); err != nil {
		return fail(ErrMount, "%v", err)
	}
	if err := maskOptional(&plan, need, optional); err != nil {
		return fail(ErrMount, "%v", err)
	}
	if p, err := assertMasked(pre.maskCheck); err != nil {
		return fail(ErrForbidden, "%s: %v", p, err)
	}
	if p, err := assertOptional(nil, pre.sensitiveCheck); err != nil {
		return fail(ErrForbidden, "%s: %v", p, err)
	}
	if p, err := assertOptional(need, optionalCheck); err != nil {
		return fail(ErrForbidden, "%s: %v", p, err)
	}
	if err := assertShm(shm, shmSet); err != nil {
		return fail(ErrForbidden, "/dev/shm: %v", err)
	}
	// 4. Children get no capability (ambient was cleared in 1e); bind
	// node_modules.
	for i, b := range plan.Binds {
		if err := bindIntoSlot(plan.Slot, b.Dst, pre.binds[i]); err != nil {
			return fail(ErrMount, "bind %s: %v", b.Dst, err)
		}
	}
	pre.closeBinds() // every source bound from the handle preflight read
	// 4a. The bind sources' trees as copied, checked as in 1d before
	// anything runs.
	if code, err := postBindCheck(&pre); err != nil {
		return fail(code, "%v", err)
	}
	// 4a'. Every mount as the gate will see it: no mask's files reachable
	// at another path (a bind of a masked directory, or of a filesystem
	// below one, anywhere in the namespace).
	if code, err := maskAliasCheck(&pre); err != nil {
		return fail(code, "%v", err)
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
	if p, err := assertMasked(pre.maskCheck); err != nil {
		return fail(ErrForbidden, "%s (without capabilities): %v", p, err)
	}
	if p, err := assertOptional(nil, pre.sensitiveCheck); err != nil {
		return fail(ErrForbidden, "%s (without capabilities): %v", p, err)
	}
	if p, err := assertOptional(need, optionalCheck); err != nil {
		return fail(ErrForbidden, "%s (without capabilities): %v", p, err)
	}
	if err := assertShm(shm, shmSet); err != nil {
		return fail(ErrForbidden, "/dev/shm (without capabilities): %v", err)
	}
	// Become subreaper so setsid()/daemonized descendants (e.g., ephemeral PG16
	// or nested bwrap children) cannot escape reaping via PID 1.
	if err := enableChildSubreaper(); err != nil && !errors.Is(err, syscall.EINVAL) {
		return fail(ErrSandbox, "subreaper: %v", err)
	}
	// Block /proc/1/fd/* (the status pipe), /proc/1/mem and ptrace from
	// the gate and any same-uid process. Last step before any gate child:
	// the helper itself needs /proc/self/fd and fdinfo for its mounts.
	if err := setNoDumpable(); err != nil {
		return fail(ErrSandbox, "PR_SET_DUMPABLE: %v", err)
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
	o.Verdict, o.HasVerdict = readVerdict(plan.Slot, plan.Verdict)
	// A slot on tmpfs (L0) ends with this namespace: what the node asked of
	// it goes with the verdict, over the same pipe.
	if o.ExitCode != nil && *o.ExitCode == 0 && o.HasVerdict && plan.HarvestDir != "" {
		o.Harvest = ReadHarvestDir(plan.at(plan.HarvestDir))
	}
	report(o)
	return 0
}

// setNoDumpable makes this process undumpable: /proc/<pid>/fd/*, mem and
// environ are then unreachable by same-uid processes without CAP_SYS_PTRACE.
func setNoDumpable() error {
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	return nil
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
	ms, err := readMountinfo()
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

// preflighted is what preflight found: the mandatory masks' directories
// as resolved, deepest first (masks: mounted; maskCheck: those and each
// spelling, asserted), the sensitive masks likewise (resolveOptional), the
// shields' plans (set, shmSet), and the handles bound later: the slot,
// kept and bound-back paths (held, closed once the shields are bound) and
// plan.Binds' sources, in order (binds, closed once bound).
type preflighted struct {
	masks, maskCheck          []string
	sensitive, sensitiveCheck []string
	set, shmSet               shieldSet
	held                      heldTargets
	binds                     []heldTarget
	// What the slot, kept paths and bind sources (allowed), the guarded
	// paths with the mounts below them not kept (guarded: guardedMounts)
	// and the masks with every mount below them (maskIDs: maskMounts) were
	// before any
	// mount: each tree bound is checked against them once bound
	// (postBindCheck).
	allowed, guarded, maskIDs []fileID
	// optionalIDs are the optional masks mounted, as they were after the
	// shields (optionalMaskIDs): checked for aliases (maskAliasCheck) only.
	optionalIDs []fileID
	// shieldIDs are the directories actually shielded, /dev/shm included
	// (never plan.Guarded
	// alone: the home holding the slot is guarded, not shielded), each
	// with the mounts below it not kept (guardedMounts): no mount may show
	// their contents elsewhere but where a kept path puts them back
	// (maskAliasCheck).
	shieldIDs []fileID
}

// close closes every handle still held.
func (pre *preflighted) close() {
	pre.held.close()
	pre.held = nil
	pre.closeBinds()
}

// closeBinds closes the bind sources' handles.
func (pre *preflighted) closeBinds() {
	for _, b := range pre.binds {
		syscall.Close(b.fd)
	}
	pre.binds = nil
}

// preflight runs before any mount of the plan. It resolves every mask
// (resolveMasks; SensitiveMasks: resolveOptional) and plans the shields
// and /dev/shm (planShields). It then opens, once, the slot, every kept
// path, every target the shields will bind back and every bind source
// (hold: what is checked is what is bound), and reads the guarded paths
// (the shields and plan.Guarded) and the masks. It fails ErrForbidden
// when a kept path or bind source is or holds a guarded path, when one of
// those or the slot is over or under a mask (checkAllowed), or when a
// mount at or below one of them (a recursive bind brings it along) is or
// holds a guarded path or a mount below one not kept (guardedMounts),
// shows a part of one not kept, or is over or under a mask
// (mountBelowConflict): by path, by inode, or by place in its filesystem
// (mountinfo: a bind mount). On an error nothing is held; what it read is
// kept for the checks after each bind (postBindCheck).
func preflight(plan *Plan, rawSlot string, shields []string, shm string) (pre preflighted, code string, err error) {
	if pre.masks, pre.maskCheck, err = resolveMasks(plan.Mask); err != nil {
		return pre, ErrMount, err
	}
	if pre.sensitive, pre.sensitiveCheck, err = resolveSensitive(plan.SensitiveMasks); err != nil {
		return pre, ErrMount, err
	}
	if pre.set, err = planShields(shields, append([]string{rawSlot, plan.Slot}, plan.Keep...)); err != nil {
		return pre, ErrMount, fmt.Errorf("shield: %w", err)
	}
	if shm != "" {
		if pre.shmSet, err = planShields([]string{shm}, []string{rawSlot, plan.Slot}); err != nil {
			return pre, ErrMount, fmt.Errorf("/dev/shm: %w", err)
		}
	}
	ms, err := readMountinfo()
	if err != nil {
		return pre, ErrMount, err
	}
	defer func() {
		if err != nil {
			pre.close()
		}
	}()
	slot, kept, code, err := pre.hold(plan, rawSlot, ms)
	if err != nil {
		return pre, code, err
	}
	roots, err := identifyAll("guarded", append(slices.Clone(shields), plan.Guarded...), ms)
	if err != nil {
		return pre, ErrMount, err
	}
	maskRoots, err := identifyAll("mask", append(slices.Clone(pre.masks), pre.sensitive...), ms)
	if err != nil {
		return pre, ErrMount, err
	}
	shielded := slices.Clone(shields)
	if shm != "" {
		shielded = append(shielded, shm) // hidden as a shield is (privateShm)
	}
	shieldRoots, err := identifyAll("shield", shielded, ms)
	if err != nil {
		return pre, ErrMount, err
	}
	pre.maskIDs = maskMounts(ms, maskRoots)
	pre.allowed = append(slot, kept...)
	pre.guarded = guardedMounts(ms, roots, pre.allowed)
	pre.shieldIDs = guardedMounts(ms, shieldRoots, pre.allowed)
	if err = checkAllowed(kept, pre.allowed, roots, pre.maskIDs); err != nil {
		return pre, ErrForbidden, err
	}
	if err = mountBelowConflict(ms, pre.allowed, pre.guarded, pre.maskIDs); err != nil {
		return pre, ErrForbidden, err
	}
	return pre, "", nil
}

// resolveMasks resolves the mandatory masks: each a directory (else
// ErrMount) mounted at its real path, deepest first (one below another is
// mounted before that one's mode-000 tmpfs hides it), checked as given
// and as resolved. One not there, or a dangling link, is left. One not
// reachable (EACCES on the way) fails it (ErrMount): where its files are
// cannot be known, so neither can a mount showing them elsewhere.
func resolveMasks(paths []string) (masks, check []string, err error) {
	add := func(s *[]string, p string) {
		if !slices.Contains(*s, p) {
			*s = append(*s, p)
		}
	}
	for _, m := range paths {
		_, err := os.Lstat(m)
		var r string
		if err == nil {
			r, err = filepath.EvalSymlinks(m)
		}
		var fi os.FileInfo
		if err == nil {
			fi, err = os.Stat(r)
		}
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return nil, nil, fmt.Errorf("mask %s: %w", m, err)
		case !fi.IsDir():
			return nil, nil, fmt.Errorf("mask %s: not a directory", m)
		}
		add(&masks, r)
		add(&check, m)
		add(&check, r)
	}
	sort.SliceStable(masks, func(a, b int) bool {
		return strings.Count(masks[a], "/") > strings.Count(masks[b], "/")
	})
	return masks, check, nil
}

// readMountinfo is this namespace's mounts, as they are now.
func readMountinfo() ([]mountEntry, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseMountinfo(f)
}

// hold opens, once each (openHeld), the slot as spelled and as resolved,
// each kept path and each target the shields bind back (into pre.held,
// keyed by real path) and each bind source (into pre.binds, in order).
// A slot or kept path not there is left; a target or bind source must be
// there, and a target must be what the kernel names its path. kept is
// the kept paths, targets and bind sources as read through their
// handles.
func (pre *preflighted) hold(plan *Plan, rawSlot string, ms []mountEntry) (slot, kept []fileID, code string, err error) {
	pre.held = heldTargets{}
	open := func(what, p string, must bool) (heldTarget, bool, error) {
		fd, dir, id, err := openHeld(p, ms)
		if errors.Is(err, os.ErrNotExist) && !must {
			return heldTarget{}, false, nil
		}
		if err != nil {
			return heldTarget{}, false, fmt.Errorf("%s %s: %w", what, p, err)
		}
		return heldTarget{fd: fd, dir: dir, id: id}, true, nil
	}
	// held keeps one handle per real path.
	held := func(what, p string, must bool) (fileID, bool, error) {
		h, ok, err := open(what, p, must)
		if err != nil || !ok {
			return fileID{}, ok, err
		}
		if old, dup := pre.held[h.id.Path]; dup {
			syscall.Close(h.fd)
			return old.id, true, nil
		}
		pre.held[h.id.Path] = h
		return h.id, true, nil
	}
	for _, p := range []string{rawSlot, plan.Slot} {
		id, ok, err := held("slot", p, false)
		if err != nil {
			return nil, nil, ErrMount, err
		}
		if ok {
			slot = append(slot, id)
		}
	}
	for _, p := range plan.Keep {
		id, ok, err := held("keep", p, false)
		if err != nil {
			return nil, nil, ErrMount, err
		}
		if ok {
			kept = append(kept, id)
		}
	}
	for _, t := range append(slices.Clone(pre.set.Targets), pre.shmSet.Targets...) {
		id, _, err := held("bound back", t, true)
		if err != nil {
			return nil, nil, ErrMount, err
		}
		if id.Path != t {
			return nil, nil, ErrForbidden, fmt.Errorf("bound back %s: the kernel names it %s", t, id.Path)
		}
		kept = append(kept, id)
	}
	for _, b := range plan.Binds {
		h, _, err := open("bind", b.Src, true)
		if err != nil {
			return nil, nil, ErrMount, err
		}
		pre.binds = append(pre.binds, h)
		kept = append(kept, h.id)
	}
	return slot, kept, "", nil
}

// identifyAll is what each of ps is now (identify); one not there is
// left.
func identifyAll(what string, ps []string, ms []mountEntry) ([]fileID, error) {
	var out []fileID
	for _, p := range ps {
		id, err := identify(p, ms)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", what, p, err)
		}
		out = append(out, id)
	}
	return out, nil
}

// checkAllowed fails when a kept path (or bind source) is or holds a
// guarded root, or an allowed path is over or under a mask.
func checkAllowed(kept, allowed, roots, masks []fileID) error {
	for _, k := range kept {
		for _, g := range roots {
			if k.holds(g) {
				return fmt.Errorf("kept %s is or holds %s (guarded)", k.Path, g.Path)
			}
		}
	}
	for _, n := range allowed {
		for _, m := range masks {
			if n.overlaps(m) {
				return fmt.Errorf("%s is over or under the mask %s", n.Path, m.Path)
			}
		}
	}
	return nil
}

// postBindCheck re-reads this namespace's mounts once a set of binds is
// made (the shields, then plan.Binds) and runs mountBelowConflict on them
// against what preflight found before any mount: every mount now at or
// below the slot, a kept path or a bind source, the copies the recursive
// binds made included (the bind destinations are in the slot).
func postBindCheck(pre *preflighted) (string, error) {
	ms, err := readMountinfo()
	if err != nil {
		return ErrMount, err
	}
	if err := mountBelowConflict(ms, pre.allowed, pre.guarded, pre.maskIDs); err != nil {
		return ErrForbidden, fmt.Errorf("bound: %w", err)
	}
	return "", nil
}

// maskAliasCheck reads this namespace's mounts once every shield, mask
// and bind is made and fails ErrForbidden when a path where a mount shows
// a mask's files (maskAliases: the mandatory and sensitive masks as
// preflight read them, the optional ones mounted as read after the
// shields, each with every mount below it) still reaches them
// (visibleMaskAlias, looked up by reachable).
func maskAliasCheck(pre *preflighted) (string, error) {
	ms, err := readMountinfo()
	if err != nil {
		return ErrMount, err
	}
	lookup := func(p string) (fileID, error) { return reachable(p, ms) }
	masks := append(slices.Clone(pre.maskIDs), pre.optionalIDs...)
	if err := visibleMaskAlias(maskAliases(ms, masks), lookup, nil); err != nil {
		return ErrForbidden, err
	}
	// A shielded directory (another gate's slot, the L1 gates' roots, the
	// home) shown elsewhere: only where a kept path (or the slot) placed
	// in it puts that very part back.
	kept := func(a maskAlias, id fileID) bool {
		return slices.ContainsFunc(pre.allowed, func(al fileID) bool { return al.placedIn(a.mask) && al.sbHolds(id) })
	}
	if err := visibleMaskAlias(maskAliases(ms, pre.shieldIDs), lookup, kept); err != nil {
		return ErrForbidden, fmt.Errorf("shield: %w", err)
	}
	return "", nil
}

// optionalMaskIDs is what each optional mask maskOptional mounts (paths
// as resolved, but one holding a needed path) is now, after the shields
// and before any mask, with every mount below it (maskMounts). One not
// there or not reachable (a shield, a masked parent) is hidden already
// and left; any other failure fails closed.
func optionalMaskIDs(paths, need []string) ([]fileID, error) {
	ms, err := readMountinfo()
	if err != nil {
		return nil, err
	}
	var ids []fileID
	for _, p := range paths {
		if holdsNeeded(p, need) {
			continue
		}
		id, err := identify(p, ms)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("optional mask %s: %w", p, err)
		}
		ids = append(ids, id)
	}
	return maskMounts(ms, ids), nil
}

// reachable is what p reaches now, the last step followed as the gate's
// lookup would (identifyFD on an O_PATH handle).
func reachable(p string, ms []mountEntry) (fileID, error) {
	fd, err := syscall.Open(p, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fileID{}, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer syscall.Close(fd)
	id, _, err := identifyFD(fd, ms)
	return id, err
}

// needed is what no optional mask may hide: the slot (as spelled and as
// it resolves) and the Keep paths, each as given and as resolved.
func needed(plan *Plan, rawSlot string) []string {
	var out []string
	for _, p := range append([]string{rawSlot, plan.Slot}, plan.Keep...) {
		out = append(out, p)
		if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
			out = append(out, r)
		}
	}
	return out
}

// resolveOptional takes the optional masks as they are now (after the
// shields; resolveSensitive the sensitive ones before): mount is each one's resolved target (what is masked), check
// is those and every raw spelling still there (what is asserted), both
// deduped, deepest first. A missing or unreachable one is left out.
func resolveOptional(paths []string) (mount, check []string) {
	seenM, seenC := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil && !seenC[p] {
			seenC[p] = true
			check = append(check, p)
		}
		r, err := filepath.EvalSymlinks(p)
		if err != nil || r == "/" {
			continue
		}
		if !seenM[r] {
			seenM[r] = true
			mount = append(mount, r)
		}
		if !seenC[r] {
			seenC[r] = true
			check = append(check, r)
		}
	}
	deepest := func(s []string) {
		sort.SliceStable(s, func(a, b int) bool { return strings.Count(s[a], "/") > strings.Count(s[b], "/") })
	}
	deepest(mount)
	deepest(check)
	return mount, check
}

// resolveSensitive takes the sensitive masks (credentials, sockets: a
// directory, a file or a socket) as resolveOptional takes the optional
// ones, but fails closed: only one not there (ENOENT, ENOTDIR, a dangling
// link) or resolving to / is left; any other error (EACCES on the way
// included) fails it, since what it shows and where cannot be known.
func resolveSensitive(paths []string) (mount, check []string, err error) {
	missing := func(err error) bool {
		return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	}
	seenM, seenC := map[string]bool{}, map[string]bool{}
	add := func(s *[]string, seen map[string]bool, p string) {
		if !seen[p] {
			seen[p] = true
			*s = append(*s, p)
		}
	}
	for _, p := range paths {
		_, err := os.Lstat(p)
		var r string
		if err == nil {
			add(&check, seenC, p)
			r, err = filepath.EvalSymlinks(p)
		}
		if err == nil {
			_, err = os.Lstat(r)
		}
		switch {
		case missing(err):
			continue
		case err != nil:
			return nil, nil, fmt.Errorf("sensitive mask %s: %w", p, err)
		case r == "/":
			continue
		}
		add(&mount, seenM, r)
		add(&check, seenC, r)
	}
	deepest := func(s []string) {
		sort.SliceStable(s, func(a, b int) bool { return strings.Count(s[a], "/") > strings.Count(s[b], "/") })
	}
	deepest(mount)
	deepest(check)
	return mount, check, nil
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
// is left: its known sensitive parts are listed on their own, and a
// shield covers what else appears in it.
func maskOptional(plan *Plan, need, paths []string) error {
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
			continue // hidden already (a shield, a masked parent)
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
			if err := createStub(empty); err != nil {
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

// assertOptional: each optional mask (but one holding a needed path), as
// spelled and as resolved, is unreachable, an empty directory or an empty
// regular file: never a socket, a FIFO or a file with content.
func assertOptional(need, paths []string) (string, error) {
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

// createStub makes an empty 0444 file at path, never opening (so never
// truncating) one already there.
func createStub(path string) error {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDONLY|syscall.O_CLOEXEC, 0o444)
	if err != nil {
		return &os.PathError{Op: "create", Path: path, Err: err}
	}
	return syscall.Close(fd)
}

// oPath is O_PATH (amd64, arm64): a handle that binds, never reads.
const oPath = 0x200000

// shieldRoots are the shields as they resolve, outermost first; one
// missing is left out (nothing there to hide).
func shieldRoots(shields []string) ([]string, error) {
	var out []string
	for _, d := range shields {
		r, err := filepath.EvalSymlinks(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("shield %s: %w", d, err)
		}
		if r != "/" && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return strings.Count(out[a], "/") < strings.Count(out[b], "/") })
	return out, nil
}

// heldTarget is a kept path's real directory or file, held by an O_PATH
// handle opened before any shield is mounted.
type heldTarget struct {
	fd  int
	dir bool
	id  fileID // what it is, read through fd (identifyFD)
}

type heldTargets map[string]heldTarget

func (h heldTargets) close() {
	for _, t := range h {
		syscall.Close(t.fd)
	}
}

// mountShield hides dir behind an empty tmpfs, read-only once set (what
// of it is put back, planShields) is there: each target bound back at its
// real path from its handle, then each symlink made again as it was.
// Mount points are made in the fresh tmpfs only, never by opening a file
// there. A dir gone (inside a shield mounted before) is left.
func mountShield(dir string, set shieldSet, held heldTargets) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=1m,mode=0755"); err != nil {
		return err
	}
	if err := restoreShield(set, held); err != nil {
		return err
	}
	return remountReadOnly(dir, dir)
}

// restoreShield puts set back on a fresh tmpfs: the targets bound, the
// directories a carried link passes through made empty, the links made.
func restoreShield(set shieldSet, held heldTargets) error {
	for _, t := range set.Targets {
		h, ok := held[t]
		if !ok {
			return fmt.Errorf("keep %s: not held", t)
		}
		if err := bindHeld(h, t); err != nil {
			return fmt.Errorf("bind back %s: %w", t, err)
		}
	}
	for _, d := range set.Dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("dir %s: %w", d, err)
		}
	}
	for _, l := range set.Links {
		if err := os.MkdirAll(filepath.Dir(l.Path), 0o755); err != nil {
			return err
		}
		if err := os.Symlink(l.Target, l.Path); err != nil {
			return fmt.Errorf("link %s: %w", l.Path, err)
		}
	}
	return nil
}

// shmDir is /dev/shm as it resolves ("" when there is none).
func shmDir() string {
	r, err := filepath.EvalSymlinks("/dev/shm")
	if err != nil {
		return ""
	}
	if fi, err := os.Stat(r); err != nil || !fi.IsDir() {
		return ""
	}
	return r
}

// privateShm hides /dev/shm (as it resolves): behind an empty ro000
// tmpfs, or, when the slot's path passes through it (set: the slot in it,
// or spelled through an alias in it), shielded with only that path put
// back (mountShield).
func privateShm(shm string, set shieldSet, held heldTargets) error {
	if shm == "" {
		return nil
	}
	if set.empty() {
		return syscall.Mount("tmpfs", shm, "tmpfs", ro000Flags, ro000Data)
	}
	return mountShield(shm, set, held)
}

// assertShm: /dev/shm holds nothing but the slot's path (set) and the
// directories on the way to it.
func assertShm(shm string, set shieldSet) error {
	if shm == "" {
		return nil
	}
	return assertOnlyChain(shm, set)
}

// assertMasked: each path must be unreachable (maskedOK) or an empty
// directory.
func assertMasked(paths []string) (string, error) {
	for _, p := range paths {
		if err := maskedOK(p); err != nil {
			return p, err
		}
	}
	return "", nil
}

// maskedOK is nil when p cannot be opened (not there, or not reachable:
// ENOENT, ENOTDIR, EACCES, EPERM, ELOOP) or is a directory that lists
// nothing; a file, a FIFO or a device it opens (without blocking) or a
// directory with anything in it is readable, and any other failure fails
// closed.
func maskedOK(p string) error {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	switch err {
	case nil:
	case syscall.ENOENT, syscall.ENOTDIR, syscall.EACCES, syscall.EPERM, syscall.ELOOP:
		return nil
	default:
		return fmt.Errorf("open: %w", err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("readable inside the sandbox (not a masked directory)")
	}
	names, err := f.Readdirnames(1)
	if len(names) > 0 {
		return errors.New("readable inside the sandbox")
	}
	if err != nil && err != io.EOF {
		return fmt.Errorf("list: %w", err)
	}
	return nil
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

// bindIntoSlot binds the held source h, recursively and read-only, at
// rel below the slot. The destination is made and opened one component
// at a time from the slot's own handle, never through a symlink
// (slotParent, makeAt), checked to be below the slot, and the bind and
// the read-only remount go through handles: nothing the gate's files put
// in the slot (a symlink out of it) redirects it.
func bindIntoSlot(slot, rel string, h heldTarget) error {
	parent, name, err := slotParent(slot, rel)
	if err != nil {
		return err
	}
	defer syscall.Close(parent)
	dst, err := makeAt(parent, name, h.dir)
	if err != nil {
		return err
	}
	defer syscall.Close(dst)
	if p, err := os.Readlink(fdPath(dst)); err != nil || p == slot || !WithinDir(slot, p) {
		return fmt.Errorf("%s: %q not below the slot (%v)", rel, p, err)
	}
	if err := syscall.Mount(fdPath(h.fd), fdPath(dst), "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	// Looked up again from its parent, the name is the bind's root now.
	top, err := syscall.Openat(parent, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "openat", Path: rel, Err: err}
	}
	defer syscall.Close(top)
	return remountReadOnly(fdPath(top), fdPath(top))
}

// fdPath is the /proc path of this process's descriptor fd.
func fdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// slotParent opens, from the slot, each directory on the way to rel (a
// clean relative path: Plan.Validate) but its last component, making one
// missing, never following a symlink (stepDir): a handle on rel's parent
// and rel's last component.
func slotParent(slot, rel string) (int, string, error) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	fd, err := syscall.Open(slot, oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", &os.PathError{Op: "open", Path: slot, Err: err}
	}
	for _, c := range parts[:len(parts)-1] {
		next, err := stepDir(fd, c)
		syscall.Close(fd)
		if err != nil {
			return -1, "", fmt.Errorf("%s: %w", rel, err)
		}
		fd = next
	}
	return fd, parts[len(parts)-1], nil
}

// stepDir makes the directory c below fd when missing and opens it: a
// directory, never a symlink (O_NOFOLLOW with O_DIRECTORY fails on one).
func stepDir(fd int, c string) (int, error) {
	if c == "" || c == "." || c == ".." {
		return -1, fmt.Errorf("%q: not a path component", c)
	}
	if err := syscall.Mkdirat(fd, c, 0o755); err != nil && err != syscall.EEXIST {
		return -1, &os.PathError{Op: "mkdirat", Path: c, Err: err}
	}
	nfd, err := syscall.Openat(fd, c, oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "openat", Path: c, Err: err}
	}
	return nfd, nil
}

// makeAt makes and opens the bind point name below fd: a directory for a
// directory (stepDir), else an empty file, opened without following a
// symlink or blocking and checked to be a regular file.
func makeAt(fd int, name string, dir bool) (int, error) {
	if dir {
		return stepDir(fd, name)
	}
	if name == "" || name == "." || name == ".." {
		return -1, fmt.Errorf("%q: not a path component", name)
	}
	nfd, err := syscall.Openat(fd, name, syscall.O_RDONLY|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o444)
	if err != nil {
		return -1, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(nfd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		syscall.Close(nfd)
		return -1, fmt.Errorf("%s: not a regular file", name)
	}
	return nfd, nil
}

// bindHeld binds the held h, recursively, at dst: made first, a
// directory for a directory, an empty file for a file.
func bindHeld(h heldTarget, dst string) error {
	if h.dir {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := createStub(dst); err != nil {
			return err
		}
	}
	return syscall.Mount("/proc/self/fd/"+strconv.Itoa(h.fd), dst, "", syscall.MS_BIND|syscall.MS_REC, "")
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
