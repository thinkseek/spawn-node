//go:build linux

package agentexec

import (
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// linuxPTY is the master side of a Linux Unix98 PTY pair opened from
// /dev/ptmx. All I/O goes through the *os.File so the Go poller provides
// close-wakes and deadline support.
type linuxPTY struct {
	master *os.File
}

func (p *linuxPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *linuxPTY) Write(b []byte) (int, error) { return p.master.Write(b) }
func (p *linuxPTY) Close() error                { return p.master.Close() }
func (p *linuxPTY) SetWriteDeadline(t time.Time) error {
	return p.master.SetWriteDeadline(t)
}

func (p *linuxPTY) Resize(cols, rows uint16) error {
	return ptySetWinsize(p.master.Fd(), cols, rows)
}

// openSystemPTY opens /dev/ptmx, learns the PTY number with TIOCGPTN,
// unlocks the slave with TIOCSPTLCK and opens /dev/pts/<n> as the slave
// side. The initial window size is set on the master (the winsize is shared
// by the pair). The returned slave *os.File is passed to the attach child as
// fd 0/1/2; the caller closes its parent copy after Start.
func openSystemPTY(cols, rows uint16) (ptyDevice, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	var ptyNum uint32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, master.Fd(),
		uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCGPTN: %w", errno)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, master.Fd(),
		uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("open PTY slave %s: %w", slavePath, err)
	}
	if err := ptySetWinsize(master.Fd(), clampPTYCols(cols), clampPTYRows(rows)); err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, nil, err
	}
	return &linuxPTY{master: master}, slave, nil
}

// ptySetWinsize issues TIOCSWINSZ on a PTY master fd.
func ptySetWinsize(fd uintptr, cols, rows uint16) error {
	ws := struct {
		Row    uint16
		Col    uint16
		Xpixel uint16
		Ypixel uint16
	}{
		Row: rows,
		Col: cols,
	}
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, fd,
		uintptr(syscall.TIOCSWINSZ), uintptr(unsafe.Pointer(&ws))); errno != 0 {
		return fmt.Errorf("TIOCSWINSZ %dx%d: %w", cols, rows, errno)
	}
	return nil
}
