//go:build darwin

package agentexec

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// darwinPTY is the master side of a macOS PTY pair opened from /dev/ptmx.
type darwinPTY struct {
	master *os.File
}

func (p *darwinPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *darwinPTY) Write(b []byte) (int, error) { return p.master.Write(b) }
func (p *darwinPTY) Close() error                { return p.master.Close() }
func (p *darwinPTY) SetWriteDeadline(t time.Time) error {
	return p.master.SetWriteDeadline(t)
}

func (p *darwinPTY) Resize(cols, rows uint16) error {
	return ptySetWinsize(p.master.Fd(), cols, rows)
}

// openSystemPTY opens /dev/ptmx on Darwin, asks the kernel for the slave
// name with TIOCPTYGNAME, grants and unlocks the slave with TIOCPTYGRANT /
// TIOCPTYUNLK, then opens the named slave (e.g. /dev/ttys001).
func openSystemPTY(cols, rows uint16) (ptyDevice, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, master.Fd(),
		uintptr(syscall.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCPTYGNAME: %w", errno)
	}
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, master.Fd(),
		uintptr(syscall.TIOCPTYGRANT), 0); errno != 0 {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCPTYGRANT: %w", errno)
	}
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL, master.Fd(),
		uintptr(syscall.TIOCPTYUNLK), 0); errno != 0 {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCPTYUNLK: %w", errno)
	}
	slavePath := strings.SplitN(string(nameBuf[:]), "\x00", 2)[0]
	if slavePath == "" {
		_ = master.Close()
		return nil, nil, fmt.Errorf("TIOCPTYGNAME returned empty slave name")
	}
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
	return &darwinPTY{master: master}, slave, nil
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
