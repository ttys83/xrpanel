//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func ttyCode(ctx context.Context) (string, error) {
	f, e := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if e != nil {
		return "", errors.New("no TTY; use --code-file or --code-stdin")
	}
	defer f.Close()
	var old syscall.Termios
	_, _, eno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&old)))
	if eno != 0 {
		return "", errors.New("cannot hide invitation input")
	}
	tmp := old
	tmp.Lflag &^= syscall.ECHO
	_, _, eno = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&tmp)))
	if eno != 0 {
		return "", errors.New("cannot hide invitation input")
	}
	defer func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&old)))
		fmt.Fprintln(f)
	}()
	fmt.Fprint(f, "Код приглашения / новый ключ агента (ввод скрыт): ")
	type answer struct {
		s string
		e error
	}
	ch := make(chan answer, 1)
	go func() { s, e := tokenLine(f); ch <- answer{s, e} }()
	select {
	case res := <-ch:
		return res.s, res.e
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
