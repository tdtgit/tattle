//go:build linux

package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

type iovec struct {
	Base *byte
	Len  uint64
}

type msghdr struct {
	Name       *byte
	Namelen    uint32
	pad0       uint32
	Iov        *iovec
	Iovlen     uint64
	Control    *byte
	Controllen uint64
	Flags      int32
	pad1       int32
}

type mmsghdr struct {
	Hdr    msghdr
	MsgLen uint32
	pad    uint32
}

func sendmmsg(fd int, pkt []byte) error {
	iov := iovec{Base: &pkt[0], Len: uint64(len(pkt))}
	msg := mmsghdr{Hdr: msghdr{Iov: &iov, Iovlen: 1}}
	_, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&msg)), 1, 0, 0, 0)
	runtime.KeepAlive(&iov)
	runtime.KeepAlive(&msg)
	runtime.KeepAlive(pkt)
	if errno != 0 {
		return errno
	}
	return nil
}
