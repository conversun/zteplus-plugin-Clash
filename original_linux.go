package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"unsafe"
)

// Linux IPv4 netfilter REDIRECT supplies sockaddr_in via SO_ORIGINAL_DST.
func original(c *net.TCPConn) (netip.AddrPort, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return netip.AddrPort{}, e
	}
	var sa unix.RawSockaddrInet4
	size := uint32(unsafe.Sizeof(sa))
	var errno unix.Errno
	e = raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_IP, 80, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
	})
	if e != nil {
		return netip.AddrPort{}, e
	}
	if errno != 0 {
		return netip.AddrPort{}, errno
	}
	if sa.Family != unix.AF_INET || size != unix.SizeofSockaddrInet4 {
		return netip.AddrPort{}, unix.EINVAL
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port), nil
}
