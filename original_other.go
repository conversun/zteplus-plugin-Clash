//go:build !linux

package main

import (
	"errors"
	"net"
	"net/netip"
)

func original(*net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("requires Linux REDIRECT")
}
