package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// Source: https://core.telegram.org/resources/cidr.txt (IPv4 snapshot, 2026-12-26).
// Use the same signed list as the host. No subscription can expand it.
//
//go:embed package/manifest.json
var networkManifest []byte

var telegramRanges = func() []netip.Prefix {
	var m struct {
		Network struct {
			CIDRs []netip.Prefix `json:"redirect_cidrs"`
		}
	}
	if json.Unmarshal(networkManifest, &m) != nil || len(m.Network.CIDRs) != 10 || m.Network.CIDRs[0].String() != "198.18.0.0/16" {
		panic("invalid redirect manifest")
	}
	for _, p := range m.Network.CIDRs[1:] {
		if !p.Addr().Is4() || !public(p.Addr()) || p.Bits() < 20 || p != p.Masked() {
			panic("invalid Telegram prefix")
		}
	}
	return m.Network.CIDRs[1:]
}()

func telegramIP(ip netip.Addr) bool {
	for _, p := range telegramRanges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

const telegramDomains = "telegram.org t.me telegra.ph telegram.me telesco.pe"

var telegramNames = func() domainOverrides {
	o := domainOverrides{}
	for _, name := range strings.Fields(telegramDomains) {
		o[name] = true
	}
	return o
}()

func (m matcher) telegramRoute() (bool, string) {
	if m.rules.directTelegram || !m.rules.match("telegram.org") {
		return false, ""
	}
	return true, m.group("telegram.org")
}

// The host's static PREROUTING hook survives /pause. Only the precise
// Telegram ranges may go direct here. Never retry a failed proxy as direct.
func (a *app) relayTelegram(c net.Conn, dest netip.AddrPort, directDial func(context.Context, string, string) (net.Conn, error)) {
	if !telegramIP(dest.Addr()) || dest.Port() == 0 {
		return
	}
	s := a.acquire()
	if s != nil {
		defer a.release(s)
	}
	var p C.ProxyAdapter
	releaseExit := func() {}
	defer func() { releaseExit() }()
	via := "Telegram IP · 直连"
	if s != nil && s.proxy != nil && s.engine != nil {
		e := s.engine
		if use, group := e.matcher.telegramRoute(); use {
			client, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			target, reason := a.deviceRoute(e.plan, client, group, e.status.Load().Selected)
			via = "Telegram IP · " + reason
			if target != (pick{}) {
				if reason == "默认出口" {
					_, p, releaseExit = e.acquireDefault()
				} else {
					p = e.adapters[target]
				}
				if p == nil {
					a.failed.Add(1)
					return
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var remote net.Conn
	var err error
	node := "直连"
	if p == nil {
		remote, err = directDial(ctx, "tcp4", dest.String())
	} else {
		node = p.Name()
		remote, err = p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Type: C.REDIR, DstIP: dest.Addr(), DstPort: dest.Port()})
	}
	cancel()
	if err != nil {
		if p == nil {
			a.telegramDirectFailed.Add(1)
		} else {
			a.failed.Add(1)
		}
		return
	}
	defer remote.Close()
	a.pipe(c, c, remote, dest.Addr().String(), dest.Port(), node, via, p == nil)
}
