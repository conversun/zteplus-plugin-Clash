package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// Filter each result before dialing the numeric address. Never resolve twice.
func (d serverDialer) addresses(ctx context.Context, host, family string) ([]netip.Addr, error) {
	if family == "" {
		family = d.family
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		if !hostname(host) || d.resolver == nil {
			return nil, errNoPublicIP
		}
		network := "ip"
		if family == "4" || family == "6" {
			network += family
		}
		var err error
		ips, err = d.resolver.LookupNetIP(ctx, network, host)
		if err != nil {
			return nil, err
		}
	}
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !public(ip) {
			continue
		}
		if ip.Is4() && family != "6" && len(v4) < 3 {
			v4 = append(v4, ip)
		}
		if ip.Is6() && family != "4" && len(v6) < 3 {
			v6 = append(v6, ip)
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, errNoPublicIP
	}
	if family == "prefer6" {
		v4, v6 = v6, v4
	}
	var out []netip.Addr
	for i := 0; i < 3; i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out, nil
}

type attempt func(context.Context, netip.Addr) (net.Conn, error)

// At most two concurrent attempts. Start the alternate family after a
// short head start or immediately on failure. Close any late winner.
func raceDial(ctx context.Context, ips []netip.Addr, try attempt) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errNoPublicIP
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result)
	pending := 0
	start := func() {
		ip := ips[0]
		ips = ips[1:]
		pending++
		go func() {
			c, err := try(ctx, ip)
			if err != nil && c != nil {
				c.Close()
				c = nil
			}
			select {
			case done <- result{c, err}:
			case <-ctx.Done():
				if c != nil {
					c.Close()
				}
			}
		}()
	}
	start()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	last := errNoPublicIP
	for pending > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			if len(ips) > 0 && pending < 2 {
				start()
			}
		case r := <-done:
			pending--
			if r.err == nil {
				return r.c, nil
			}
			last = r.err
			if len(ips) > 0 && ctx.Err() == nil {
				start()
			}
		}
	}
	return nil, last
}

func (d serverDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(addr)
	p, err := strconv.ParseUint(port, 10, 16)
	if e != nil || err != nil || p == 0 || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, errors.New("地址无效")
	}
	// For an explicitly selected proxy, keep the subscription hostname
	// intact. The exit chooses the address family and resolves it. Literal
	// addresses still pass through the same public-address filter as direct.
	if d.via != nil {
		if _, e := netip.ParseAddr(host); e != nil {
			name := strings.ToLower(strings.TrimSuffix(host, "."))
			if !remoteHostname(name) {
				return nil, errNoPublicIP
			}
			c, e := d.via.DialContext(ctx, &C.Metadata{Host: name, DstPort: uint16(p), NetWork: C.TCP, Type: C.REDIR})
			if e != nil {
				return nil, e
			}
			return c, nil
		}
	}
	ips, err := d.addresses(ctx, host, network[3:])
	if err != nil {
		return nil, err
	}
	conn, err := raceDial(ctx, ips, func(ctx context.Context, ip netip.Addr) (net.Conn, error) {
		if d.via != nil {
			c, e := d.via.DialContext(ctx, &C.Metadata{DstIP: ip, DstPort: uint16(p), NetWork: C.TCP, Type: C.REDIR})
			if e != nil {
				return nil, e
			}
			return c, nil
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	})
	if err == nil && d.observed != nil {
		if peer, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			d.record(peer.AddrPort().Addr())
		}
	}
	return conn, err
}

// Remote DNS answers are not visible locally. Reject local names and
// numeric shorthand instead of forwarding them to the exit's resolver.
func remoteHostname(name string) bool {
	if !hostname(name) || !strings.Contains(name, ".") {
		return false
	}
	suffix := name[strings.LastIndexByte(name, '.')+1:]
	switch suffix {
	case "localhost", "lan", "local", "internal", "home", "arpa", "onion", "invalid":
		return false
	}
	for _, c := range suffix {
		if c >= 'a' && c <= 'z' {
			return true
		}
	}
	return false
}

func (d serverDialer) record(ip netip.Addr) {
	if d.observed == nil {
		return
	}
	if ip.Unmap().Is4() {
		d.observed.Store(4)
	} else {
		d.observed.Store(6)
	}
}

// Used only for QUIC outbound transports. No LAN UDP redirect is installed.
func (d serverDialer) ListenPacket(ctx context.Context, network, addr string, remote netip.AddrPort) (net.PacketConn, error) {
	if network != "udp" || addr != "" || remote.Port() == 0 || !public(remote.Addr()) {
		return nil, errNoPublicIP
	}
	d.record(remote.Addr())
	family := "udp4"
	if remote.Addr().Unmap().Is6() {
		family = "udp6"
	}
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, family, ":0")
	if err != nil || d.packets == nil {
		return conn, err
	}
	return d.packets.track(conn)
}

// Redirection beyond the source origin requires an explicit second authority.
// These options never contain URLs, query strings or credentials.
type downloadOptions struct {
	SingBoxUA bool `json:",omitempty"`
	Via       bool
	Redirect  string
	Family    string
}

func (o downloadOptions) validate() error {
	switch o.Family {
	case "", "prefer6", "4", "6":
	default:
		return errors.New("未知地址偏好")
	}
	if o.Redirect == "" {
		return nil
	}
	host := o.Redirect
	if strings.Contains(host, ":") {
		var port string
		var e error
		host, port, e = net.SplitHostPort(host)
		n, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || pe != nil || n == 0 {
			return errors.New("请填写跳转域名和有效端口")
		}
	}
	if !hostname(host) || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return errors.New("只填写允许跳转到的域名，可附加端口")
	}
	return nil
}
func (a *app) download(ctx context.Context, src source, u *usage, fn func(context.Context, string, serverDialer, *usage) ([]byte, error)) ([]byte, error) {
	o := src.Options
	if err := o.validate(); err != nil {
		return nil, err
	}
	d := a.dial
	d.singBoxUA = o.SingBoxUA
	d.redirect = o.Redirect
	d.family = o.Family
	if o.Via {
		live := a.acquire()
		if live != nil {
			defer a.release(live)
		}
		if live == nil || live.engine == nil || live.engine.adapters[live.engine.primary] == nil {
			return nil, errors.New("请先启用全屋分流或手动代理，或选择直连更新")
		}
		_, via, releaseExit := live.engine.acquireDefault()
		defer releaseExit()
		d.via = via
		if d.via == nil {
			return nil, errors.New("当前没有可用的订阅更新出口")
		}
	}
	return fn(ctx, src.URL, d, u)
}
