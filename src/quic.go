package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

func init() { resolver.DisableIPv6 = false }

const badHops = "Hysteria2 端口范围或跳跃间隔无效"
const hopIntervalNotice = "已将不足 5 秒的跳跃间隔调至 5 秒"

// Mihomo expands each range on peer creation, counting overlaps more than once.
// Check the total without allocating a port table for each imported node.
func hopRange(s string, max uint64) (uint64, uint64, bool) {
	left, right, pair := strings.Cut(s, "-")
	if !pair {
		right = left
	}
	a, err1 := strconv.ParseUint(strings.TrimSpace(left), 10, 64)
	b, err2 := strconv.ParseUint(strings.TrimSpace(right), 10, 64)
	return a, b, err1 == nil && err2 == nil && a > 0 && a <= b && b <= max
}

func hopSettings(n node) (ports, interval string, first int, ok bool) {
	if n["ports"] == nil && n["hop-interval"] == nil {
		return "", "", 0, true
	}
	if n["type"] != "hysteria2" {
		return
	}
	if v := n["ports"]; v != nil {
		ports = strings.TrimSpace(fmt.Sprint(v))
	}
	if len(ports) > 4096 {
		return
	}
	if ports == "" {
		return "", "", 0, true // no hop timer for a fixed port
	}
	ports = strings.ReplaceAll(ports, "/", ",")
	total, groups := uint64(0), 0
	for s := range strings.SplitSeq(ports, ",") {
		a, b, valid := hopRange(s, 65535)
		if !valid || groups >= 28 || total+b-a+1 > 65535 {
			return
		}
		if groups == 0 {
			first = int(a)
		}
		total += b - a + 1
		groups++
	}
	if v := n["hop-interval"]; v != nil {
		interval = strings.TrimSpace(fmt.Sprint(v))
		if interval == "0" {
			interval = ""
		}
		if interval != "" {
			if _, _, valid := hopRange(interval, uint64((1<<63-1)/time.Second)); !valid {
				return
			}
		}
	}
	return ports, interval, first, true
}

// Apply Mihomo's minimum only after validating the original range. Otherwise
// a reversed interval such as 4-2 would become a seemingly valid 5-5.
func effectiveHopInterval(interval string) (string, bool) {
	start, end, ok := hopRange(interval, uint64((1<<63-1)/time.Second))
	if !ok || start >= 5 {
		return interval, false
	}
	if end <= 5 {
		return "5", true
	}
	return "5-" + strconv.FormatUint(end, 10), true
}

func validQUIC(n node) bool {
	if n["realm-opts"] != nil || n["disable-sni"] == true || n["ip"] != nil {
		return false
	}
	if _, _, _, ok := hopSettings(n); !ok {
		return false
	}
	password, _ := n["password"].(string)
	if n["type"] == "hysteria2" {
		obfs, _ := n["obfs"].(string)
		secret, _ := n["obfs-password"].(string)
		return password != "" && (obfs == "" || (obfs == "salamander" && secret != ""))
	}
	token, _ := n["token"].(string)
	uuid, _ := n["uuid"].(string)
	if token != "" {
		return uuid == ""
	}
	if len(uuid) != 36 || password == "" {
		return false
	}
	for i, c := range uuid {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// TUIC uses a connection pool. Track its UDP sockets explicitly so a
// retired adapter or a one-off speed test cannot retain them indefinitely.
type packetSet struct {
	mu     sync.Mutex
	live   map[*trackedPacket]bool
	closed bool
}
type trackedPacket struct {
	net.PacketConn
	owner *packetSet
	once  sync.Once
	err   error
}

func (p *trackedPacket) Close() error {
	p.once.Do(func() {
		p.owner.mu.Lock()
		delete(p.owner.live, p)
		p.owner.mu.Unlock()
		p.err = p.PacketConn.Close()
	})
	return p.err
}
func (s *packetSet) track(conn net.PacketConn) (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	if s.live == nil {
		s.live = map[*trackedPacket]bool{}
	}
	p := &trackedPacket{PacketConn: conn, owner: s}
	s.live[p] = true
	return p, nil
}
func (s *packetSet) close() {
	s.mu.Lock()
	s.closed = true
	var list []*trackedPacket
	for p := range s.live {
		list = append(list, p)
	}
	s.mu.Unlock()
	for _, p := range list {
		_ = p.Close()
	}
}

// Resolve QUIC endpoints with the host resolver only when first used. Preserve
// the original name for TLS and give Mihomo only filtered numeric endpoints.
type managedQUIC struct {
	C.ProxyAdapter
	packets *packetSet
}

func (m *managedQUIC) Close() error {
	m.packets.close()
	return m.ProxyAdapter.Close()
}

type quicNode struct {
	*O.Base
	host       string
	makeClient func(string) (C.ProxyAdapter, error)
	mu         sync.Mutex
	clients    map[netip.Addr]*quicPeer
	retiring   map[*quicPeer]bool
	resolve    func(context.Context, string, string) ([]netip.Addr, error)
	preferred  netip.Addr
	multiple   bool // last successful lookup offered a distinct fallback
	closed     bool
}

var errQUIC = errors.New("QUIC 节点参数或传输不兼容")

func newQUIC(n node, d C.Dialer) (C.ProxyAdapter, error) {
	sd, ok := d.(serverDialer)
	if !ok {
		return nil, errQUIC
	}
	return buildQUIC(n, sd, nil)
}
func buildQUIC(n node, sd serverDialer, transport func(serverDialer) C.Dialer) (*quicNode, error) {
	host, _ := n["server"].(string)
	name, _ := n["name"].(string)
	if host == "" || !validQUIC(n) {
		return nil, errQUIC
	}
	port, err := strconv.ParseUint(fmt.Sprint(n["port"]), 10, 16)
	if err != nil || port == 0 {
		return nil, errQUIC
	}
	if ip, e := netip.ParseAddr(host); e == nil && !public(ip) {
		return nil, errNoPublicIP
	}
	// Give each peer its own UDP lifetime, including after DNS rotation.
	basic := func() (O.BasicOption, *packetSet) {
		local := sd
		local.packets = &packetSet{}
		if transport != nil {
			return O.BasicOption{DialerForAPI: transport(local)}, local.packets
		}
		return O.BasicOption{DialerForAPI: local}, local.packets
	}
	kind := C.Hysteria2
	dec := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	var create func(string) (C.ProxyAdapter, error)
	if n["type"] == "hysteria2" {
		var opt O.Hysteria2Option
		if dec.Decode(n, &opt) != nil {
			return nil, errQUIC
		}

		opt.SkipCertVerify = n["skip-cert-verify"] == true && opt.Fingerprint == "" && opt.NameCertVerify == ""
		if opt.SNI == "" {
			opt.SNI = host
		}
		opt.InitialStreamReceiveWindow = 128 << 10
		opt.MaxStreamReceiveWindow = 512 << 10
		opt.InitialConnectionReceiveWindow = 256 << 10
		opt.MaxConnectionReceiveWindow = 2 << 20
		opt.HandshakeTimeout = 4
		create = func(ip string) (C.ProxyAdapter, error) {
			v := opt
			v.Server = ip
			b, packets := basic()
			v.BasicOption = b
			p, err := O.NewHysteria2(v)
			if err != nil {
				packets.close()
				return nil, err
			}
			return &managedQUIC{p, packets}, nil
		}
	} else {
		kind = C.Tuic
		var opt O.TuicOption
		if dec.Decode(n, &opt) != nil {
			return nil, errQUIC
		}

		opt.SkipCertVerify = n["skip-cert-verify"] == true && opt.Fingerprint == "" && opt.NameCertVerify == ""
		opt.DisableSni = false
		if opt.SNI == "" {
			opt.SNI = host
		}
		opt.ReceiveWindowConn = 512 << 10
		opt.ReceiveWindow = 2 << 20
		opt.MaxOpenStreams = 64
		create = func(ip string) (C.ProxyAdapter, error) {
			v := opt
			v.Server = ip
			b, packets := basic()
			v.BasicOption = b
			p, err := O.NewTuic(v)
			if err != nil {
				packets.close()
				return nil, err
			}
			return &managedQUIC{p, packets}, nil
		}
	}
	return &quicNode{Base: O.NewBase(O.BaseOption{Name: name, Addr: net.JoinHostPort(host, fmt.Sprint(port)), Type: kind}),
		host: host, makeClient: create, resolve: sd.addresses,
		clients: make(map[netip.Addr]*quicPeer), retiring: make(map[*quicPeer]bool),
	}, nil
}

// Hold a reference from the start of a dial until the resulting stream
// closes. Retired peers are never reused or closed under a live stream.
const maxQUICPeers = 4 // two cached peers plus space for draining streams
const quicFailureLimit = 3

type quicPeer struct {
	C.ProxyAdapter
	ip       netip.Addr
	users    int
	proven   bool
	failures int
}

type quicStream struct {
	C.Conn
	once  sync.Once
	err   error
	owner *quicNode
	peer  *quicPeer
}

func (c *quicStream) Close() error {
	c.once.Do(func() {
		defer c.owner.releasePeer(c.peer, false)
		c.err = c.Conn.Close()
	})
	return c.err
}
func (c *quicStream) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

// Caller holds q.mu. Return any immediately disposable adapter to close
// after unlocking. An obsolete dial cannot evict a replacement at the same IP.
func (q *quicNode) retireLocked(p *quicPeer) *quicPeer {
	if q.clients[p.ip] == p {
		delete(q.clients, p.ip)
		if q.preferred == p.ip {
			q.preferred = netip.Addr{}
		}
		q.retiring[p] = true
	}
	if q.retiring[p] && p.users == 0 {
		delete(q.retiring, p)
		return p
	}
	return nil
}
func (q *quicNode) releasePeer(p *quicPeer, failed bool) {
	q.mu.Lock()
	p.users--
	var dispose *quicPeer
	if failed && p.failures < quicFailureLimit {
		p.failures++
	}
	// A stream failure need not mean the transport is dead. Keep the
	// last usable peer while all other slots are draining.
	replace := p.proven && p.failures >= quicFailureLimit && len(q.retiring) < maxQUICPeers-1
	idle := p.users == 0 && (!p.proven || p.failures >= quicFailureLimit ||
		(p.failures > 0 && p.ip != q.preferred))
	if q.retiring[p] || replace || idle {
		dispose = q.retireLocked(p)
	}
	q.mu.Unlock()
	if dispose != nil {
		_ = dispose.Close()
	}
}

func (q *quicNode) client(ip netip.Addr) (out *quicPeer, err error) {
	if !public(ip) {
		return nil, errQUIC
	}
	var dispose *quicPeer
	q.mu.Lock()
	defer func() {
		q.mu.Unlock()
		if recover() != nil {
			out = nil
			err = errQUIC
		}
		if dispose != nil {
			_ = dispose.Close()
		}
	}()
	if q.closed {
		return nil, net.ErrClosed
	}
	if p := q.clients[ip]; p != nil {
		p.users++
		return p, nil
	}
	if len(q.clients) >= 2 || len(q.clients)+len(q.retiring) >= maxQUICPeers {
		var victim *quicPeer
		for _, p := range q.clients {
			if p.ip == q.preferred {
				continue
			}
			if victim == nil || p.users < victim.users || (p.users == victim.users && p.ip.Less(victim.ip)) {
				victim = p
			}
		}
		if victim == nil || (victim.users != 0 && len(q.clients)+len(q.retiring) >= maxQUICPeers) {
			return nil, errQUIC
		}
		dispose = q.retireLocked(victim)
	}
	adapter, err := q.makeClient(ip.String())
	if err != nil {
		return nil, errQUIC
	}
	peer := &quicPeer{ProxyAdapter: adapter, ip: ip, users: 1}
	q.clients[ip] = peer
	return peer, nil
}

func (q *quicNode) dialPeer(ctx context.Context, ip netip.Addr, m *C.Metadata, multiple bool) (C.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := q.client(ip)
	if err != nil {
		return nil, err
	}
	keep := false
	failed := false
	defer func() {
		if !keep {
			q.releasePeer(p, failed)
		}
	}()
	target := *m
	c, err := p.DialContext(ctx, &target)
	if err != nil {
		failed = ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		if c != nil {
			_ = c.Close()
		}
		return nil, err
	}
	q.mu.Lock()
	closed := q.closed
	if !closed && ctx.Err() == nil && q.clients[ip] == p {
		p.proven, p.failures = true, 0
		q.preferred, q.multiple = ip, multiple
	}
	q.mu.Unlock()
	if closed || ctx.Err() != nil {
		_ = c.Close()
		if closed {
			return nil, net.ErrClosed
		}
		return nil, ctx.Err()
	}
	keep = true
	return &quicStream{Conn: c, owner: q, peer: p}, nil
}

func hasAlternate(ips []netip.Addr, first netip.Addr) bool {
	for _, ip := range ips {
		if ip != first {
			return true
		}
	}
	return false
}

func (q *quicNode) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	q.mu.Lock()
	first, multiple, closed := q.preferred, q.multiple, q.closed
	q.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cached := first.IsValid()
	var ips []netip.Addr
	if !cached {
		var err error
		ips, err = q.resolve(ctx, q.host, "")
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errNoPublicIP
		}
		first = ips[0]
		multiple = hasAlternate(ips, first)
	}
	// Reserve time for one distinct address within the caller's overall budget.
	if _, err := netip.ParseAddr(q.host); err == nil || (!cached && !multiple) {
		return q.dialPeer(ctx, first, m, false)
	}
	attempt := ctx
	if multiple {
		budget := 4 * time.Second
		if until, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(until)/2)
		}
		var cancel context.CancelFunc
		attempt, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	c, last := q.dialPeer(attempt, first, m, multiple)
	if last == nil {
		return c, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(last, context.Canceled) {
		return nil, last
	}
	if cached {
		var err error
		ips, err = q.resolve(ctx, q.host, "")
		if err != nil {
			return nil, err
		}
		q.mu.Lock()
		if q.preferred == first {
			q.multiple = hasAlternate(ips, first)
		}
		q.mu.Unlock()
	}
	for _, ip := range ips {
		if ip != first {
			return q.dialPeer(ctx, ip, m, hasAlternate(ips, ip))
		}
	}
	return nil, last
}

func (q *quicNode) Close() error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil
	}
	q.closed = true
	clients, retiring := q.clients, q.retiring
	q.clients, q.retiring = nil, nil
	q.preferred = netip.Addr{}
	q.mu.Unlock()
	for _, p := range clients {
		_ = p.Close()
	}
	for p := range retiring {
		_ = p.Close()
	}
	return nil
}
