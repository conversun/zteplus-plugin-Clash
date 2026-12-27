package main

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/sing/common/network"
	"github.com/miekg/dns"
)

// Frozen 0.3.1 compatibility policy. New installations use geosite.go.
// Share domain lists with application groups. Gaming is opt-in. Suppress
// redundant child suffixes so a user's parent exception still wins.
const otherDomains = "tumblr.com pinterest.com pinimg.com pixiv.net pximg.net medium.com substack.com quora.com wikipedia.org wikimedia.org wiktionary.org wikidata.org archive.org bbc.com bbc.co.uk nyt.com nytimes.com bloomberg.com reuters.com wsj.com cnn.com dw.com voanews.com dropbox.com dropboxusercontent.com proton.me protonmail.com duckduckgo.com notion.so notion.site vercel.app vercel.com pages.dev"

var preset = func() string {
	names := strings.Fields(otherDomains)
	for _, g := range categories {
		if g.ID != "games" && g.ID != "telegram" {
			names = append(names, strings.Fields(g.Domains)...)
		}
	}
	set := make(domainOverrides, len(names))
	for _, name := range names {
		set[name] = true
	}
	var out []string
	for _, name := range names {
		_, parent, _ := strings.Cut(name, ".")
		// pkg.go.dev was an explicit, independent rule in 0.3.1.
		if name == "pkg.go.dev" || !set.hasSuffix(parent) {
			out = append(out, name)
		}
	}
	return strings.Join(out, " ")
}()

// Reuse the frozen list as a fallback, without overriding user rules,
// domestic exclusions or a more specific upstream classification.
var legacyProxy = func() domainOverrides {
	out := domainOverrides{}
	for name := range strings.FieldsSeq(preset) {
		out[name] = true
	}
	return out
}()

func hostname(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	for part := range strings.SplitSeq(s, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// hostname rejects IPv6 punctuation. Only a digit at both ends can be
// an IPv4 literal, so avoid allocating a parse error for every DNS query.
func ruleDomain(name string) bool {
	if !hostname(name) || !strings.Contains(name, ".") {
		return false
	}
	first, last := name[0], name[len(name)-1]
	return first < '0' || first > '9' || last < '0' || last > '9' || net.ParseIP(name) == nil
}

type domainOverrides map[string]bool

func (o domainOverrides) hasSuffix(name string) bool {
	_, ok := o.find(name)
	return ok
}
func (o domainOverrides) find(name string) (bool, bool) {
	if via, ok := o["="+name]; ok {
		return via, true
	}
	for name != "" {
		if via, ok := o[name]; ok {
			return via, true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false, false
}

type ruleset struct {
	overrides                            domainOverrides
	geo                                  *geoIndex
	mode                                 string
	builtin, directGames, directTelegram bool
	groups                               map[string]pick
}

func rules(builtin bool, more, except string) (ruleset, error) {
	r := ruleset{overrides: domainOverrides{}, builtin: builtin}
	add := func(input string, via bool) error {
		if len(input) > 65536 {
			return errors.New("自定义规则超过 64 KiB")
		}
		for _, name := range strings.Fields(strings.NewReplacer(",", " ", "，", " ").Replace(input)) {
			exact := strings.HasPrefix(name, "=")
			name = strings.TrimPrefix(name, "=")
			name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(name), "*."), ".")
			if !ruleDomain(name) {
				return errors.New("请填域名后缀，空格或换行分隔，不要带网址、路径或 IP")
			}
			if exact {
				name = "=" + name
			}
			r.overrides[name] = via
		}
		return nil
	}
	if builtin {
		if err := add(preset, true); err != nil {
			return ruleset{}, err
		}
	}
	if err := add(more, true); err != nil {
		return ruleset{}, err
	}
	if err := add(except, false); err != nil {
		return ruleset{}, err
	}
	return r, nil
}

func (r ruleset) match(name string) bool {
	via, _ := r.classify(name)
	return via
}

func (r ruleset) classify(name string) (bool, string) {
	if !ruleDomain(name) {
		return false, "本地或非域名"
	}
	for _, suffix := range []string{"localhost", "local", "lan", "arpa", "home", "internal", "invalid", "test", "onion"} {
		if strings.HasSuffix(name, "."+suffix) {
			return false, "保留域名"
		}
	}
	if r.geo != nil && r.geo.sets["private"].Has(name) {
		return false, "private.mrs"
	}
	if via, ok := r.overrides.find(name); ok {
		if r.geo == nil {
			return via, "旧版或自定义规则"
		}
		return via, "自定义规则"
	}
	if r.geo == nil {
		return false, "未匹配"
	}
	if r.directGames && r.geo.sets["games"].Has(name) {
		return false, r.geo.info.Sources["games"]
	}
	if r.mode != "global" {
		if r.geo.sets["cn"].Has(name) {
			return false, "cn.mrs"
		}
		if r.mode == "outside" && compatibilityDirect.hasSuffix(name) {
			return false, "旧版直连补充"
		}
	}
	if id, key := r.communityGroup(name); id != "" {
		if id == "telegram" {
			return true, "Telegram 专组"
		}
		return true, r.geo.info.Sources[key]
	}
	switch r.mode {
	case "global":
		return true, "全域名代理"
	case "outside":
		return true, "国内库未命中"
	default:
		if r.builtin {
			if r.geo.sets["proxy"].Has(name) {
				return true, "proxy.mrs"
			}
			if legacyProxy.hasSuffix(name) {
				return true, "旧版代理补充"
			}
		}
		return false, "未匹配"
	}
}

// Only explicit application selections add routes. Group order resolves
// overlaps such as Steam in both games and entertainment.
func (r ruleset) communityGroup(name string) (string, string) {
	if len(r.groups) == 0 || r.geo == nil {
		return "", ""
	}
	if _, ok := r.groups["telegram"]; ok && telegramNames.hasSuffix(name) {
		return "telegram", ""
	}
	for _, group := range groupSets {
		if _, ok := r.groups[group.id]; !ok {
			continue
		}
		if group.id == "media" && r.geo.sets["games"].Has(name) {
			continue
		}
		for _, key := range group.keys {
			if r.geo.sets[key].Has(name) {
				return group.id, key
			}
		}
	}
	return "", ""
}

// Only unpinned mappings participate in the eviction queue. Preserve at
// least four response TTLs before evicting even under pressure.
const poolTarget = 4096
const poolLimit = poolTarget + 1024 // spare capacity for bursts inside the grace period
const fakeTTL = 15
const mappingGrace = 4 * fakeTTL * time.Second

type binding struct {
	name string
	ip   [4]byte
	at   time.Time
	pins int
	idle *list.Element
}
type pool struct {
	sync.Mutex
	byName map[string]*binding
	byIP   map[[4]byte]*binding
	next   uint16
	idle   list.List
	full   int64
}

func (p *pool) assign(name string) ([4]byte, bool) {
	p.Lock()
	defer p.Unlock()
	if p.byIP == nil {
		p.byIP = map[[4]byte]*binding{}
		p.byName = map[string]*binding{}
		var seed [2]byte
		rand.Read(seed[:])
		p.next = binary.BigEndian.Uint16(seed[:])
	}
	now := time.Now()
	if b := p.byName[name]; b != nil {
		b.at = now
		if b.idle != nil {
			p.idle.MoveToBack(b.idle)
		}
		return b.ip, true
	}
	// Trim at most eight entries per allocation after a burst.
	for i := 0; i < 8 && len(p.byName) >= poolTarget; i++ {
		head := p.idle.Front()
		if head == nil || now.Sub(head.Value.(*binding).at) < mappingGrace {
			if len(p.byName) >= poolLimit {
				p.full++
				return [4]byte{}, false
			}
			break
		}
		old := p.idle.Remove(head).(*binding)
		delete(p.byName, old.name)
		delete(p.byIP, old.ip)
	}
	for {
		p.next++
		ip := [4]byte{198, 18, byte(p.next >> 8), byte(p.next)}
		if ip[3] == 0 || ip[3] == 255 || p.byIP[ip] != nil {
			continue
		}
		b := &binding{name: name, ip: ip, at: now}
		b.idle = p.idle.PushBack(b)
		p.byIP[ip] = b
		p.byName[name] = b
		return ip, true
	}
}
func (p *pool) pin(ip [4]byte) *binding {
	p.Lock()
	defer p.Unlock()
	b := p.byIP[ip]
	if b != nil {
		if b.idle != nil {
			p.idle.Remove(b.idle)
			b.idle = nil
		}
		b.at = time.Now()
		b.pins++
	}
	return b
}
func (p *pool) unpin(b *binding) {
	p.Lock()
	defer p.Unlock()
	b.pins--
	if b.pins == 0 {
		b.at = time.Now()
		b.idle = p.idle.PushBack(b)
	}
}

// ExchangeContext opens an independent connection per query. Only the
// immutable transport configuration is shared between goroutines.
var upstreamClients = [...]dns.Client{
	{Net: "udp", UDPSize: 4096, Timeout: 800 * time.Millisecond},
	{Net: "tcp", UDPSize: 4096, Timeout: 1350 * time.Millisecond},
}

func (a *app) answer(q *dns.Msg) *dns.Msg {
	res := new(dns.Msg).SetReply(q)
	res.RecursionAvailable = true
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
		res.Rcode = dns.RcodeFormatError
		return res
	}
	z := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(z.Name, "."))
	if name == "localhost" && z.Qtype == dns.TypeA {
		res.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: z.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.IPv4(127, 0, 0, 1)}}
		return res
	}
	st := a.current.Load()
	if st != nil && st.proxy != nil && z.Qclass == dns.ClassINET && st.routes.match(name) {
		switch z.Qtype {
		case dns.TypeA:
			ip, ok := a.pool.assign(name)
			if !ok {
				res.Rcode = dns.RcodeServerFailure
				return res
			}
			res.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: z.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: fakeTTL}, A: net.IP(ip[:])}}
			a.hits.Add(1)
			return res
		case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
			return res
		}
	}
	a.bypass.Add(1)
	// ZTEPlus gives the plugin 1500 ms including both transports.
	ctx, cancel := context.WithTimeout(context.Background(), 1350*time.Millisecond)
	defer cancel()
	for i := range upstreamClients {
		if i == 1 {
			a.dnsRetried.Add(1)
		}
		r, _, err := upstreamClients[i].ExchangeContext(ctx, q, a.upstream)
		if err != nil || r.Truncated || r.Rcode == dns.RcodeServerFailure {
			continue
		}
		return r
	}
	a.dnsFailed.Add(1)
	res.Rcode = dns.RcodeServerFailure
	return res
}
func (a *app) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	select {
	case a.lookups <- struct{}{}:
		defer func() { <-a.lookups }()
	default:
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeServerFailure))
		return
	}
	r := a.answer(q)
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		r.Truncate(4096)
	}
	_ = w.WriteMsg(r)
}

var relayBuffers = sync.Pool{New: func() any { return new([8192]byte) }}

func copyRelay(dst measuredWriter, src io.Reader) {
	buf := relayBuffers.Get().(*[8192]byte)
	defer relayBuffers.Put(buf)
	_, _ = io.CopyBuffer(dst, struct{ io.Reader }{src}, buf[:])
}

func (a *app) relay(c net.Conn, dest netip.AddrPort) {
	defer c.Close()
	if !dest.Addr().Is4() || dest.Port() == 0 {
		return
	}
	if telegramIP(dest.Addr()) {
		a.relayTelegram(c, dest, a.dial.DialContext)
		return
	}
	b := a.pool.pin(dest.Addr().As4())
	if b == nil {
		return
	}
	defer a.pool.unpin(b)
	name := b.name
	s := a.acquire()
	if s != nil {
		defer a.release(s)
	}
	if s == nil || s.proxy == nil || name == "" || !s.routes.match(name) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	remote, node, via, direct, releaseExit, err := a.connectManaged(ctx, s, client, name, dest.Port())
	if err != nil {
		a.failed.Add(1)
		return
	}
	defer releaseExit()
	defer remote.Close()
	a.pipe(c, c, remote, name, dest.Port(), node, via, direct)
}
func (a *app) pipe(c net.Conn, reader io.Reader, remote net.Conn, name string, port uint16, node, via string, direct bool) {
	id := a.opened.Add(1)
	f := a.meter.start(id, c.RemoteAddr(), name, port, node, via, func() { _ = c.Close(); _ = remote.Close() })
	up, down := &a.meter.up, &a.meter.down
	if direct {
		up, down = nil, nil
	}
	defer a.meter.finish(id)
	a.active.Add(1)
	defer a.active.Add(-1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyRelay(measuredWriter{remote, &f.up, up}, reader)
		// Outbound adapters may wrap the TCP connection. Forward FIN
		// through the wrapper while leaving the response side readable.
		_ = network.CloseWrite(remote)
		_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	copyRelay(measuredWriter{c, &f.down, down}, remote)
	_ = c.Close()
	_ = remote.Close()
	<-done
}
func (a *app) listen(l net.Listener) error {
	for {
		c, e := l.Accept()
		if e != nil {
			return e
		}
		select {
		case a.slots <- struct{}{}:
			go func() {
				defer func() {
					<-a.slots
					if recover() != nil {
						a.failed.Add(1)
					}
					c.Close()
				}()
				dst, err := original(c.(*net.TCPConn))
				if err == nil {
					a.relay(c, dst)
				}
			}()
		default:
			a.refused.Add(1)
			c.Close()
			a.failed.Add(1)
		}
	}
}
