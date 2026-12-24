package main

import (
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

	"github.com/miekg/dns"
)

const preset = `google.com googleapis.com googleusercontent.com gstatic.com ggpht.com googlevideo.com googlesyndication.com google.co.jp google.com.hk google.dev googleblog.com googleadservices.com gmail.com goo.gl g.co youtube.com youtube-nocookie.com youtu.be ytimg.com yt.be withgoogle.com android.com android.dev blogspot.com blogger.com firebaseio.com firebaseapp.com web.app gemini.google
github.com github.io githubassets.com githubusercontent.com githubcopilot.com ghcr.io github.dev gitlab.com huggingface.co hf.co huggingfaceusercontent.com docker.io docker.com dockerstatic.com registry.k8s.io pkg.go.dev golang.org go.dev stackoverflow.com stackexchange.com npmjs.com jsdelivr.net
openai.com chatgpt.com oaistatic.com oaiusercontent.com openai.org anthropic.com claude.ai claude.com claudeusercontent.com perplexity.ai poe.com cursor.com cursor.sh x.ai grok.com
x.com twitter.com t.co twimg.com facebook.com fbcdn.net fb.com instagram.com cdninstagram.com threads.net threads.com whatsapp.net whatsapp.com messenger.com discord.com discord.gg discordapp.com discordapp.net reddit.com redd.it redditmedia.com redditstatic.com twitch.tv ttvnw.net tumblr.com pinterest.com pinimg.com pixiv.net pximg.net telegram.org t.me telegra.ph telegram.me telesco.pe signal.org medium.com substack.com quora.com
wikipedia.org wikimedia.org wiktionary.org wikidata.org archive.org vimeo.com vimeocdn.com bbc.com bbc.co.uk nyt.com nytimes.com bloomberg.com reuters.com wsj.com cnn.com dw.com voanews.com
netflix.com netflix.net nflxso.net nflxvideo.net nflximg.net nflxext.com nflximg.com disneyplus.com disney-plus.net dssott.com bamgrid.com spotify.com scdn.co spotifycdn.com soundcloud.com sndcdn.com dropbox.com dropboxusercontent.com proton.me protonmail.com duckduckgo.com notion.so notion.site vercel.app vercel.com pages.dev`

func hostname(s string) bool {
	if len(s) < 1 || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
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

type ruleset map[string]bool

func rules(builtin bool, more, except string) (ruleset, error) {
	rules := ruleset{}
	add := func(input string, do bool) error {
		if len(input) > 16384 {
			return errors.New("自定义规则超过 16 KiB")
		}
		for _, name := range strings.Fields(strings.NewReplacer(",", " ", "，", " ").Replace(input)) {
			name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(name), "*."), ".")
			if !hostname(name) || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
				return errors.New("请填域名后缀，空格或换行分隔，不要带网址、路径或 IP")
			}
			rules[name] = do
		}
		return nil
	}
	if builtin {
		if err := add(preset, true); err != nil {
			return nil, err
		}
	}
	if err := add(more, true); err != nil {
		return nil, err
	}
	if err := add(except, false); err != nil {
		return nil, err
	}
	return rules, nil
}
func (r ruleset) match(name string) bool {
	if !hostname(name) || net.ParseIP(name) != nil {
		return false
	}
	for _, suffix := range []string{"localhost", "local", "lan", "arpa", "home", "internal", "invalid", "test", "onion"} {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return false
		}
	}
	for name != "" {
		if via, ok := r[name]; ok {
			return via
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

// Entries are not recycled while clients might still cache a synthesized answer.
type binding struct {
	name string
	ip   [4]byte
	at   time.Time
}
type pool struct {
	sync.Mutex
	byName map[string]*binding
	byIP   map[[4]byte]*binding
	next   uint16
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
		return b.ip, true
	}
	if len(p.byName) >= 4096 {
		for k, v := range p.byName {
			if now.Sub(v.at) > 10*time.Minute {
				delete(p.byName, k)
				delete(p.byIP, v.ip)
			}
		}
		if len(p.byName) >= 4096 {
			return [4]byte{}, false
		}
	}
	for {
		p.next++
		ip := [4]byte{198, 18, byte(p.next >> 8), byte(p.next)}
		if ip[3] == 0 || ip[3] == 255 || p.byIP[ip] != nil {
			continue
		}
		b := &binding{name, ip, now}
		p.byIP[ip] = b
		p.byName[name] = b
		return ip, true
	}
}
func (p *pool) lookup(ip [4]byte) string {
	p.Lock()
	defer p.Unlock()
	if b := p.byIP[ip]; b != nil {
		return b.name
	}
	return ""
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
			res.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: z.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 15}, A: net.IP(ip[:])}}
			a.hits.Add(1)
			return res
		case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
			return res
		}
	}
	a.bypass.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 1300*time.Millisecond)
	defer cancel()
	for _, network := range []string{"udp", "tcp"} {
		r, _, err := (&dns.Client{Net: network, UDPSize: 4096}).ExchangeContext(ctx, q, a.upstream)
		if err != nil {
			break
		}
		if r.Truncated {
			continue
		}
		return r
	}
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
func (a *app) relay(c net.Conn, dest netip.AddrPort) {
	defer c.Close()
	if !dest.Addr().Is4() || dest.Port() == 0 {
		return
	}
	name := a.pool.lookup(dest.Addr().As4())
	s := a.current.Load()
	if s == nil || s.proxy == nil || name == "" || !s.routes.match(name) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	remote, node, via, direct, err := a.connect(ctx, s, client, name, dest.Port())
	if err != nil {
		a.failed.Add(1)
		return
	}
	defer remote.Close()
	id := a.opened.Add(1)
	f := a.meter.start(id, c.RemoteAddr(), name, dest.Port(), node, via, func() { _ = c.Close(); _ = remote.Close() })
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
		_, _ = io.CopyBuffer(measuredWriter{remote, &f.up, up}, struct{ io.Reader }{c}, make([]byte, 8192))
		if h, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = h.CloseWrite()
		}
		_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	_, _ = io.CopyBuffer(measuredWriter{c, &f.down, down}, struct{ io.Reader }{remote}, make([]byte, 8192))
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
			c.Close()
			a.failed.Add(1)
		}
	}
}
