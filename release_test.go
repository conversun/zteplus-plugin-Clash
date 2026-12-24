package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

const qlinks = "hy2://demo@node.example.org:443?sni=example.org#one\ntuic://00000000-0000-4000-8000-000000000001:demo@node.example.org:8443?alpn=h3#two"

func TestShareAndBase64(t *testing.T) {
	const links = qlinks + "\ntrojan://demo@[2606:4700:4700::1111]:443#three\nbad://ignored"
	for _, raw := range []string{links, base64.StdEncoding.EncodeToString([]byte(links)), base64.RawURLEncoding.EncodeToString([]byte(links))} {
		cat, err := parseCatalog([]byte(raw))
		if err != nil || len(cat.Items) != 3 || cat.Skipped != 1 {
			t.Fatal(err, len(cat.Items), cat.Skipped, cat.Notes)
		}
		if labels(cat)[2].Family != "IPv6" {
			t.Fatal("lost address")
		}
		for _, n := range cat.Items {
			p, err := makeProxy(n, fixture(t).dial)
			if err != nil {
				t.Fatal(n["type"], err)
			}
			if q, ok := p.(*quicNode); ok {
				peer, err := q.client(netip.MustParseAddr("2606:4700:4700::1111"))
				if err != nil {
					t.Fatal(n["type"], err)
				}
				q.releasePeer(peer, false)
				if _, err := q.client(netip.MustParseAddr("127.0.0.1")); err == nil {
					t.Fatal("loopback accepted")
				}
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := parseCatalog([]byte("trojan://demo@node.example.org:443")); err != nil {
		t.Fatal("unnamed single node", err)
	}
}
func TestLargeSourceAndWarnings(t *testing.T) {
	raw := sample + "rules:\n" + strings.Repeat(" - DOMAIN,test.example.org,DIRECT\n", 45000)
	c, e := parseCatalog([]byte(raw))
	if e != nil || len(c.Items) != 1 || c.Notes["已忽略跳过证书校验的请求"] != 1 || c.Notes["不支持的协议"] != 1 {
		t.Fatal(e, c.Notes)
	}
	if _, e := parseCatalog([]byte(raw + sample)); e == nil {
		t.Fatal("ambiguous source")
	}
	for _, addr := range []string{"::1", "fd00::1", "fe80::1", "2001:db8::1", "64:ff9b::7f00:1", "::ffff:192.168.0.1", "2002:7f00:1::"} {
		if _, err := parseCatalog([]byte(fmt.Sprintf("proxies: [{name: x, type: socks5, server: '%s', port: 80}]", addr))); err == nil {
			t.Fatal(addr)
		}
	}
	for _, line := range []string{"hy2://demo@node.example.org:443?obfs=invalid#bad", "tuic://bad:demo@node.example.org:443#bad"} {
		if _, e := parseCatalog([]byte(line)); e == nil {
			t.Fatal("bad options accepted")
		}
	}
}

func TestFamilyBoundaries(t *testing.T) {
	ctx := context.Background()
	d := serverDialer{family: "6"}
	host := "2606:4700:4700::1111"
	for _, tc := range []struct {
		name, family string
		ok           bool
	}{{host, "", true}, {host, "4", false}, {"1.1.1.1", "", false}, {"1.1.1.1", "4", true}, {"::ffff:127.0.0.1", "4", false}} {
		if _, e := d.addresses(ctx, tc.name, tc.family); (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
	}
	if _, e := d.ListenPacket(ctx, "udp", "", netip.MustParseAddrPort("[::1]:443")); e == nil {
		t.Fatal("private QUIC destination")
	}
	ips := []netip.Addr{netip.MustParseAddr(host), netip.MustParseAddr("1.1.1.1")}
	started := make(chan struct{})
	closed := make(chan struct{})
	left, right := net.Pipe()
	defer right.Close()
	c, e := raceDial(ctx, ips, func(ctx context.Context, ip netip.Addr) (net.Conn, error) {
		if ip.Is6() {
			close(started)
			<-ctx.Done()
			close(closed)
			return nil, ctx.Err()
		}
		<-started
		return left, nil
	})
	if e != nil || c != left {
		t.Fatal("fallback", e)
	}
	c.Close()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("first attempt not canceled")
	}
}
func TestDownloadOptionsAndRestore(t *testing.T) {
	a := running(t)
	src := a.saved.source
	src.URL = "https://offline.example.org/sub"
	src.Options = downloadOptions{Via: true, Redirect: "cdn.example.org:8443", Family: "prefer6"}
	if e := a.commitSource(src, ""); e != nil {
		t.Fatal(e)
	}
	b := newApp(a.upstream, a.file)
	b.load()
	if b.saved.Options != src.Options || !b.saved.Policy.Enabled {
		t.Fatal("restore")
	}
	calls := 0
	cb := func(_ context.Context, _ string, d serverDialer, _ *usage) ([]byte, error) {
		calls++
		if d.via != b.current.Load().proxy || d.redirect != src.Options.Redirect || d.family != "prefer6" {
			t.Fatal("wrong subscription route")
		}
		return nil, nil
	}
	if _, e := b.download(context.Background(), src, nil, cb); e != nil {
		t.Fatal(e)
	}
	api(t, b, "/pause", request{}, 200)
	if _, e := b.download(context.Background(), src, nil, cb); e == nil || calls != 1 {
		t.Fatal("silently changed to direct")
	}
	for _, bad := range []string{"https://cdn.example.org", "user@cdn.example.org", "*.example.org", "example.org/path", "example.org:0", "127.0.0.1"} {
		if (downloadOptions{Redirect: bad}).validate() == nil {
			t.Fatal("invalid host", bad)
		}
	}
	data, _ := json.Marshal(api(t, b, "/status", nil, 200))
	if strings.Contains(string(data), "offline.example.org") {
		t.Fatal("exposed source URL")
	}
}
func TestModesAndDevices(t *testing.T) {
	for _, tc := range []struct {
		mode, domain string
		want         bool
	}{
		{"", "public.example.org", false}, {"global", "public.example.org", true}, {"global", "local", false}, {"global", "router.lan", false},
		{"outside", "www.baidu.com", false}, {"outside", "portal.gov.cn", false}, {"outside", "example.org", true},
		{"global", "private.example.org", false}, {"outside", "exact.qq.com", true}, {"outside", "sub.exact.qq.com", false},
	} {
		m, e := compile(policy{Mode: tc.mode, More: "=exact.qq.com", Except: "private.example.org"}, plan{})
		if e != nil || m.rules.match(tc.domain) != tc.want {
			t.Fatal(tc, e)
		}
	}
	a := running(t)
	const mac = "02:00:00:00:00:02"
	a.neighbors.entries = parseNeighbors(strings.NewReader("192.168.50.9 0x1 0x2 "+mac+" * br0\n192.168.50.10 0x1 0x0 "+mac+" * br0\n192.168.50.11 0x1 0x2 "+mac+" * wan0\n"), "br0")
	a.neighbors.expires = time.Now().Add(time.Minute)
	if len(a.neighbors.entries) != 1 {
		t.Fatal("bad ARP entries")
	}
	p := plan{Minutes: 5, Devices: map[string]pick{"192.168.50.9": a.saved.primary(), mac: {}}}
	api(t, a, "/plan", request{Plan: &p}, 200)
	result := api(t, a, "/check", request{Policy: policy{Mode: "global"}, Domain: "test.example.org", Client: "192.168.50.9"}, 200)
	if result["Proxy"] != false || result["Via"] != "设备规则" {
		t.Fatal(result)
	}
	p.Minutes = 2
	api(t, a, "/plan", request{Plan: &p}, 400)
}

func TestResourceTiers(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(-1))
	for _, tc := range []struct {
		kib      int
		profile  string
		capacity int
		limit    int64
	}{
		{-1, "保守", 64, 19}, {0, "保守", 64, 19},
		{256 * 1024, "轻量", 64, 19}, {360*1024 - 1, "轻量", 64, 19},
		{360 * 1024, "标准", 160, 28}, {412 * 1024, "标准", 160, 28},
		{768*1024 - 1, "标准", 160, 28}, {768 * 1024, "增强", 160, 28},
		{1024 * 1024, "增强", 160, 28},
	} {
		var a app
		a.applyResources(tc.kib)
		if limit := debug.SetMemoryLimit(-1); a.profile != tc.profile || cap(a.slots) != tc.capacity || limit != tc.limit<<20 {
			t.Fatalf("MemTotal %d KiB: got %s, slots=%d, limit=%d", tc.kib, a.profile, cap(a.slots), limit)
		}
	}
}

func TestRepeatedPolicySwitchWithReaders(t *testing.T) {
	a := running(t)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 500; j++ {
				c := a.acquire()
				if c != nil {
					c.routes.match("test.example.org")
					a.release(c)
				}
				ip, ok := a.pool.assign(fmt.Sprintf("t%d.example.org", j))
				if ok {
					if b := a.pool.pin(ip); b != nil {
						a.pool.unpin(b)
					}
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		p := a.saved.Policy
		if i%2 == 0 {
			p.Mode = "global"
		} else {
			p.Mode = ""
		}
		api(t, a, "/save", request{Policy: p}, 200)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if len(a.draining) != 0 {
		t.Fatal("undrained adapters")
	}
}

func TestRedirectPolicy(t *testing.T) {
	check := redirectPolicy("origin.example.org", "cdn.example.org:8443")
	for _, tc := range []struct {
		u    string
		hops int
		ok   bool
	}{
		{"https://origin.example.org/file", 1, true}, {"https://cdn.example.org:8443/next", 2, true},
		{"https://cdn.example.org/next", 2, false}, {"https://unrelated.example.org/sub", 1, false},
		{"http://origin.example.org/sub", 1, false}, {"https://origin.example.org/last", 4, false},
	} {
		r, err := http.NewRequest("GET", tc.u, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Referer", "https://origin.example.org/private")
		e := check(r, make([]*http.Request, tc.hops))
		if (e == nil) != tc.ok || (tc.ok && r.Header.Get("Referer") != "") {
			t.Fatal(tc, e)
		}
	}
}

func TestPacketCleanup(t *testing.T) {
	var set packetSet
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := set.track(sock)
	if err != nil {
		t.Fatal(err)
	}
	set.close()
	if len(set.live) != 0 {
		t.Fatal("socket retained")
	}
	if _, err := sock.WriteTo([]byte("test"), sock.LocalAddr()); err == nil {
		t.Fatal("socket open after retirement")
	}
	p.Close()
}

func TestLegacy031Roundtrip(t *testing.T) {
	a := fixture(t)
	raw := []byte(`{"ID":"old","Title":"test","URL":"https://example.org/sub","Interval":12,"Policy":{"Builtin":true,"Enabled":true,"Choice":"legacy"},"Favorites":[{"Source":"old","Name":"legacy"}],"Catalog":{"Items":[{"type":"socks5","name":"legacy","server":"node.example.org","port":1080}]}}`)
	if err := os.WriteFile(a.file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	a.load()
	if !a.saved.Policy.Enabled || a.saved.Policy.Mode != "" || a.saved.Policy.Choice != "legacy" {
		t.Fatal("legacy selection")
	}
	if after, _ := os.ReadFile(a.file); !bytes.Equal(raw, after) {
		t.Fatal("load rewrote configuration")
	}
	api(t, a, "/pause", request{}, 200)
	a.load()
	if a.saved.Policy.Enabled || len(a.saved.Favorites) != 1 || a.saved.Interval != 12 {
		t.Fatal("legacy settings lost")
	}
}

func TestConstrainedResourceCycles(t *testing.T) {
	// Synthetic workload only. Heap accounting excludes the executable and OS buffers.
	limit := debug.SetMemoryLimit(19 << 20)
	defer debug.SetMemoryLimit(limit)
	oldGC := debug.SetGCPercent(60)
	defer debug.SetGCPercent(oldGC)
	a := fixture(t)
	var text strings.Builder
	text.WriteString("proxies:\n")
	for i := 0; i < 512; i++ {
		fmt.Fprintf(&text, " - {name: n%d, type: socks5, server: node.example.org, port: 1080}\n", i)
	}
	text.WriteString("rules:\n")
	text.WriteString(strings.Repeat(" - DOMAIN,demo.example.org,DIRECT\n", 48000))
	raw := []byte(text.String())
	for i := 0; i < poolLimit; i++ {
		a.pool.assign(fmt.Sprintf("demo-%d.example.org", i))
	}
	buffers := make([]byte, 160*2*8192)
	for i := 0; i < len(buffers); i += 4096 {
		buffers[i] = 1
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var maxHeap uint64
	for i := 0; i < 12; i++ {
		cat, e := parseCatalog(raw)
		if e != nil || len(cat.Items) != 512 {
			t.Fatal(e)
		}
		if e = a.apply(settings{source: source{ID: "one", Title: "test", Catalog: cat}, Policy: policy{Mode: []string{"community", "outside"}[i%2], Builtin: true, Enabled: true, Choice: "n0"}}, false); e != nil {
			t.Fatal(e)
		}
		if !a.current.Load().routes.match("github.com") || a.current.Load().routes.match("video.douyinvod.com") {
			t.Fatal("unexpected route after reload", i)
		}
		runtime.ReadMemStats(&after)
		maxHeap = max(maxHeap, after.HeapAlloc)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("12 reloads, input=%d, sampled_heap_max=%d, post_gc_heap=%d, gc_cycles=%d", len(raw), maxHeap, after.HeapAlloc, after.NumGC-before.NumGC)
	runtime.KeepAlive(buffers)
	runtime.KeepAlive(raw)
	a.current.Load().close()
}

func TestUnnamedLinksSurviveReordering(t *testing.T) {
	const a = "trojan://demo@one.example.org:443"
	const b = "trojan://demo@two.example.org:443"
	one, err := parseCatalog([]byte("# summary\n" + a + "\n" + b))
	if err != nil || len(one.Items) != 2 {
		t.Fatal(err)
	}
	two, err := parseCatalog([]byte(b + "\n" + a + "\n" + a + "\n" + b + "#-01"))
	if err != nil || len(two.Items) != 3 || two.Skipped != 1 {
		t.Fatal(err, two.Notes)
	}
	if one.Items[0]["name"] != two.Items[1]["name"] || one.Items[1]["name"] != two.Items[0]["name"] || two.Items[2]["name"] != "-01" {
		t.Fatal("selection drift")
	}
}

func TestSharedDomainDefaults(t *testing.T) {
	r, e := rules(true, "", "google.com googleapis.com go.dev")
	if e != nil || len(r.overrides) != 147 || !r.match("pkg.go.dev") || r.match("gemini.google.com") || r.match("youtubei.googleapis.com") || r.match("store.steampowered.com") || !r.match("www.wikipedia.org") || !r.match("www.github.com") {
		t.Fatal("unexpected change to default policy", e, len(r.overrides))
	}
}
