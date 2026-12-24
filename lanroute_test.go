package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"github.com/miekg/dns"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = "proxies:\n - {name: test-one, type: socks5, server: node.example.org, port: 8081, password: do-not-leak, skip-cert-verify: true}\n - {name: nope, type: madeup, server: remote.example.com, port: 443}\n"

func fixture(t *testing.T) *app {
	return newApp("127.0.0.1:53", filepath.Join(t.TempDir(), "routes.json"))
}
func api(t *testing.T, a *app, path string, req any, expected int) map[string]any {
	t.Helper()
	input, _ := json.Marshal(req)
	method := "POST"
	if req == nil {
		method = "GET"
	}
	r := httptest.NewRequest(method, "http://"+webAddr+path, bytes.NewReader(input))
	r.Header.Set("X-LanRoute", "1")
	r.Header.Set("Origin", "http://"+webAddr)
	w := httptest.NewRecorder()
	a.web(w, r)
	if w.Code != expected || strings.Contains(w.Body.String(), "do-not-leak") {
		t.Fatalf("%s unexpected result %d", path, w.Code)
	}
	var out map[string]any
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("bad response")
	}
	return out
}
func TestPreviewSaveRestartPause(t *testing.T) {
	a := fixture(t)
	raw := api(t, a, "/preview", request{YAML: sample}, 200)
	if raw["Skipped"] != float64(1) || len(raw["Nodes"].([]any)) != 1 || a.current.Load() != nil {
		t.Fatal("preview")
	}
	if _, e := os.Stat(a.file); !os.IsNotExist(e) {
		t.Fatal("preview persisted")
	}
	if _, ok := a.draft.Catalog.Items[0]["skip-cert-verify"]; ok {
		t.Fatal("unsafe override")
	}
	p := policy{Enabled: true, Builtin: true, Choice: "test-one", More: "example.com", Except: "static.example.com"}
	api(t, a, "/save", request{Ticket: "stale", Policy: p}, 400)
	api(t, a, "/save", request{Ticket: raw["Ticket"].(string), Policy: p}, 200)
	api(t, a, "/status", nil, 200)
	api(t, a, "/preview", request{YAML: "broken: ["}, 400)
	b := newApp(a.upstream, a.file)
	b.load()
	if !b.saved.Policy.Enabled || b.current.Load().proxy == nil {
		t.Fatal("not restored")
	}
	for host, hit := range map[string]bool{"www.example.com": true, "static.example.com": false, "notexample.com": false, "www.youtube.com": true, "router.lan": false, "example.com.cn": false} {
		if b.current.Load().routes.match(host) != hit {
			t.Fatal(host)
		}
	}
	api(t, b, "/pause", request{}, 200)
	if b.current.Load().proxy != nil || b.saved.Policy.Enabled {
		t.Fatal("pause")
	}
	if len(b.saved.Catalog.Items) != 1 {
		t.Fatal("catalog lost")
	}
}
func TestSubscriptionGuard(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "192.168.50.1", "10.0.0.1", "198.18.1.8", "169.254.169.254", "::1", "::ffff:192.168.4.1", "100.64.0.5", "224.0.0.5", "0.0.0.0"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	if !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public IP rejected")
	}
	a := fixture(t)
	for _, addr := range []string{"file:///etc/passwd", "http://example.org", "https://127.0.0.1/secret", "https://user:pw@example.org"} {
		api(t, a, "/preview", request{URL: addr}, 400)
	}
	r := httptest.NewRequest("POST", "http://"+webAddr+"/pause", nil)
	w := httptest.NewRecorder()
	a.web(w, r)
	if w.Code == 200 {
		t.Fatal("no origin accepted")
	}
	if _, e := parseCatalog(make([]byte, maxSource+1)); e == nil {
		t.Fatal("oversized")
	}
}
func TestNodeTypes(t *testing.T) {
	doc := `proxies:
 - {name: ss, type: ss, server: node.example.com, port: 443, cipher: aes-128-gcm, password: test}
 - {name: http, type: http, server: node.example.com, port: 8443, tls: true}
 - {name: trojan, type: trojan, server: node.example.com, port: 443, password: test}
 - {name: vmess, type: vmess, server: node.example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000101, network: ws, ws-opts: {path: /sample}}
 - {name: vless, type: vless, server: node.example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000101, tls: true}
 - {name: socks, type: socks5, server: node.example.com, port: 1080}
 - {name: anytls, type: anytls, server: node.example.com, port: 443, password: test}`
	cat, err := parseCatalog([]byte(doc))
	if err != nil || len(cat.Items) != 7 {
		t.Fatal("catalog", err)
	}
	for _, n := range cat.Items {
		p, e := makeProxy(n, fixture(t).dial)
		if e != nil {
			t.Errorf("%s: %v", n["type"], e)
		} else {
			p.Close()
		}
	}
}

type simulated struct {
	serverDialer
	conn net.Conn
}

func (d simulated) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.conn, nil
}
func relayTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	l, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	out, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.Close() })
	in, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	return out, in
}

func TestDNSAndTransparentStream(t *testing.T) {
	a := fixture(t)
	cat, _ := parseCatalog([]byte("proxies: [{name: demo,type: socks5,server: node.example.com,port: 1080}]"))
	client, server := relayTCPPair(t)
	defer server.Close()
	p, e := makeProxy(cat.Items[0], simulated{conn: client})
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	routes, _ := rules(true, "example.com", "")
	a.current.Store(&live{proxy: p, routes: routes})
	query := func(typ uint16) *dns.Msg { return a.answer(new(dns.Msg).SetQuestion("www.EXAMPLE.com.", typ)) }
	for _, typ := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		if len(query(typ).Answer) > 0 {
			t.Fatal(typ)
		}
	}
	addr := query(dns.TypeA).Answer[0].(*dns.A)
	if addr.Hdr.Ttl != 15 || !addr.A.Equal(query(dns.TypeA).Answer[0].(*dns.A).A) {
		t.Fatal("address mapping")
	}
	ip, _ := netip.AddrFromSlice(addr.A)
	if !netip.MustParsePrefix("198.18.0.0/16").Contains(ip) {
		t.Fatal(ip)
	}
	device, local := relayTCPPair(t)
	defer device.Close()
	_ = server.SetDeadline(time.Now().Add(4 * time.Second))
	_ = device.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan struct{})
	go func() { a.relay(local, netip.AddrPortFrom(ip, 443)); close(done) }()
	read := func(c net.Conn, n int) []byte {
		b := make([]byte, n)
		if _, e := io.ReadFull(c, b); e != nil {
			t.Fatal(e)
		}
		return b
	}
	first := read(server, 2)
	read(server, int(first[1]))
	server.Write([]byte{5, 0})
	hdr := read(server, 5)
	if hdr[3] != 3 || string(read(server, int(hdr[4]))) != "www.example.com" || binary.BigEndian.Uint16(read(server, 2)) != 443 {
		t.Fatal("wrong SOCKS destination")
	}
	server.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	if _, err := device.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := device.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if string(read(server, 7)) != "request" {
		t.Fatal("upload")
	}
	// Some servers wait for FIN before sending any response.
	if n, e := server.Read(make([]byte, 1)); n != 0 || e != io.EOF {
		t.Fatalf("SOCKS endpoint did not receive FIN: n=%d err=%v", n, e)
	}
	if _, err := server.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	if string(read(device, 5)) != "reply" {
		t.Fatal("download")
	}
	server.Close()
	device.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay leak")
	}
	if a.opened.Load() != 1 || a.active.Load() != 0 {
		t.Fatal("counter")
	}
	if a.meter.up.Load() != 7 || a.meter.down.Load() != 5 || len(a.meter.connections) != 0 {
		t.Fatal("transfer totals or active list incorrect")
	}
}
func TestLocalDNSForward(t *testing.T) {
	sock, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s := &dns.Server{PacketConn: sock, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Rcode = dns.RcodeNameError
		w.WriteMsg(r)
	})}
	go s.ActivateAndServe()
	defer s.Shutdown()
	a := newApp(sock.LocalAddr().String(), "")
	r := a.answer(new(dns.Msg).SetQuestion("local.example.org.", dns.TypeA))
	if r.Rcode != dns.RcodeNameError || a.bypass.Load() != 1 {
		t.Fatal("not forwarded")
	}
}
