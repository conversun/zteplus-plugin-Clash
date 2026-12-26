package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

// Keep the desktop client's usual 127.0.0.1:7890 free during the tests.
const testLAN = "127.0.0.2"
const testClient = "127.0.0.1"

func manualFixture(t *testing.T) *app {
	t.Helper()
	a := fixture(t)
	a.lan = testLAN
	t.Cleanup(a.shutdown)
	addList(t, a, "main", sample)
	return a
}

func enableManual(t *testing.T, a *app, rotate bool) string {
	t.Helper()
	res := api(t, a, "/manual", request{Enable: true, Client: testClient, Rotate: rotate}, 200)
	pass, _ := res["Password"].(string)
	if len(pass) != 32 {
		t.Fatal("missing one-time password")
	}
	return pass
}

func manualPeer(t *testing.T, a *app, p *reviewAdapter) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.current.Load().engine
	if e.adapters[e.primary] == nil {
		t.Fatal("missing adapter")
	}
	e.adapters[e.primary].Close()
	e.adapters[e.primary] = p
}

func manualDial(t *testing.T) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(testClient)}, Timeout: 2 * time.Second}
	c, err := d.Dial("tcp4", net.JoinHostPort(testLAN, manualPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func receive(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func socksLogin(t *testing.T, pass string, ok bool) net.Conn {
	t.Helper()
	c := manualDial(t)
	c.Write([]byte{5, 2, 0, 2})
	if !bytes.Equal(receive(t, c, 2), []byte{5, 2}) {
		t.Fatal("method")
	}
	b := append([]byte{1, byte(len(manualUser))}, manualUser...)
	c.Write(append(append(b, byte(len(pass))), pass...))
	if res := receive(t, c, 2); res[0] != 1 || (res[1] == 0) != ok {
		t.Fatal("SOCKS authentication result")
	}
	return c
}

func socksConnect(t *testing.T, pass, addr string, want byte) net.Conn {
	t.Helper()
	c := socksLogin(t, pass, true)
	c.Write(append([]byte{5, 1, 0}, socks5.ParseAddr(addr)...))
	if b := receive(t, c, 10); b[0] != 5 || b[1] != want {
		t.Fatalf("SOCKS response %d, want %d", b[1], want)
	}
	return c
}

func httpManual(t *testing.T, pass, method, addr, extra string, want int) (*http.Response, *bufio.Reader) {
	t.Helper()
	c := manualDial(t)
	auth := base64.StdEncoding.EncodeToString([]byte(manualUser + ":" + pass))
	io.WriteString(c, method+" "+addr+" HTTP/1.1\r\nHost: "+addr+"\r\nProxy-Authorization: Basic "+auth+"\r\n"+extra)
	r := bufio.NewReader(c)
	res, err := http.ReadResponse(r, &http.Request{Method: method})
	if err != nil || res.StatusCode != want {
		t.Fatal("unexpected proxy HTTP response", want, err)
	}
	return res, r
}

func echoPeer() *reviewAdapter {
	p := reviewPeer()
	p.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
		l, r := net.Pipe()
		go func() { defer r.Close(); io.Copy(r, r) }()
		return O.NewConn(l, p), nil
	}
	return p
}

func TestManualTunnels(t *testing.T) {
	a := manualFixture(t)
	pass := enableManual(t, a, false)
	if a.saved.Policy.Enabled || a.current.Load().proxy != nil {
		t.Fatal("transparent routing enabled")
	}
	p := echoPeer()
	dial := p.dial
	got := make(chan string, 8)
	p.dial = func(ctx context.Context, d *C.Metadata) (C.Conn, error) {
		if d.Host == "fail.example.org" {
			return nil, errors.New("failed")
		}
		if d.NetWork != C.TCP || d.DstPort != 443 {
			return nil, errors.New("wrong destination")
		}
		if d.Host != "" {
			got <- d.Host
		} else {
			got <- d.DstIP.String()
		}
		return dial(ctx, d)
	}
	manualPeer(t, a, p)
	for _, host := range []string{"149.154.167.51", "2606:4700:4700::1111", "telegram.org"} {
		c := socksConnect(t, pass, net.JoinHostPort(host, "443"), 0)
		if <-got != host {
			t.Fatal("SOCKS target")
		}
		io.WriteString(c, "ping")
		if string(receive(t, c, 4)) != "ping" {
			t.Fatal("echo")
		}
		c.Close()
	}
	_, r := httpManual(t, pass, "CONNECT", "example.org:443", "\r\nping", 200)
	if <-got != "example.org" || string(receive(t, r, 4)) != "ping" {
		t.Fatal("CONNECT pipelined payload")
	}
	socksConnect(t, pass, "fail.example.org:443", 5)
	httpManual(t, pass, "CONNECT", "fail.example.org:443", "\r\n", 502)
	waitManual(t, func() bool { return a.meter.up.Load() >= 16 && a.meter.down.Load() >= 16 })
}

func TestManualAccess(t *testing.T) {
	lan := netip.MustParseAddr("192.168.5.1")
	addrs := []net.Addr{&net.IPNet{IP: net.ParseIP(lan.String()).To4(), Mask: net.CIDRMask(23, 32)}}
	for _, ip := range []string{"192.168.5.1", "192.168.5.255", "192.168.4.0", "192.168.6.2", "10.0.0.3", "8.8.8.8", "::1"} {
		if sameLAN(lan, netip.MustParseAddr(ip), addrs) {
			t.Fatal(ip)
		}
	}
	if !sameLAN(lan, netip.MustParseAddr("192.168.4.255"), addrs) {
		t.Fatal("non-/24 network")
	}
	a := manualFixture(t)
	api(t, a, "/manual", request{Enable: true, Client: "192.168.5.2"}, 400)
	pass := enableManual(t, a, false)
	p := reviewPeer()
	var calls atomic.Int64
	p.dial = func(context.Context, *C.Metadata) (C.Conn, error) { calls.Add(1); return nil, net.ErrClosed }
	manualPeer(t, a, p)
	c := manualDial(t)
	c.Write([]byte{5, 1, 0})
	if !bytes.Equal(receive(t, c, 2), []byte{5, 255}) {
		t.Fatal("anonymous SOCKS accepted")
	}
	socksLogin(t, strings.Repeat("z", 32), false)
	c = socksLogin(t, pass, true)
	c.Write([]byte{5, 3, 0})
	if receive(t, c, 10)[1] != 7 {
		t.Fatal("UDP command")
	}
	httpManual(t, "wrong", "CONNECT", "example.org:443", "\r\n", 407)
	httpManual(t, pass, "CONNECT", "192.168.5.1:80", "\r\n", 403)
	for _, addr := range []string{"127.0.0.1:80", "198.18.0.2:443", "192.168.5.3:80", "host.lan:80", "[::1]:443", "example.org:0"} {
		socksConnect(t, pass, addr, 2)
	}
	if calls.Load() != 0 {
		t.Fatal("unexpected dial")
	}
	api(t, a, "/manual", request{Enable: true, Client: "127.0.0.3"}, 200)
	expectClosed(t, manualDial(t))
}

func TestManualConnectAuthority(t *testing.T) {
	pass := strings.Repeat("a", 32)
	sum := sha256.Sum256([]byte(pass))
	cfg := manualConfig{Digest: hex.EncodeToString(sum[:])}
	for _, host := range []string{"api.telegram.org", "API.TELEGRAM.ORG:443", "api.telegram.org:443"} {
		raw := "CONNECT api.telegram.org:443 HTTP/1.1\r\nHost: " + host + "\r\nProxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(manualUser+":"+pass)) + "\r\n\r\n"
		r := cfg.httpRequest(bufio.NewReader(strings.NewReader(raw)), io.Discard)
		if r == nil || r.addr != "api.telegram.org:443" || r.destination() == nil {
			t.Fatal(host)
		}
	}
}

// Deliver the status line before failing the upload. With a full close
// the remaining headers can never arrive.
type rejectingUpload struct {
	net.Conn
	reject chan struct{}
	fin    chan struct{}
}

func (r *rejectingUpload) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("POST ")) {
		return r.Conn.Write(p)
	}
	<-r.reject
	return 0, io.ErrClosedPipe
}
func (r *rejectingUpload) CloseWrite() error { close(r.fin); return nil }

func TestManualUploadRejection(t *testing.T) {
	for _, code := range []int{401, 413, 502} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			client, proxy := net.Pipe()
			defer client.Close()
			remote, server := net.Pipe()
			defer server.Close()
			end := time.Now().Add(3 * time.Second)
			client.SetDeadline(end)
			server.SetDeadline(end)
			r := &rejectingUpload{remote, make(chan struct{}), make(chan struct{})}
			req, _ := http.NewRequest("POST", "http://example.org/upload", strings.NewReader(strings.Repeat("x", 50000)))
			done := make(chan struct{})
			grace := time.Second
			if code == 502 {
				grace = 40 * time.Millisecond
			}
			go func() { defer close(done); (&app{}).forwardUpload(proxy, r, req, &flow{}, grace) }()
			if _, e := http.ReadRequest(bufio.NewReader(server)); e != nil {
				t.Fatal(e)
			}
			if code != 502 {
				if _, e := fmt.Fprintf(server, "HTTP/1.1 %d Rejected\r\n", code); e != nil {
					t.Fatal(e)
				}
			}
			close(r.reject)
			select {
			case <-r.fin:
			case <-time.After(time.Second):
				t.Fatal("no half close")
			}
			if code != 502 {
				if _, e := io.WriteString(server, "Content-Length: 4\r\n\r\noops"); e != nil {
					t.Fatal(e)
				}
			}
			resp, e := http.ReadResponse(bufio.NewReader(client), req)
			if e != nil || resp.StatusCode != code {
				t.Fatal(code, resp, e)
			}
			if code != 502 && string(receive(t, resp.Body, 4)) != "oops" {
				t.Fatal("body truncated")
			}
			resp.Body.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("forwarder leaked")
			}
		})
	}
}

func TestManualPlainHTTP(t *testing.T) {
	a := manualFixture(t)
	pass := enableManual(t, a, false)
	p := reviewPeer()
	p.dial = func(_ context.Context, d *C.Metadata) (C.Conn, error) {
		if d.Host != "www.example.org" || d.DstPort != 80 {
			return nil, net.ErrClosed
		}
		l, r := net.Pipe()
		go func() {
			defer r.Close()
			req, e := http.ReadRequest(bufio.NewReader(r))
			if e != nil || !req.Close || req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("X-Hop") != "" || req.Host != "www.example.org" {
				return
			}
			if req.RequestURI == "/early" {
				io.WriteString(r, "HTTP/1.1 413 Rejected\r\nContent-Length: 0\r\n\r\n")
				return
			}
			data, e := io.ReadAll(req.Body)
			if e != nil || string(data) != "send" || req.RequestURI != "/path?q=1" {
				return
			}
			io.WriteString(r, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
			io.Copy(io.Discard, r) // Deliberately wait for the proxy to close first.
		}()
		return O.NewConn(l, p), nil
	}
	manualPeer(t, a, p)
	res, r := httpManual(t, pass, "POST", "http://www.example.org/path?q=1", "Connection: X-Hop\r\nX-Hop: value\r\nContent-Length: 4\r\n\r\nsend", 200)
	if string(receive(t, res.Body, 4)) != "pong" {
		t.Fatal("HTTP payload")
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatal("HTTP session left open", err)
	}
	httpManual(t, pass, "POST", "http://www.example.org/early", "Content-Length: 10000\r\n\r\npart", 413)
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, err := c.Read(b[:])
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatal("expected closed session")
	}
}

func TestManualLifecycle(t *testing.T) {
	a := manualFixture(t)
	pass := enableManual(t, a, false)
	status, _ := json.Marshal(api(t, a, "/status", nil, 200))
	raw, err := os.ReadFile(a.file)
	if err != nil || bytes.Contains(raw, []byte(pass)) || bytes.Contains(status, []byte(pass)) || bytes.Contains(status, []byte(a.saved.Manual.Digest)) {
		t.Fatal("password storage or disclosure")
	}
	api(t, a, "/remove", request{Source: a.saved.ID}, 400)
	manualPeer(t, a, echoPeer())
	c := socksConnect(t, pass, "example.org:443", 0)
	old := pass
	pass = enableManual(t, a, true)
	expectClosed(t, c)
	socksLogin(t, old, false)
	socksLogin(t, pass, true).Close()
	via := source{Options: downloadOptions{Via: true}}
	calls := 0
	cb := func(_ context.Context, _ string, d serverDialer, _ *usage) ([]byte, error) {
		calls++
		if d.via == nil {
			t.Fatal("unexpected direct download")
		}
		return nil, nil
	}
	if _, e := a.download(context.Background(), via, nil, cb); e != nil {
		t.Fatal(e)
	}
	pol := a.saved.Policy
	pol.Enabled = true
	api(t, a, "/save", request{Policy: pol}, 200)
	if a.current.Load().proxy == nil || a.manual == nil {
		t.Fatal("dual mode")
	}
	a.shutdown()
	b := newApp(a.upstream, a.file)
	b.lan = testLAN
	t.Cleanup(b.shutdown)
	b.load()
	if b.manual == nil || !b.saved.Policy.Enabled || !b.saved.Manual.verify(manualUser, pass) {
		t.Fatal("restore")
	}
	pending := socksLogin(t, pass, true)
	// A second instance cannot bind. Keep its transparent settings intact.
	other := newApp(b.upstream, b.file)
	other.lan = testLAN
	other.load()
	if other.manual != nil || other.saved.Manual.Enabled || other.current.Load().proxy == nil || other.warning == "" {
		t.Fatal("bind fallback")
	}
	other.shutdown()
	api(t, b, "/pause", request{}, 200)
	expectClosed(t, pending)
	if b.manual != nil || b.saved.Policy.Enabled || b.saved.Manual.Enabled {
		t.Fatal("pause")
	}
	if _, e := b.download(context.Background(), via, nil, cb); e == nil || calls != 1 {
		t.Fatal("via after pause")
	}
	if res := api(t, b, "/manual", request{Enable: true, Client: testClient}, 200); res["Password"] != nil {
		t.Fatal("unexpected password reissue")
	}
	socksLogin(t, pass, true).Close()
	api(t, b, "/manual", request{}, 200)
	b.file = b.file + "/invalid"
	api(t, b, "/manual", request{Enable: true, Client: testClient}, 400)
	l, err := net.Listen("tcp4", net.JoinHostPort(testLAN, manualPort))
	if err != nil || b.manual != nil {
		t.Fatal("listener survived failed save")
	}
	l.Close()
}

func waitManual(t *testing.T, ready func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for !ready() {
		if time.Now().After(until) {
			t.Fatal("manual state did not converge")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestManualSOCKSOutbound(t *testing.T) {
	a := manualFixture(t)
	a.slots = make(chan struct{}, 1)
	backup := addList(t, a, "backup", strings.Replace(sample, "test-one", "test-two", 1))
	a.monitorProbe = func(_ context.Context, n node) (map[string]int64, error) {
		if n["name"] == "test-one" {
			return nil, net.ErrClosed
		}
		return map[string]int64{"Millis": 9}, nil
	}
	v := pick{backup, "test-two"}
	api(t, a, "/plan", request{Plan: &plan{Auto: "fallback", Backup: v}}, 200)
	pass := enableManual(t, a, false)
	waitManual(t, func() bool { h := a.health(); return h != nil && h.Selected == v })
	client, server := relayTCPPair(t)
	server.SetDeadline(time.Now().Add(3 * time.Second))
	p, err := makeProxy(node{"name": "test-two", "type": "socks5", "server": "node.example.org", "port": 1080}, simulated{conn: client})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	e := a.current.Load().engine
	e.adapters[v].Close()
	e.adapters[v] = p
	a.mu.Unlock()

	c := socksLogin(t, pass, true)
	const dst = "149.154.167.51:443"
	c.Write(append([]byte{5, 1, 0}, socks5.ParseAddr(dst)...))
	methods := receive(t, server, 2)
	receive(t, server, int(methods[1]))
	server.Write([]byte{5, 0})
	header := receive(t, server, 3)
	address, err := socks5.ReadAddr0(server)
	if err != nil || !bytes.Equal(header, []byte{5, 1, 0}) || address.String() != dst {
		t.Fatal("adapter changed IP target")
	}
	server.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	if receive(t, c, 10)[1] != 0 {
		t.Fatal("SOCKS reply")
	}
	expectClosed(t, manualDial(t))
	if a.refused.Load() != 1 {
		t.Fatal("missing capacity refusal")
	}
	io.WriteString(c, "send")
	if string(receive(t, server, 4)) != "send" {
		t.Fatal("upload")
	}
	io.WriteString(server, "pong")
	if string(receive(t, c, 4)) != "pong" {
		t.Fatal("download")
	}
	if !a.meter.disconnect(1) {
		t.Fatal("manual disconnect failed")
	}
	expectClosed(t, c)
	waitManual(t, func() bool { return len(a.slots) == 0 })
	socksLogin(t, pass, true).Close()
}

func TestManualUnexpectedStop(t *testing.T) {
	a := manualFixture(t)
	enableManual(t, a, false)
	a.mu.Lock()
	a.manual.Close()
	a.mu.Unlock()
	waitManual(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.manual == nil && !a.saved.Manual.Enabled && a.warning != "" && a.current.Load().engine == nil
	})
}

func TestManualIndependentExit(t *testing.T) {
	a := manualFixture(t)
	id := addList(t, a, "other", sample)
	fixed := pick{id, "test-one"}
	api(t, a, "/plan", request{Plan: &plan{ManualExit: fixed}}, 200)
	api(t, a, "/remove", request{Source: id}, 400)
	pass := enableManual(t, a, false)
	a.shutdown()
	b := newApp(a.upstream, a.file)
	b.lan = testLAN
	b.load()
	defer b.shutdown()
	if b.manual == nil || b.saved.Plan.ManualExit != fixed || b.saved.Policy.Enabled {
		t.Fatal("manual-only restart")
	}
	check := func(want pick) {
		t.Helper()
		e := b.current.Load().engine
		for k, p := range e.adapters {
			p.Close()
			if k == want {
				e.adapters[k] = echoPeer()
			} else {
				fail := reviewPeer()
				fail.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, net.ErrClosed }
				e.adapters[k] = fail
			}
		}
		called := false
		_, err := b.download(context.Background(), source{Options: downloadOptions{Via: true}}, nil, func(_ context.Context, _ string, d serverDialer, _ *usage) ([]byte, error) {
			called = true
			if d.via != e.adapters[e.primary] {
				t.Error("subscription followed fixed manual exit")
			}
			return nil, nil
		})
		if !called || err != nil {
			t.Fatal("download route")
		}
		c := socksConnect(t, pass, "example.org:443", 0)
		io.WriteString(c, "ping")
		if string(receive(t, c, 4)) != "ping" {
			t.Fatal("wrong manual exit")
		}
		if !b.meter.disconnect(b.opened.Load()) {
			t.Fatal("stream not tracked")
		}
		c.Close()
		waitManual(t, func() bool { return len(b.slots) == 0 })
	}
	check(fixed)
	api(t, b, "/plan", request{Plan: &plan{}}, 200)
	check(b.saved.primary())
	api(t, b, "/remove", request{Source: id}, 200)
}
