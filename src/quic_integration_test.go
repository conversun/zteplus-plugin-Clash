//go:build integration

package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	hy "github.com/metacubex/mihomo/listener/sing_hysteria2"
	tu "github.com/metacubex/mihomo/listener/tuic"
)

// Only loopback. The test tunnel echoes the request instead of opening an
// upstream connection. Production's public-only filter stays in place.
type echoTunnel struct{ C.Tunnel }

func (echoTunnel) HandleTCPConn(c net.Conn, m *C.Metadata) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if m.Host == "echo.example.org" {
		io.CopyN(c, c, 4)
	}
}

type localTransport struct{ serverDialer }

func (l localTransport) ListenPacket(ctx context.Context, network, addr string, remote netip.AddrPort) (net.PacketConn, error) {
	if !remote.Addr().IsLoopback() {
		return nil, errNoPublicIP
	}
	pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	return l.packets.track(pc)
}

// Fail just the second dial on the preferred peer. Keep its actual
// stream open while the alternate performs another real QUIC handshake.
type failSecondDial struct {
	C.ProxyAdapter
	used bool
}

func (p *failSecondDial) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	if p.used {
		return nil, net.ErrClosed
	}
	p.used = true
	return p.ProxyAdapter.DialContext(ctx, m)
}

type localServer interface {
	AddrList() []net.Addr
	Close() error
}

func TestQUICLoopback(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	pair := server.TLS.Certificates[0]
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	ca.GetCertPool().AddCert(server.Certificate())
	defer ca.ResetCertificate()
	for _, kind := range []string{"hysteria2", "tuic"} {
		t.Run(kind, func(t *testing.T) {
			const addr = "127.0.0.1:0"
			const user = "00000000-0000-4000-8000-000000000001"
			users := map[string]string{user: "demo"}
			var listener localServer
			var e error
			if kind == "hysteria2" {
				listener, e = hy.New(LC.Hysteria2Server{Listen: addr, Users: users, Certificate: cert, PrivateKey: key}, &net.ListenConfig{}, echoTunnel{})
			} else {
				listener, e = tu.New(LC.TuicServer{Listen: addr, Users: users, Certificate: cert, PrivateKey: key}, &net.ListenConfig{}, echoTunnel{})
			}
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			n := node{"type": kind, "name": "local", "server": "example.com", "port": listener.AddrList()[0].(*net.UDPAddr).Port, "uuid": user, "password": "demo"}
			for _, valid := range []bool{false, true} {
				fp := strings.Repeat("ab", 32)
				if valid {
					fp = ca.CalculateFingerprint(pair.Certificate[0])
				}
				n["fingerprint"] = fp
				peer, err := buildQUIC(n, serverDialer{}, func(d serverDialer) C.Dialer { return localTransport{d} })
				if err != nil {
					t.Fatal(err)
				}
				createLocal := peer.makeClient
				peer.makeClient = func(string) (C.ProxyAdapter, error) { return createLocal("127.0.0.1") }
				peer.resolve = func(context.Context, string, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := peer.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Type: C.REDIR, Host: "echo.example.org", DstPort: 443})
				cancel()
				if conn != nil {
					conn.Close()
				}
				peer.Close()
				if valid && err != nil || !valid && (err == nil || !strings.Contains(transportError(err, "").Error(), "指纹不匹配")) {
					t.Fatalf("QUIC pin valid=%t err=%v", valid, err)
				}
			}
			delete(n, "fingerprint")
			var sockets *packetSet
			q, e := buildQUIC(n, serverDialer{}, func(d serverDialer) C.Dialer {
				sockets = d.packets
				return localTransport{d}
			})
			if e != nil {
				t.Fatal(e)
			}
			// Keep the real peer cache and adapter lifetime. Map the synthetic
			// public endpoint to the local server only in this test.
			a, b := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")
			q.resolve = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{a, b}, nil }
			create := q.makeClient
			q.makeClient = func(ip string) (C.ProxyAdapter, error) {
				p, err := create("127.0.0.1")
				if err == nil && ip == a.String() {
					return &failSecondDial{ProxyAdapter: p}, nil
				}
				return p, err
			}
			defer q.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, e := q.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Type: C.REDIR, Host: "echo.example.org", DstPort: 443})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			first := sockets
			alt, e := q.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Type: C.REDIR, Host: "echo.example.org", DstPort: 443})
			if e != nil {
				t.Fatal(e)
			}
			defer alt.Close()
			if first == nil || sockets == nil || first == sockets || q.preferred != b {
				t.Fatal("missing fallback handshake")
			}
			for _, conn := range []C.Conn{alt, c} {
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e := conn.Write([]byte("ping")); e != nil {
					t.Fatal(e)
				}
				var reply [4]byte
				if _, e := io.ReadFull(conn, reply[:]); e != nil || string(reply[:]) != "ping" {
					t.Fatal("echo failed after failover", e)
				}
			}
			c.Close()
			first.mu.Lock()
			disposed := first.closed && len(first.live) == 0
			first.mu.Unlock()
			if !disposed {
				t.Fatal("old peer sockets retained")
			}
			alt.Close()
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
			sockets.mu.Lock()
			defer sockets.mu.Unlock()
			if !sockets.closed || len(sockets.live) != 0 {
				t.Fatal("UDP socket retained after adapter shutdown")
			}
		})
	}
}
