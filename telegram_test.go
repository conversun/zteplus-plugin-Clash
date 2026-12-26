package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
)

func TestTelegramRanges(t *testing.T) {
	ranges := strings.Fields("91.108.56.0/22 91.108.4.0/22 91.108.8.0/22 91.108.16.0/22 91.108.12.0/22 149.154.160.0/20 91.105.192.0/23 91.108.20.0/22 185.76.151.0/24")
	if len(telegramRanges) != len(ranges) {
		t.Fatal("unexpected prefix count")
	}
	for i, p := range telegramRanges {
		if p.String() != ranges[i] {
			t.Fatal(p)
		}
		start, end := p.Addr(), p.Addr()
		for j := 1; j < 1<<(32-p.Bits()); j++ {
			end = end.Next()
		}
		if !telegramIP(start) || !telegramIP(end) {
			t.Fatal("prefix boundary", p)
		}
		for _, addr := range []netip.Addr{start.Prev(), end.Next()} {
			want := false
			for _, r := range ranges {
				want = want || netip.MustParsePrefix(r).Contains(addr)
			}
			if telegramIP(addr) != want {
				t.Fatal("overshoot", addr)
			}
		}
	}
	for _, ip := range []string{"95.161.64.1", "127.0.0.1", "198.18.0.1", "2001:67c:4e8::1", "8.8.8.8"} {
		if telegramIP(netip.MustParseAddr(ip)) {
			t.Fatal("unexpected range", ip)
		}
	}
}

type telegramClient struct{ net.Conn }

func (telegramClient) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 168, 50, 42), Port: 1234}
}

func TestTelegramRouting(t *testing.T) {
	dest := netip.MustParseAddrPort("149.154.167.51:5222")
	for _, scenario := range []string{"default", "group", "legacy", "social", "except", "disabled", "paused", "unconfigured", "device", "failure", "manual"} {
		t.Run(scenario, func(t *testing.T) {
			a := fixture(t)
			a.lan = testLAN
			defer a.shutdown()
			direct := scenario == "except" || scenario == "disabled" || scenario == "paused" || scenario == "unconfigured" || scenario == "device" || scenario == "manual"
			want := "test-one"
			if scenario != "unconfigured" {
				addList(t, a, "main", sample)
				other := addList(t, a, "alt", strings.Replace(sample, "test-one", "test-two", 1))
				s := a.saved
				s.Policy.Enabled = true
				alt := pick{other, "test-two"}
				switch scenario {
				case "manual":
					s.Policy.Enabled = false
				case "legacy", "group":
					if scenario == "legacy" {
						s.Policy.Mode = ""
					}
					s.Plan.Groups = map[string]pick{"telegram": alt, "social": s.primary()}
					want = alt.Name
				case "social":
					s.Plan.Groups = map[string]pick{"social": alt}
					want = alt.Name
				case "device":
					s.Plan.Devices = map[string]pick{"192.168.50.42": {}}
				case "except":
					s.Policy.Except = "telegram.org"
				case "disabled":
					s.Policy.DirectTelegram = true
				}
				if err := a.apply(s, true); err != nil {
					t.Fatal(err)
				}
				if scenario == "paused" {
					api(t, a, "/pause", request{}, 200)
				}
				if scenario == "manual" {
					enableManual(t, a, false)
				}
				if a.saved.Policy.Enabled {
					res := api(t, a, "/check", request{Domain: dest.Addr().String(), Policy: s.Policy, Client: "192.168.50.42"}, 200)
					if res["Proxy"] == direct || !direct && res["Target"].(map[string]any)["Name"] != want {
						t.Fatal("policy mismatch", res)
					}
				}
			}
			calls := make(chan string, 2)
			upstream, echo := relayTCPPair(t)
			go func() { defer echo.Close(); io.Copy(echo, echo) }()
			if s := a.current.Load(); s != nil && s.engine != nil {
				for v, p := range s.engine.adapters {
					p.Close()
					fake := reviewPeer()
					fake.dial = func(ctx context.Context, m *C.Metadata) (C.Conn, error) {
						calls <- v.Name
						if m.Host != "" || m.DstIP != dest.Addr() || m.DstPort != dest.Port() || m.NetWork != C.TCP || m.Type != C.REDIR {
							t.Error("wrong IP metadata")
						}
						if scenario == "failure" {
							return nil, net.ErrClosed
						}
						return O.NewConn(upstream, fake), nil
					}
					s.engine.adapters[v] = fake
				}
			}
			client, server := relayTCPPair(t)
			client.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer server.Close()
				c := telegramClient{server}
				if scenario == "default" {
					a.relay(c, dest)
					return
				}
				a.relayTelegram(c, dest, func(ctx context.Context, network, addr string) (net.Conn, error) {
					calls <- "direct"
					if network != "tcp4" || addr != dest.String() {
						t.Error("direct target changed")
					}
					return upstream, nil
				})
			}()
			if scenario == "failure" {
				expectClosed(t, client)
			} else {
				io.WriteString(client, "ping")
				if string(receive(t, client, 4)) != "ping" {
					t.Fatal("echo")
				}
				client.Close()
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("relay not released")
			}
			if direct {
				want = "direct"
			}
			if len(calls) != 1 || <-calls != want || a.active.Load() != 0 {
				t.Fatal("wrong exit or leaked stream")
			}
			if (a.failed.Load() == 1) != (scenario == "failure") {
				t.Fatal("failure count")
			}
			if (a.meter.up.Load() > 0) != (!direct && scenario != "failure") {
				t.Fatal("wrong accounting")
			}
		})
	}
}

func TestTelegramUnmanaged(t *testing.T) {
	a := fixture(t)
	for _, host := range []string{"95.161.64.1", "2001:67c:4e8::1", "8.8.8.8"} {
		res := api(t, a, "/check", request{Domain: host, Policy: policy{Mode: "global"}}, 200)
		if res["Proxy"] != false || res["Via"] != "未接管" {
			t.Fatal(res)
		}
		c, s := relayTCPPair(t)
		a.relay(s, netip.AddrPortFrom(netip.MustParseAddr(host), 443))
		expectClosed(t, c)
	}
	api(t, a, "/check", request{Domain: "198.18.0.5"}, 400)
}
