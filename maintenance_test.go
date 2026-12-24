package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/miekg/dns"
)

func running(t *testing.T) *app {
	t.Helper()
	a := fixture(t)
	addList(t, a, "main", sample)
	pol := a.saved.Policy
	pol.Enabled = true
	api(t, a, "/save", request{Policy: pol}, 200)
	t.Cleanup(func() { a.current.Load().close() })
	return a
}

func TestSlowNetworkDoesNotBlockPause(t *testing.T) {
	for _, path := range []string{"/probe", "/preview", "/diagnose"} {
		t.Run(path, func(t *testing.T) {
			a := running(t)
			entered := make(chan struct{})
			unblock := make(chan struct{})
			release := sync.OnceFunc(func() { close(unblock) })
			defer release()
			signal := sync.OnceFunc(func() { close(entered) })
			hold := func(ctx context.Context) {
				signal()
				select {
				case <-unblock:
				case <-ctx.Done():
				}
			}
			a.monitorProbe = func(ctx context.Context, _ node) (map[string]int64, error) {
				hold(ctx)
				return map[string]int64{"Millis": 42}, nil
			}
			a.dial.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				hold(ctx)
				return nil, context.Canceled
			}}
			data, _ := json.Marshal(request{URL: "https://offline.example.org/test", Policy: a.saved.Policy})
			r := httptest.NewRequest("POST", "http://"+webAddr+path, bytes.NewReader(data))
			r.Header.Set("X-LanRoute", "1")
			r.Header.Set("Origin", "http://"+webAddr)
			done := make(chan int, 1)
			go func() { w := httptest.NewRecorder(); a.web(w, r); done <- w.Code }()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("missing simulated network request")
			}
			timer := time.AfterFunc(3*time.Second, release)
			defer timer.Stop()
			api(t, a, "/status", nil, 200)
			api(t, a, "/metrics", nil, 200)
			api(t, a, "/probe", request{Policy: a.saved.Policy}, 429)
			api(t, a, "/pause", request{Serial: 1}, 200)
			if a.saved.Policy.Enabled || len(done) != 0 {
				t.Fatal("pause did not take effect while request pending")
			}
			release()
			want := 200
			if path == "/preview" {
				want = 400
			}
			if code := <-done; code != want || a.saved.Policy.Enabled || a.draft != nil {
				t.Fatalf("stale result after pause: %d", code)
			}
		})
	}
}

func TestPauseDuringStorageFailure(t *testing.T) {
	a := running(t)
	a.file = t.TempDir() // rename to an existing directory fails on every OS
	api(t, a, "/pause", request{}, 200)
	if a.warning == "" || a.saved.Policy.Enabled || a.current.Load().proxy != nil {
		t.Fatal("no runtime pause or missing warning")
	}
}

func TestStalePreviewCannotRestoreDraft(t *testing.T) {
	a := running(t)
	saved, version := a.saved, a.serial.Load()
	api(t, a, "/pause", request{}, 200)
	if _, err := a.preview(context.Background(), request{YAML: sample}, saved, version); err == nil || a.draft != nil {
		t.Fatal("accepted stale preview")
	}
}

func TestScheduledCommitWaitsAndReusesEngine(t *testing.T) {
	a := running(t)
	a.saved.URL = "https://example.org/sub"
	a.saved.Interval = 12
	now := time.Now().Add(13 * time.Hour)
	original := a.current.Load()
	locked := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.scheduled(context.Background(), now, func(_ context.Context, _ string, _ serverDialer, u *usage) ([]byte, error) {
			u.Total = 456
			a.mu.Lock()
			close(locked)
			return []byte(sample), nil
		})
	}()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("not scheduled")
	}
	select {
	case <-done:
		a.mu.Unlock()
		t.Fatal("dropped download")
	case <-time.After(20 * time.Millisecond):
	}
	a.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("commit hung")
	}
	if a.saved.Usage.Total != 456 || a.current.Load() != original {
		t.Fatal("metadata refresh lost or rebuilt adapters")
	}
}

func TestMappingGraceBurstAndPins(t *testing.T) {
	var p pool
	for i := 0; i < poolLimit; i++ {
		if _, ok := p.assign(fmt.Sprintf("d%d.example.org", i)); !ok {
			t.Fatalf("burst refused at %d", i)
		}
	}
	if _, ok := p.assign("overflow.example.org"); ok || p.full != 1 {
		t.Fatal("reused recent mapping")
	}
	for _, b := range p.byIP {
		b.at = time.Now().Add(-2 * mappingGrace)
	}
	ip := p.byName["d0.example.org"].ip
	b := p.pin(ip)
	p.pin(ip)
	p.unpin(b)
	p.assign("d1.example.org")
	if _, ok := p.assign("new.example.org"); !ok || p.byIP[ip] != b || p.byName["d1.example.org"] == nil || p.byName["d2.example.org"] != nil {
		t.Fatal("wrong LRU victim")
	}
	if b.idle != nil {
		t.Fatal("evictable while still in use")
	}
	p.unpin(b)
	if b.idle == nil || time.Since(b.at) > time.Second || len(p.byIP) != len(p.byName) || p.idle.Len() != len(p.byIP) {
		t.Fatal("inconsistent released binding")
	}
}

func TestIdleReaperPreservesOneWayTraffic(t *testing.T) {
	a := fixture(t)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	closed := 0
	f := a.meter.start(1, addr, "example.org", 443, "demo", "test", func() { closed++ })
	f.down.Add(64)
	now := f.start.Add(relayIdle)
	a.reapIdle(now)
	a.reapIdle(now.Add(relayIdle - time.Second))
	if closed != 0 {
		t.Fatal("active download closed")
	}
	a.reapIdle(now.Add(relayIdle))
	a.reapIdle(now.Add(2 * relayIdle))
	if closed != 1 || a.idleClosed.Load() != 1 {
		t.Fatal("idle leak or repeated close")
	}
}

type trackedAdapter struct {
	C.ProxyAdapter
	closed int
}

func (p *trackedAdapter) Close() error { p.closed++; return nil }

func TestAdapterDrainAndBound(t *testing.T) {
	a := fixture(t)
	var adapters []*trackedAdapter
	var sessions []*live
	for i := 0; i < maxDraining+1; i++ {
		p := &trackedAdapter{}
		adapters = append(adapters, p)
		a.publish(&live{proxy: p})
		sessions = append(sessions, a.acquire())
	}
	if adapters[0].closed != 0 {
		t.Fatal("closed in-use adapter too soon")
	}
	a.publish(&live{})
	if adapters[0].closed != 1 || adapters[1].closed != 0 {
		t.Fatal("retirement bound")
	}
	for i, s := range sessions {
		a.release(s)
		if adapters[i].closed != 1 {
			t.Fatal("bad close count")
		}
	}
	if len(a.draining) != 0 {
		t.Fatal("draining adapters leaked")
	}
}

func TestUDPFailureRetriesTCP(t *testing.T) {
	// Windows can allocate consecutive ephemeral ports in a range
	// excluded for the other protocol. Try independent loopback ports.
	var l net.Listener
	var pc net.PacketConn
	var err error
	for range 16 {
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+rand.IntN(25000))
		l, err = net.Listen("tcp4", addr)
		if err != nil {
			continue
		}
		pc, err = net.ListenPacket("udp4", l.Addr().String())
		if err == nil {
			break
		}
		l.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer pc.Close()
	// A real loopback socket silently drops UDP while TCP answers.
	s := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})}
	go s.ActivateAndServe()
	defer s.Shutdown()
	a := newApp(l.Addr().String(), "")
	got := a.answer(new(dns.Msg).SetQuestion("offline.example.org.", dns.TypeA))
	if got.Rcode != dns.RcodeNameError || a.dnsRetried.Load() != 1 || a.dnsFailed.Load() != 0 {
		t.Fatalf("no TCP recovery: %d", got.Rcode)
	}
}
