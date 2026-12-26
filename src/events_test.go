package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestEventsPauseAndDirectFailure(t *testing.T) {
	a := running(t)
	a.events.detail(true, time.Now())
	a.file = t.TempDir()
	api(t, a, "/pause", request{}, 200)
	for range 5 {
		a.relayTelegram(nil, netip.AddrPortFrom(telegramRanges[0].Addr().Next(), 443), func(context.Context, string, string) (net.Conn, error) { return nil, context.DeadlineExceeded })
		a.sampleEvents(time.Now(), false)
	}
	page, _ := a.events.read(time.Now(), 0)
	if page.Total != 1 || page.Events[0].Stage != "暂停" || page.Events[0].Level != errorEvent || a.warning == "" {
		t.Fatal(page.Events)
	}
	if a.failed.Load() != 0 || a.metrics(false)["TelegramDirectFailed"] != int64(5) {
		t.Fatal("wrong failure counter")
	}
	b := running(t)
	b.events.detail(true, time.Now())
	api(t, b, "/pause", request{}, 200)
	page, _ = b.events.read(time.Now(), 0)
	if page.Total != 1 || page.Events[0].Level != infoEvent || page.Events[0].Stage != "暂停" {
		t.Fatal(page.Events)
	}
}

func TestEventsRing(t *testing.T) {
	var l eventLog
	now := time.Now()
	l.append(now, infoEvent, "检测", "成功", 1)
	if l.size != 0 {
		t.Fatal("default retained info")
	}
	l.detail(true, now)
	l.append(now.Add(599*time.Second), infoEvent, "检测", "成功", 1)
	l.append(now.Add(600*time.Second), infoEvent, "检测", "成功", 1)
	p, _ := l.read(now.Add(10*time.Minute), 0)
	if p.Total != 1 || p.Remaining != 0 {
		t.Fatal("detail expiry")
	}
	for i := int64(1); i <= 600; i++ {
		l.append(now, errorEvent, "接入", "连接失败", i)
	}
	p, _ = l.read(now, 0)
	if p.Total != 500 || p.Events[0].Count != 600 || p.Events[499].Count != 101 {
		t.Fatal("ring order")
	}
	same, _ := l.read(now, p.Version)
	if same.Events != nil {
		t.Fatal("resent unchanged data")
	}
	raw, _ := json.Marshal(p)
	t.Logf("event log struct %d bytes, sample of 500 serialized events %d bytes", unsafe.Sizeof(l), len(raw))
	if unsafe.Sizeof(l) > 256<<10 || len(raw) > 256<<10 {
		t.Fatal("unexpected size")
	}
}

func TestEventsCountersAndClear(t *testing.T) {
	a := fixture(t)
	serial := a.serial.Load()
	a.refused.Add(8)
	a.failed.Add(10)
	a.dnsRetried.Add(9)
	a.dnsFailed.Add(4)
	a.pool.full++
	a.sampleEvents(time.Now(), false)
	a.sampleEvents(time.Now(), false)
	p, _ := a.events.read(time.Now(), 0)
	if p.Total != 4 || p.Events[3].Count != 8 || p.Events[2].Count != 2 || p.Events[1].Count != 4 {
		t.Fatal("delta counters")
	}
	for _, path := range []string{"/events/clear", "/events/detail"} {
		r := httptest.NewRequest("POST", "http://"+webAddr+path, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		a.web(w, r)
		if w.Code != 400 {
			t.Fatal("unguarded action")
		}
	}
	api(t, a, "/events/detail", request{Enable: true}, 200)
	a.dnsRetried.Add(2)
	a.sampleEvents(time.Now(), false)
	if a.events.size != 5 {
		t.Fatal("missing detail")
	}
	api(t, a, "/events/clear", request{}, 200)
	a.sampleEvents(time.Now(), false)
	if a.events.size != 0 || a.events.last != nil || a.serial.Load() != serial || a.failed.Load() != 10 {
		t.Fatal("clear or replay")
	}
	events := api(t, a, "/events", nil, 200)
	if len(events["Events"].([]any)) != 0 {
		t.Fatal("not cleared")
	}
	api(t, a, "/events/detail", request{}, 200)
	if api(t, a, "/events", nil, 200)["Remaining"] != float64(0) {
		t.Fatal("detail still on")
	}
}

func TestSupportPrivacy(t *testing.T) {
	a := fixture(t)
	const secret = "do-not-leak"
	a.saved.source = source{ID: secret, URL: "https://" + secret, Title: secret, Catalog: catalog{
		Items: []node{{"name": secret, "server": secret, "type": "vless", "uuid": secret, "fingerprint": secret}, {"type": secret}},
		Notes: map[string]int{"名称重复": 1, secret: 2}}}
	a.saved.Policy.Choice = secret
	a.saved.Policy.Mode = secret
	a.saved.Policy.More = secret
	a.saved.Manual.Client = secret
	a.saved.Plan.Devices = map[string]pick{secret: {secret, secret}}
	a.saved.Plan.Auto = secret
	a.issues[secret] = secret
	a.warning = secret
	a.meter.start(1, &net.TCPAddr{IP: net.IPv4(192, 168, 5, 8)}, secret, 443, secret, secret, nil)
	for _, msg := range []string{"下载订阅 · TLS 证书链不受信任", "连接节点 · 节点证书指纹不匹配", "经节点访问 www.gstatic.com · TLS 证书与域名不匹配", "未知"} {
		a.events.operation("测速", errors.New(msg+secret))
	}
	a.events.switched(pick{}, health{Selected: pick{secret, secret}, PrimaryMS: -1}, pick{secret, secret})
	for _, path := range []string{"/support", "/events"} {
		raw, _ := json.Marshal(api(t, a, path, nil, 200))
		for _, term := range []string{"192.168.5.8", "www.gstatic.com", "https://", secret} {
			if strings.Contains(string(raw), term) {
				t.Fatal("private value in", path)
			}
		}
		for _, term := range []string{"订阅下载", "测速站", "连接节点", "证书链不受信任", "自动切换", "指纹不匹配"} {
			if !strings.Contains(string(raw), term) {
				t.Fatal("missing", term)
			}
		}
	}
	r := api(t, a, "/support", nil, 200)
	if !strings.Contains(fmt.Sprint(r["来源"]), "名称重复") || !strings.Contains(fmt.Sprint(r["来源"]), "vless") {
		t.Fatal("missing counts")
	}
}

func TestSupportDiagnosis(t *testing.T) {
	a := running(t)
	a.dial.resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("do-not-leak") }}
	a.monitorProbe = func(context.Context, node) (map[string]int64, error) {
		return nil, errors.New("连接节点 · TLS 证书链不受信任 do-not-leak")
	}
	api(t, a, "/diagnose", request{}, 200)
	last := func() string { return fmt.Sprint(api(t, a, "/support", nil, 200)["最近检测"]) }
	if !strings.Contains(last(), "TLS") || !strings.Contains(last(), "未取得公网地址") {
		t.Fatal("failed probe missing")
	}
	a.monitorProbe = func(context.Context, node) (map[string]int64, error) {
		return map[string]int64{"Millis": 51, "IPVersion": 6, "ConnectMillis": 13}, nil
	}
	api(t, a, "/diagnose", request{}, 200)
	if !strings.Contains(last(), "IPv6") || !strings.Contains(last(), "204") {
		t.Fatal("success missing")
	}
	a.events.switched(pick{}, health{Selected: pick{Name: "hidden"}}, pick{Name: "hidden"})
	if !strings.Contains(last(), "暂无") {
		t.Fatal("stale after switch")
	}
	api(t, a, "/diagnose", request{}, 200)
	api(t, a, "/pause", request{}, 200)
	if !strings.Contains(last(), "暂无") {
		t.Fatal("stale after pause")
	}
	a.monitorProbe = func(context.Context, node) (map[string]int64, error) {
		a.sampleEvents(time.Now(), true)
		return nil, errors.New("late result")
	}
	api(t, a, "/diagnose", request{}, 200)
	if !strings.Contains(last(), "暂无") || a.events.size != 0 {
		t.Fatal("late result survived clear")
	}
}

func TestEventsConcurrent(t *testing.T) {
	a := running(t)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 80; j++ {
				switch i {
				case 0:
					a.events.record(warnEvent, "接入", "失败")
				case 1:
					a.sampleEvents(time.Now(), j%10 == 0)
				case 2:
					a.events.read(time.Now(), 0)
				case 3:
					a.events.detail(j%2 == 0, time.Now())
				case 4:
					if _, err := json.Marshal(a.support()); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}
	api(t, a, "/pause", request{}, 200)
	wg.Wait()
	if a.saved.Policy.Enabled {
		t.Fatal("pause failed")
	}
}

func TestSupportFull(t *testing.T) {
	a := running(t)
	for range eventLimit {
		a.events.operation("检测", errors.New("连接节点 · TLS 证书链不受信任"))
	}
	for range cap(a.slots) {
		a.slots <- struct{}{}
	}
	started := time.Now()
	var n int
	for range 10 {
		raw, err := json.Marshal(a.support())
		if err != nil || len(raw) > 256<<10 {
			t.Fatal("report too large")
		}
		n = len(raw)
	}
	t.Logf("500 events, %d slots, %d bytes, 10 JSON snapshots in %s", cap(a.slots), n, time.Since(started))
	a.reports.Store(2)
	api(t, a, "/support", nil, 429)
	api(t, a, "/pause", request{}, 200)
	if a.reports.Load() != 2 || a.saved.Policy.Enabled {
		t.Fatal("report contention")
	}
}
