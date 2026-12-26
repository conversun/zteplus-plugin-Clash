package main

import (
	"context"
	"encoding/json"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPinHandshake(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.TLS.ServerName != "alt.example.org" {
			t.Error("incorrect TLS name or method")
			w.WriteHeader(403)
			return
		}
		c, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\npong")
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	good := ca.CalculateFingerprint(s.Certificate().Raw)
	for _, fp := range []string{"", good, strings.Repeat("01", 32)} {
		c, err := net.DialTimeout("tcp", s.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		n := node{"type": "http", "server": "node.example.org", "port": 443, "name": "test", "tls": true, "servername": "alt.example.org", "fingerprint": fp}
		p, err := makeProxy(n, simulated{conn: c})
		if err != nil {
			t.Fatal(err)
		}
		link, err := p.DialContext(context.Background(), &C.Metadata{Host: "example.org", DstPort: 443, NetWork: C.TCP, Type: C.REDIR})
		if fp == good {
			if err != nil {
				t.Fatal(err)
			}
			if string(receive(t, link, 4)) != "pong" {
				t.Fatal("incorrect payload")
			}
			link.Close()
		} else if err == nil || fp != "" && !strings.Contains(transportError(err, "").Error(), "指纹不匹配") {
			t.Fatalf("unexpected handshake result %v", err)
		}
		p.Close()
		c.Close()
	}
}

func TestPinLifecycle(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	orig := strings.Repeat("ab", 32)
	raw := "proxies: [{name: test, type: http, server: do-not-leak.example.org, port: 443, tls: true, servername: alt.example.org, fingerprint: '" + orig + "'}]"
	id := addList(t, a, "main", raw)
	other := addList(t, a, "other", raw)
	req := request{Source: id, Policy: policy{Choice: "test"}, Serial: a.serial.Load(), Fingerprint: "chrome"}
	api(t, a, "/pin", req, 400)
	req.Fingerprint = strings.Repeat("CD:", 31) + "CD"
	api(t, a, "/pin", req, 200)
	api(t, a, "/pin", req, 400)
	fp := strings.Repeat("cd", 32)
	if a.saved.get("test")["fingerprint"] != fp || a.saved.lookup(pick{other, "test"})["fingerprint"] != orig || a.saved.rawNode("test")["sni"] != nil {
		t.Fatal("binding scope")
	}
	status, _ := json.Marshal(api(t, a, "/status", nil, 200))
	if strings.Contains(string(status), fp) || strings.Contains(string(status), "alt.example.org") || !strings.Contains(string(status), "手动绑定") {
		t.Fatal("pin status")
	}
	for _, change := range [][2]string{{"alt.", "alt2."}, {"do-not-leak.", "other."}, {"443", "8443"}, {"name: test", "name: gone"}, {"tls: true", "tls: false"}} {
		api(t, a, "/preview", request{Source: id, YAML: strings.Replace(raw, change[0], change[1], 1)}, 400)
	}
	res := api(t, a, "/preview", request{Source: id, YAML: raw}, 200)
	if res["Nodes"].([]any)[0].(map[string]any)["Pinned"] != true {
		t.Fatal("preview dropped pin")
	}
	api(t, a, "/import", request{Ticket: res["Ticket"].(string)}, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	if b.saved.get("test")["fingerprint"] != fp {
		t.Fatal("reload")
	}
	req.Serial = b.serial.Load()
	req.ClearPin = true
	req.Fingerprint = ""
	file := b.file
	b.file += "/invalid"
	api(t, b, "/pin", req, 400)
	if b.saved.get("test")["fingerprint"] != fp {
		t.Fatal("failed save changed pin")
	}
	b.file = file
	api(t, b, "/pin", req, 200)
	if b.saved.get("test")["fingerprint"] != orig {
		t.Fatal("not restored")
	}
	a.saved.URL = "https://example.org"
	a.saved.Interval = 12
	a.saved.Updated = 1
	a.scheduled(context.Background(), time.Now(), func(context.Context, string, serverDialer, *usage) ([]byte, error) {
		return []byte(strings.Replace(raw, "443", "8443", 1)), nil
	})
	if a.issues[id] != errBindingChanged.Error() || a.saved.get("test")["port"] != 443 {
		t.Fatal("unsafe scheduled update")
	}
}

func TestPinHTTPOptions(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	raw := "proxies: [{name: test, type: vless, uuid: 00000000-0000-4000-8000-000000000001, server: example.org, port: 443, tls: true, network: http, http-opts: {path: [/one]}}]"
	id := addList(t, a, "main", raw)
	n := a.saved.rawNode("test")
	if n["http-opts"] == nil {
		t.Fatal("missing HTTP transport")
	}
	full := pinEndpoint(n)
	old := maps.Clone(n)
	delete(old, "http-opts")
	legacy := pinEndpoint(old)
	if full == legacy {
		t.Fatal("HTTP options not bound")
	}
	a.saved.Pins = map[string]certBinding{"test": {legacy, strings.Repeat("cd", 32)}}
	if a.saved.validatePins() != errBindingChanged {
		t.Fatal("legacy hash accepted outside local load")
	}
	if e := persist(a.file, a.saved); e != nil {
		t.Fatal(e)
	}
	b := newApp(a.upstream, a.file)
	defer b.shutdown()
	b.load()
	if b.saved.Pins["test"].Endpoint != full || b.saved.validatePins() != nil {
		t.Fatal("legacy binding not migrated", b.warning)
	}
	api(t, b, "/preview", request{Source: id, YAML: raw}, 200)
	api(t, b, "/preview", request{Source: id, YAML: strings.Replace(raw, "/one", "/two", 1)}, 400)
	api(t, b, "/preview", request{Source: id, YAML: strings.Replace(raw, ", http-opts: {path: [/one]}", "", 1)}, 400)
}

func TestPinNames(t *testing.T) {
	for _, kind := range []string{"vless", "vmess", "http", "hysteria2", "tuic", "trojan", "anytls"} {
		key, alias := "sni", "servername"
		if kind == "vless" || kind == "vmess" {
			key, alias = alias, key
		}
		n := node{"type": kind, alias: "alias", "tls": true}
		if !supportsPin(n) || tlsNode(n)[key] != "alias" || n[key] != nil {
			t.Fatal(kind)
		}
		n[key] = "primary"
		if tlsNode(n)[key] != "primary" {
			t.Fatal("key conflict", kind)
		}
	}
	for _, n := range []node{{"type": "vless", "tls": true, "reality-opts": node{}}, {"type": "http"}, {"type": "ss"}, {"type": "vless", "tls": true, "xhttp-opts": node{"download-settings": node{}}}} {
		if supportsPin(n) {
			t.Fatal("unsupported pin")
		}
	}
	if _, err := parseCatalog([]byte("proxies: [{name: demo, type: http, server: example.org, port: 443, tls: true, fingerprint: chrome}]")); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal("invalid fingerprint")
	}
}
