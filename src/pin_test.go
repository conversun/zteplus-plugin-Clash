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
	a.saved.Pins = map[string]certBinding{"test": {Endpoint: legacy, Fingerprint: strings.Repeat("cd", 32)}}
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

func TestSourceAllowInsecureLifecycle(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	fp := strings.Repeat("ab", 32)
	raw := `proxies:
  - {name: plain-tls, type: trojan, server: node.example.org, port: 443, password: demo, skip-cert-verify: true}
  - {name: src-fp, type: trojan, server: node.example.org, port: 443, password: demo, fingerprint: "` + fp + `", skip-cert-verify: true}
  - {name: src-name, type: trojan, server: node.example.org, port: 443, password: demo, name-cert-verify: cert.example.org, skip-cert-verify: true}
  - {name: reality, type: vless, server: node.example.org, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, client-fingerprint: chrome, reality-opts: {public-key: test}, skip-cert-verify: true}
  - {name: ss-node, type: ss, server: node.example.org, port: 443, cipher: aes-128-gcm, password: demo}
  - {name: xhttp-split, type: vless, server: node.example.org, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: xhttp, xhttp-opts: {mode: packet-up, path: /up, download-settings: {server: dl.example.org, port: 443, tls: true, path: /down}}}
`
	mainID := addList(t, a, "main", raw)
	otherID := addList(t, a, "other", raw)
	// Subscription skip-cert-verify must never auto-enable AllowInsecure.
	if a.saved.AllowInsecure || a.saved.get("plain-tls")["skip-cert-verify"] != nil {
		t.Fatal("subscription auto-enabled insecure")
	}
	yes, no := true, false
	api(t, a, "/edit", request{Source: mainID, Title: "main", AllowInsecure: &yes}, 200)
	if !a.saved.AllowInsecure || a.saved.rawNode("plain-tls")["skip-cert-verify"] != nil {
		t.Fatal("flag not saved or mutated raw catalog")
	}
	if a.saved.get("plain-tls")["skip-cert-verify"] != true {
		t.Fatal("expected skip-cert-verify on unpinned TLS node")
	}
	if a.saved.lookup(pick{otherID, "plain-tls"})["skip-cert-verify"] != nil {
		t.Fatal("allowInsecure leaked to another source")
	}
	for _, strict := range []string{"src-fp", "src-name", "reality", "ss-node"} {
		if a.saved.get(strict)["skip-cert-verify"] != nil {
			t.Fatalf("%s must stay strict", strict)
		}
	}
	if a.saved.get("xhttp-split")["skip-cert-verify"] != true {
		t.Fatal("xhttp-split should inherit AllowInsecure")
	}
	byName := map[string]label{}
	for _, l := range a.saved.source.labels() {
		byName[l.Name] = l
	}
	if !byName["plain-tls"].Insecure || !strings.Contains(byName["plain-tls"].TLS, "未校验节点证书") {
		t.Fatalf("plain-tls label: %+v", byName["plain-tls"])
	}
	if byName["src-fp"].Insecure || byName["src-name"].Insecure || byName["reality"].Insecure || byName["ss-node"].Insecure {
		t.Fatal("unexpected Insecure badge on strict/non-TLS nodes")
	}
	if !byName["xhttp-split"].Insecure || byName["xhttp-split"].TLS != "" {
		t.Fatalf("xhttp-split label: %+v", byName["xhttp-split"])
	}
	// Adding a manual pin overrides AllowInsecure on that node.
	api(t, a, "/pin", request{Source: mainID, Policy: policy{Choice: "plain-tls"}, Serial: a.serial.Load(), CertName: "verified.example.org"}, 200)
	if a.saved.get("plain-tls")["skip-cert-verify"] != nil || a.saved.get("plain-tls")["name-cert-verify"] != "verified.example.org" {
		t.Fatal("manual pin must override AllowInsecure")
	}
	api(t, a, "/pin", request{Source: mainID, Policy: policy{Choice: "plain-tls"}, Serial: a.serial.Load(), ClearPin: true}, 200)
	if a.saved.get("plain-tls")["skip-cert-verify"] != true {
		t.Fatal("clearing pin did not restore source AllowInsecure")
	}
	// Diagnostic report reflects AllowInsecure cleanly without leaking endpoints.
	rep := a.support()
	repJSON, _ := json.Marshal(rep)
	if !strings.Contains(string(repJSON), "跳过节点证书校验") || strings.Contains(string(repJSON), "node.example.org") {
		t.Fatal("support report mismatch")
	}
	// Refreshing the source preserves AllowInsecure, and restart reloads it.
	res := api(t, a, "/preview", request{Source: mainID, YAML: raw}, 200)
	api(t, a, "/import", request{Ticket: res["Ticket"].(string)}, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	if !b.saved.AllowInsecure || b.saved.get("plain-tls")["skip-cert-verify"] != true {
		t.Fatal("AllowInsecure lost after refresh/reload")
	}
	// Turning it off restores strict verification immediately.
	api(t, b, "/edit", request{Source: mainID, Title: "main", AllowInsecure: &no}, 200)
	if b.saved.AllowInsecure || b.saved.get("plain-tls")["skip-cert-verify"] != nil {
		t.Fatal("AllowInsecure not disabled")
	}
	repOff, _ := json.Marshal(b.support()["摘要"])
	if strings.Contains(string(repOff), "跳过节点证书校验") {
		t.Fatal("stale insecure warning in summary")
	}
}

func TestSourceAllowInsecureHandshake(t *testing.T) {
	ca.ResetCertificate()
	defer ca.ResetCertificate()
	// Untrusted self-signed HTTPS proxy server.
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			w.WriteHeader(403)
			return
		}
		c, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\npong")
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()

	a := fixture(t)
	defer a.shutdown()
	id := addList(t, a, "main", "proxies: [{name: test, type: http, server: node.example.org, port: 443, tls: true, sni: wrong.example.org, skip-cert-verify: true}]")

	dialOnce := func(n node) error {
		c, err := net.DialTimeout("tcp", s.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		p, err := makeProxy(n, simulated{conn: c})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		link, err := p.DialContext(context.Background(), &C.Metadata{Host: "example.org", DstPort: 443, NetWork: C.TCP, Type: C.REDIR})
		if err != nil {
			return err
		}
		if string(receive(t, link, 4)) != "pong" {
			t.Fatal("unexpected payload")
		}
		link.Close()
		return nil
	}

	// Default strict: must reject untrusted self-signed cert.
	if err := dialOnce(a.saved.get("test")); err == nil || !strings.Contains(transportError(err, "").Error(), "不受信任") {
		t.Fatalf("expected untrusted cert error, got %v", err)
	}
	// Enable per-source AllowInsecure: node handshake succeeds.
	yes := true
	api(t, a, "/edit", request{Source: id, Title: "main", AllowInsecure: &yes}, 200)
	if err := dialOnce(a.saved.get("test")); err != nil {
		t.Fatalf("expected AllowInsecure handshake to pass, got %v", err)
	}
	// Manual wrong fingerprint must still fail even when source AllowInsecure is on.
	api(t, a, "/pin", request{Source: id, Policy: policy{Choice: "test"}, Serial: a.serial.Load(), Fingerprint: strings.Repeat("01", 32)}, 200)
	if err := dialOnce(a.saved.get("test")); err == nil || !strings.Contains(transportError(err, "").Error(), "指纹不匹配") {
		t.Fatalf("pin must override AllowInsecure, got %v", err)
	}
}

func TestImportSkipNotesBreakdown(t *testing.T) {
	raw := `proxies:
  - {name: ok, type: ss, server: example.org, port: 443, cipher: aes-128-gcm, password: demo}
  - {name: bad-plug, type: ss, server: example.org, port: 443, cipher: aes-128-gcm, password: demo, plugin: shadow-tls}
  - {name: bad-net, type: vless, server: example.org, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: httpupgrade}
  - {name: chain, type: trojan, server: example.org, port: 443, password: demo, dialer-proxy: ok}
  - {name: custom-cert, type: trojan, server: example.org, port: 443, password: demo, certificate: /etc/cert.pem}
`
	cat, err := parseCatalog([]byte(raw))
	if err != nil || len(cat.Items) != 1 || cat.Skipped != 4 {
		t.Fatalf("err=%v items=%d skipped=%d notes=%v", err, len(cat.Items), cat.Skipped, cat.Notes)
	}
	for _, want := range []string{"不支持的插件", "不支持的传输方式", "不支持链式出站", "不兼容的 TLS 或证书配置"} {
		if cat.Notes[want] != 1 || noteName(want) != want {
			t.Fatalf("missing note %q in %v", want, cat.Notes)
		}
	}
}

func TestImportAllSkippedReasons(t *testing.T) {
	a := fixture(t)
	id := addList(t, a, "keep-me", sample)
	beforeSerial := a.serial.Load()

	cases := []struct {
		name      string
		yaml      string
		want      string
		forbidden []string
	}{
		{
			name:      "plugin",
			yaml:      "proxies:\n  - {name: secret-plug, type: ss, server: example.org, port: 443, cipher: aes-128-gcm, password: demo, plugin: shadow-tls}\n",
			want:      "不支持的插件 1 个",
			forbidden: []string{"shadow-tls", "secret-plug"},
		},
		{
			name:      "transport",
			yaml:      "proxies:\n  - {name: secret-net, type: vless, server: example.org, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: httpupgrade}\n",
			want:      "不支持的传输方式 1 个",
			forbidden: []string{"httpupgrade", "secret-net"},
		},
		{
			name:      "dialer-proxy",
			yaml:      "proxies:\n  - {name: secret-chain, type: trojan, server: example.org, port: 443, password: demo, dialer-proxy: upstream-secret}\n",
			want:      "不支持链式出站 1 个",
			forbidden: []string{"upstream-secret", "secret-chain"},
		},
		{
			name:      "tls-cert",
			yaml:      "proxies:\n  - {name: secret-cert, type: trojan, server: example.org, port: 443, password: demo, certificate: /etc/secret-cert.pem}\n",
			want:      "不兼容的 TLS 或证书配置 1 个",
			forbidden: []string{"/etc/secret-cert.pem", "secret-cert"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := api(t, a, "/preview", request{Title: "bad-" + tc.name, YAML: tc.yaml}, 400)
			msg, _ := res["error"].(string)
			if !strings.Contains(msg, "未找到支持的节点") || !strings.Contains(msg, tc.want) {
				t.Fatalf("unexpected error %q, want %q", msg, tc.want)
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(msg, bad) {
					t.Fatalf("raw field value %q leaked in %q", bad, msg)
				}
			}
		})
	}

	multi := `proxies:
  - {name: bad-plug, type: ss, server: example.org, port: 443, cipher: aes-128-gcm, password: demo, plugin: shadow-tls}
  - {name: bad-net, type: vless, server: example.org, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: httpupgrade}
  - {name: chain, type: trojan, server: example.org, port: 443, password: demo, dialer-proxy: ok}
  - {name: custom-cert, type: trojan, server: example.org, port: 443, password: demo, certificate: /etc/cert.pem}
`
	res := api(t, a, "/preview", request{Title: "bad-multi", YAML: multi}, 400)
	msg, _ := res["error"].(string)
	for _, want := range []string{"不支持的插件 1 个", "不支持的传输方式 1 个", "不支持链式出站 1 个", "不兼容的 TLS 或证书配置 1 个"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("multi-reason error %q missing %q", msg, want)
		}
	}

	// Homogeneous specific skip reason must preserve exact reason and include skipped count.
	badHopsMulti := `proxies:
  - {name: hy-a, type: hysteria2, server: example.org, port: 443, password: demo, ports: "4000-3000"}
  - {name: hy-b, type: hysteria2, server: example.org, port: 443, password: demo, ports: "5000-4000"}
`
	hopRes := api(t, a, "/preview", request{Title: "bad-hops", YAML: badHopsMulti}, 400)
	hopMsg, _ := hopRes["error"].(string)
	if !strings.Contains(hopMsg, badHops) || !strings.Contains(hopMsg, "共 2 个") {
		t.Fatalf("expected specific reason with count 2, got %q", hopMsg)
	}
	if a.saved.ID != id || a.saved.Title != "keep-me" || a.serial.Load() != beforeSerial || a.draft != nil {
		t.Fatalf("failed previews altered saved state: id=%s title=%s serial=%d draft=%v", a.saved.ID, a.saved.Title, a.serial.Load(), a.draft)
	}
}

func TestCertNameChangeIncrementsPinRevWithoutLeak(t *testing.T) {
	a := fixture(t)
	raw := "proxies:\n  - {name: tls-node, type: trojan, server: node.example.org, port: 443, password: demo}\n"
	id := addList(t, a, "main", raw)

	readPinRev := func(forbidden string) float64 {
		t.Helper()
		st := api(t, a, "/status", nil, 200)
		encoded, _ := json.Marshal(st)
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("status leaked cert name %q: %s", forbidden, encoded)
		}
		nodeView := st["Sources"].([]any)[0].(map[string]any)["Nodes"].([]any)[0].(map[string]any)
		rev, _ := nodeView["PinRev"].(float64)
		return rev
	}

	api(t, a, "/pin", request{Source: id, Policy: policy{Choice: "tls-node"}, Serial: a.serial.Load(), CertName: "alpha.example.com"}, 200)
	rev1 := readPinRev("alpha.example.com")
	api(t, a, "/pin", request{Source: id, Policy: policy{Choice: "tls-node"}, Serial: a.serial.Load(), CertName: "beta.example.com"}, 200)
	rev2 := readPinRev("beta.example.com")
	if rev1 != 1 || rev2 != 2 {
		t.Fatalf("expected PinRev 1 -> 2, got %v -> %v", rev1, rev2)
	}
}
