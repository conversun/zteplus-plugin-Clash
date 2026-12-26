package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const sbSample = `{"dns":{"servers":["ignored.invalid"]},"route":{"final":"ignored.invalid"},"inbounds":[{"type":"tun"}],"outbounds":[
{"type":"selector","tag":"pick","outbounds":["socks","http"]},
{"type":"urltest","tag":"auto"},{"type":"direct"},{"type":"block"},{"type":"dns"},
{"type":"socks","tag":"socks","server":"example.com","server_port":1080,"version":"5","username":"u","password":"do-not-leak"},
{"type":"http","tag":"http","server":"example.com","server_port":443,"tls":{"enabled":true,"server_name":"example.com"},"headers":{"X-Demo":["demo"]}},
{"type":"shadowsocks","tag":"ss","server":"example.com","server_port":443,"method":"aes-128-gcm","password":"demo"},
{"type":"trojan","tag":"trojan","server":"example.com","server_port":443,"password":"demo","tls":{"enabled":true,"insecure":true,"server_name":"example.com","alpn":"http/1.1"}},
{"type":"vmess","tag":"vmess","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","alter_id":0,"security":"auto","transport":{"type":"ws","path":"/local","headers":{"Host":["example.com"]}},"network":"tcp"},
{"type":"vless","tag":"vless","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true,"server_name":"example.com"}},
{"type":"anytls","tag":"anytls","server":"example.com","server_port":443,"password":"demo","tls":{"enabled":true}},
{"type":"hysteria2","tag":"hy","server":"example.com","server_port":443,"password":"demo","tls":{"enabled":true,"alpn":["h3"]}},
{"type":"tuic","tag":"tuic","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","password":"demo","tls":{"enabled":true,"alpn":["h3"]},"congestion_control":"bbr","udp_relay_mode":"native"}]}`

func TestSingBoxImport(t *testing.T) {
	for _, raw := range []string{sbSample, "\ufeff" + sbSample, base64.StdEncoding.EncodeToString([]byte(sbSample)), base64.RawURLEncoding.EncodeToString([]byte(sbSample))} {
		c, e := parseCatalog([]byte(raw))
		if e != nil || !c.SingBox || len(c.Items) != 9 || c.Skipped != 5 || c.Notes["已忽略跳过证书校验的请求"] != 1 {
			t.Fatalf("import %v %d %d %v", e, len(c.Items), c.Skipped, c.Notes)
		}
		if c.Items[3]["sni"] != "example.com" || c.Items[3]["skip-cert-verify"] != nil || c.Items[4]["ws-opts"].(node)["headers"].(node)["Host"] != "example.com" || c.Items[5]["servername"] != "example.com" || c.Items[8]["congestion-controller"] != "bbr" {
			t.Fatal("options")
		}
		for _, n := range c.Items {
			p, e := makeProxy(n, fixture(t).dial)
			if e != nil {
				t.Fatal(n["type"], e)
			}
			p.Close()
		}
	}
}

func TestSingBoxBoundary(t *testing.T) {
	const one = `{"type":"socks","server":"example.com","server_port":1080}`
	const prefix = `{"outbounds":[`
	check := func(s string, n int) {
		t.Helper()
		c, e := parseCatalog([]byte(s))
		if n == 0 && e == nil || n > 0 && (e != nil || len(c.Items) != n) {
			t.Fatal(n, len(c.Items), e)
		}
	}
	for _, s := range []string{prefix + one + "]", "{}", `{"outbounds":null}`, prefix + one + `],"outbounds":[]}`, prefix + one + `],"proxies":[]}`, prefix + one + "]} trailing", prefix + strings.Repeat(one+",", 512) + one + "]}", prefix + strings.Repeat(" ", yamlBudget) + one + "]}"} {
		check(s, 0)
	}
	check(`{"route":{"rules":["`+strings.Repeat("x", 1400000)+`"]},"outbounds":[`+one+"]}", 1)
	check(`{"proxies":[{"type":"socks5","name":"x","server":"example.com","port":1000}]}`, 1)
	var items []string
	for i := range 512 {
		items = append(items, fmt.Sprintf(`{"type":"socks","tag":"x%d","server":"example.com","server_port":1080}`, i))
	}
	check(prefix+strings.Join(items, ",")+"]}", 512)
	var bad []string
	for _, part := range []string{`"version":"4a"`, `"network":"udp"`, `"detour":"a"`, `"multiplex":{"enabled":true}`, `"private_key":"do-not-leak"`} {
		bad = append(bad, one[:len(one)-1]+","+part+"}")
	}
	for _, part := range []string{`"tls":{"enabled":true,"certificate_path":"do-not-leak"}`, `"tls":{"enabled":true,"ech":{"enabled":true}}`, `"tls":{"enabled":true,"disable_sni":true}`, `"transport":{"type":"httpupgrade"}`} {
		bad = append(bad, `{"type":"vless","uuid":"demo","server":"example.com","server_port":443,`+part+"}")
	}
	bad = append(bad, "null", strings.Replace(one, "1080", "1.2", 1), strings.Replace(one, "example.com", "127.0.0.1", 1), strings.Replace(one, "socks", "wireguard", 1), one)
	c, e := parseCatalog([]byte(prefix + one + "," + strings.Join(bad, ",") + "]}"))
	if e != nil || len(c.Items) != 1 || c.Skipped != len(bad) || c.Notes["名称重复"] != 1 || c.Notes["非公网地址"] != 1 {
		t.Fatal(e, len(c.Items), c.Skipped, c.Notes)
	}
}

func TestSingBoxDisabledTLS(t *testing.T) {
	raw := `{"outbounds":[{"type":"http","server":"example.org","server_port":80,"tls":{"enabled":false,"server_name":"","alpn":[],"insecure":false,"disable_sni":false}}]}`
	c, e := parseCatalog([]byte(raw))
	if e != nil || len(c.Items) != 1 || c.Items[0]["tls"] != nil {
		t.Fatal("empty disabled TLS fields", e)
	}
	for _, bad := range []node{{"server_name": "example.org"}, {"insecure": true}, {"disable_sni": true}, {"alpn": []any{"h2"}}, {"utls": node{"enabled": true}}, {"server_name": false}, {"unknown": ""}} {
		bad["enabled"] = false
		if sbTLS(node{"type": "vmess"}, bad) {
			t.Fatal(bad)
		}
	}
	for _, n := range []node{{"type": "trojan"}, {"type": "hysteria2"}, {"type": "tuic"}, {"type": "anytls"}, {"type": "vless", "flow": "xtls-rprx-vision"}} {
		if sbTLS(n, node{"enabled": false, "server_name": ""}) {
			t.Fatal("TLS downgrade", n)
		}
	}
}

func TestSingBoxFields(t *testing.T) {
	c, e := parseCatalog([]byte(`{"outbounds":[
 {"type":"vless","server":"2606:4700:4700::1111","server_port":443,"uuid":"00000000-0000-4000-8000-000000000001","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"test","short_id":"01"}}},
 {"type":"trojan","server":"example.com","server_port":443,"password":"demo","tls":{"enabled":true},"transport":{"type":"grpc","service_name":"test"}},
 {"type":"hysteria2","server":"example.com","server_port":443,"password":"demo","obfs":{"type":"salamander","password":"obfs"},"up_mbps":10,"down_mbps":50}]}`))
	if e != nil || len(c.Items) != 3 {
		t.Fatal(e, c.Notes)
	}
	if labels(c)[0].Family != "IPv6" || c.Items[0]["reality-opts"].(node)["short-id"] != "01" || c.Items[0]["client-fingerprint"] != "chrome" || c.Items[1]["grpc-opts"].(node)["grpc-service-name"] != "test" || c.Items[2]["obfs-password"] != "obfs" || c.Items[2]["down"] != "50 Mbps" {
		t.Fatal("field mapping")
	}
}

func TestSingBoxRoundtrip(t *testing.T) {
	a := fixture(t)
	v := api(t, a, "/preview", request{YAML: sbSample}, 200)
	if v["Preview"].(node)["SingBox"] != true {
		t.Fatal("format missing")
	}
	p := policy{Enabled: true, Mode: "community", Builtin: true, Choice: "socks"}
	api(t, a, "/save", request{Ticket: v["Ticket"].(string), Policy: p}, 200)
	defer a.shutdown()
	raw, e := os.ReadFile(a.file)
	if e != nil || strings.Contains(string(raw), "ignored.invalid") {
		t.Fatal("unexpected settings")
	}
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	status := api(t, b, "/status", nil, 200)
	data, _ := json.Marshal(status)
	if strings.Contains(string(data), "do-not-leak") || !b.saved.Catalog.SingBox || b.saved.Policy != p {
		t.Fatal("restore")
	}
	b.saved.URL = "https://example.org/demo"
	b.saved.Options.SingBoxUA = true
	b.saved.Interval = 12
	now := time.Now().Add(15 * time.Hour)
	run := func(at time.Time, raw string) {
		b.scheduled(context.Background(), at, func(_ context.Context, _ string, d serverDialer, _ *usage) ([]byte, error) {
			if !d.singBoxUA {
				t.Fatal("UA")
			}
			return []byte(raw), nil
		})
	}
	run(now, strings.Replace(sbSample, "1080", "1081", 1))
	if b.saved.Catalog.Items[0]["port"] != 1081 {
		t.Fatal("refresh")
	}
	run(now.Add(13*time.Hour), `{"outbounds":[{"type":"direct"}]}`)
	if b.saved.Catalog.Items[0]["port"] != 1081 || len(b.issues) == 0 {
		t.Fatal("failed update must keep nodes")
	}
}
