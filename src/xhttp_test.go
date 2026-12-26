package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	O "github.com/metacubex/mihomo/adapter/outbound"
)

const xhttpURI = "vless://00000000-0000-4000-8000-000000000001@example.com:443?type=xhttp&security=tls&sni=example.com&host=edge.example.org&path=%2Fdemo"
const xhttpYAML = "proxies:\n - {name: demo, type: vless, server: example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: xhttp, xhttp-opts: "

func TestXHTTPFormats(t *testing.T) {
	for _, mode := range []string{"auto", "packet-up", "stream-up", "stream-one"} {
		link := xhttpURI + "&mode=" + mode + "&extra=" + url.QueryEscape(`{"headers":{"X-Demo":"ok"},"noGRPCHeader":true,"xPaddingBytes":"100-250"}`) + "#demo"
		yaml := xhttpYAML + "{mode: " + mode + ", path: /demo, host: edge.example.org, headers: {X-Demo: ok}, no-grpc-header: true, x-padding-bytes: 100-250}}"
		for _, s := range []string{yaml, link, base64.StdEncoding.EncodeToString([]byte(link))} {
			cat, e := parseCatalog([]byte(s))
			if e != nil || len(cat.Items) != 1 {
				t.Fatal(mode, e, cat.Notes)
			}
			n := cat.Items[0]
			x := n["xhttp-opts"].(node)
			if x["path"] != "/demo" || x["host"] != "edge.example.org" || x["mode"] != mode || x["headers"].(node)["X-Demo"] != "ok" || x["no-grpc-header"] != true || x["x-padding-bytes"] != "100-250" || labels(cat)[0].Kind != "vless + xhttp" {
				t.Fatal(mode, "options")
			}
			proxy, e := makeProxy(n, serverDialer{})
			if e != nil {
				t.Fatal(e)
			}
			proxy.Close()
		}
	}
}

func TestXHTTPConstraints(t *testing.T) {
	for _, opts := range []string{"mode: unknown", "headers: {'bad key': x}", "download-settings: {server: 127.0.0.1}", "mode: stream-one, download-settings: {path: /other}", "download-settings: {server: '::1'}", "download-settings: {server: srv.example.org, skip-cert-verify: true}", "download-settings: {tls: false}", "download-settings: {port: 65536}", "download-settings: {alpn: [h3]}", "x-padding-bytes: 1-99999999", "sc-max-each-post-bytes: 0-50", "reuse-settings: {max-concurrency: -1}", "session-length: 99999999", "no-grpc-header: 1"} {
		_, e := parseCatalog([]byte(xhttpYAML + "{" + opts + "}}"))
		if e == nil || !strings.Contains(e.Error(), "XHTTP") {
			t.Fatal(opts, e)
		}
	}
	for _, bad := range []string{"&mode=stream-up&alpn=http/1.1", "&alpn=h3", "&alpn=http/1.1&fp=chrome", "&flow=xtls-rprx-vision", "&extra=%7B", "&extra=" + url.QueryEscape(`{"downloadSettings":{"address":"10.1.1.1"}}`)} {
		cat, e := parseCatalog([]byte(xhttpURI + bad + "#bad\n" + xhttpURI + "#good"))
		if e != nil || len(cat.Items) != 1 || cat.Skipped != 1 || cat.Items[0]["name"] != "good" {
			t.Fatal(e, cat.Notes, bad)
		}
	}
	for _, bad := range []string{strings.Replace(xhttpYAML, "type: vless", "type: vmess", 1), strings.Replace(xhttpYAML, "network: xhttp", "network: ws", 1)} {
		if _, e := parseCatalog([]byte(bad + "{}}")); e == nil {
			t.Fatal("mismatched transport")
		}
	}
	o := O.XHTTPOptions{MaxReceiveBufferPerStream: 1 << 24, DownloadSettings: &O.XHTTPDownloadSettings{MaxReceiveBufferPerStream: new(1 << 23)}}
	limitXHTTP(&o)
	if o.MaxReceiveBufferPerStream != xhttpWindow || *o.DownloadSettings.MaxReceiveBufferPerStream != xhttpWindow {
		t.Fatal("window")
	}
}

func TestXHTTPRestore(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	link := xhttpURI + "&mode=stream-up&extra=" + url.QueryEscape(`{"downloadSettings":{"address":"down.example.org","port":8443,"security":"tls","tlsSettings":{"serverName":"example.com"}},"xmux":{"maxConcurrency":"4"}}`) + "#demo"
	v := api(t, a, "/preview", request{YAML: link}, 200)
	pol := policy{Enabled: true, Mode: "community", Builtin: true, Choice: "demo"}
	api(t, a, "/save", request{Ticket: v["Ticket"].(string), Policy: pol}, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	data, _ := json.Marshal(api(t, b, "/status", nil, 200))
	if strings.Contains(string(data), "down.example.org") || strings.Contains(string(data), "00000000-") || b.saved.Policy != pol || len(b.saved.Catalog.Items) != 1 {
		t.Fatal("restore")
	}
	n := b.saved.Catalog.Items[0]
	if n["xhttp-opts"].(node)["download-settings"].(node)["server"] != "down.example.org" || checkXHTTP(n) != "" {
		t.Fatal("split settings lost")
	}
}
