package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	O "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/transport/xhttp"
	"golang.org/x/net/http/httpguts"
)

// The upstream share-link converter silently ignores malformed extra JSON.
// Reject it before a partial configuration can be saved.
func prepareXHTTPLink(line []byte, n node) bool {
	u, err := url.Parse(string(line))
	if err != nil {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["extra"]) > 1 {
		return false
	}
	switch strings.ToLower(q.Get("security")) {
	case "reality":
		if q.Get("pbk") == "" {
			return false
		}
	case "", "none", "tls":
		// ConvertsV2Ray synthesizes a Chrome fingerprint, which negotiates
		// h2 even on an HTTP/1.1-only transport. Respect explicit fp values.
		if q.Get("alpn") == "http/1.1" && q.Get("fp") == "" {
			delete(n, "client-fingerprint")
		}
	default:
		return false
	}
	if extra := q.Get("extra"); extra != "" {
		var obj node
		if json.Unmarshal([]byte(extra), &obj) != nil || obj == nil {
			return false
		}
		if !sbKeys(obj, "headers noGRPCHeader xPaddingBytes scMaxEachPostBytes scMinPostsIntervalMs xmux downloadSettings") {
			return false
		}
		opts, ok := n["xhttp-opts"].(node)
		if !ok {
			return false
		}
		// The upstream converter recognizes only numeric sc* fields. Keep
		// ranges and integer values stable across JSON persistence too.
		for src, dst := range map[string]string{"scMaxEachPostBytes": "sc-max-each-post-bytes", "scMinPostsIntervalMs": "sc-min-posts-interval-ms", "xPaddingBytes": "x-padding-bytes"} {
			if v, exists := obj[src]; exists {
				opts[dst] = xhttpNumber(v)
			}
		}
		if ds, exists := obj["downloadSettings"]; exists {
			d, ok := ds.(node)
			if !ok || opts["download-settings"] == nil || (d["network"] != nil && d["network"] != "xhttp") ||
				(d["security"] != nil && d["security"] != "tls") {
				return false
			}
		}
	}
	return true
}

const (
	xhttpInvalid   = "XHTTP 参数无效或超出路由器支持范围"
	xhttpTransport = "XHTTP 仅支持 VLESS，需使用 network: xhttp 且不启用 Vision"
	xhttpALPN      = "XHTTP 支持 HTTP/2，或不带客户端指纹的 HTTP/1.1 packet-up，暂不支持 HTTP/3"
	xhttpSplit     = "XHTTP 下载配置无效，请检查下载地址、TLS 和分离模式"
	xhttpWindow    = 256 << 10
)

func xhttpNumber(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func xhttpRange(v any, minVal, maxVal int) bool {
	r, e := xhttp.ParseRange(xhttpNumber(v), "")
	return e == nil && r.Min >= minVal && r.Max <= maxVal
}

func xhttpReuse(v any) bool {
	m, ok := v.(node)
	if !ok {
		return false
	}
	for k, val := range m {
		switch k {
		case "max-concurrency", "max-connections", "c-max-reuse-times", "h-max-request-times", "h-max-reusable-secs":
			if !xhttpRange(val, 0, 10000000) {
				return false
			}
		case "h-keep-alive-period":
			x, e := strconv.Atoi(fmt.Sprint(val))
			if e != nil || x < 0 || x > 86400 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func xhttpProtocol(v any, mode string, fp any) bool {
	if v == nil {
		return true
	}
	var alpn []string
	switch a := v.(type) {
	case []string:
		alpn = a
	case []any:
		for _, s := range a {
			p, ok := s.(string)
			if !ok {
				return false
			}
			alpn = append(alpn, p)
		}
	case string:
		alpn = []string{a}
	default:
		return false
	}
	// Mihomo selects HTTP/1.1 only for a singleton ALPN list.
	if len(alpn) == 1 && alpn[0] == "http/1.1" {
		return (mode == "packet-up" || mode == "auto" || mode == "") && (fp == nil || fp == "" || fp == "none")
	}
	return len(alpn) == 0 || (alpn[0] == "h2" && (len(alpn) == 1 || (len(alpn) == 2 && alpn[1] == "http/1.1")))
}

func xhttpCommon(m node) bool {
	for _, k := range []string{"path", "host", "servername", "client-fingerprint"} {
		if v, ok := m[k]; ok {
			s, ok := v.(string)
			if !ok || (k == "host" && s != "" && !httpguts.ValidHostHeader(s)) {
				return false
			}
		}
	}
	if v, ok := m["headers"]; ok {
		h, ok := v.(node)
		if !ok || len(h) > 32 {
			return false
		}
		for k, val := range h {
			s, ok := val.(string)
			if !ok || !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(s) {
				return false
			}
		}
	}
	if v, ok := m["reuse-settings"]; ok && !xhttpReuse(v) {
		return false
	}
	if v, ok := m["max-receive-buffer-per-stream"]; ok {
		x, e := strconv.Atoi(xhttpNumber(v))
		if e != nil || x < 0 || x > 2147483647 {
			return false
		}
	}
	return true
}

// The download transport is a second dial target. Allow only the fields we
// can validate, and keep both legs on the plugin's public-address dialer.
func xhttpDownload(v any, n node, mode string) bool {
	d, ok := v.(node)
	if !ok || mode == "stream-one" || !sbKeys(d, "host path headers server port tls servername client-fingerprint alpn reuse-settings max-receive-buffer-per-stream") || !xhttpCommon(d) {
		return false
	}
	alpn, fp := d["alpn"], d["client-fingerprint"]
	if alpn == nil {
		alpn = n["alpn"]
	}
	if fp == nil {
		fp = n["client-fingerprint"]
	}
	if !xhttpProtocol(alpn, mode, fp) {
		return false
	}
	if s, exists := d["server"]; exists {
		host, ok := s.(string)
		if !ok {
			return false
		}
		if ip, e := netip.ParseAddr(host); e == nil {
			if !public(ip) {
				return false
			}
		} else if !hostname(host) {
			return false
		}
	}
	if p, exists := d["port"]; exists {
		port, e := strconv.Atoi(fmt.Sprint(p))
		if e != nil || port < 1 || port > 65535 {
			return false
		}
	}
	if tls, exists := d["tls"]; exists && tls != true {
		return false
	}
	return n["reality-opts"] == nil || d["servername"] == nil
}

func checkXHTTP(n node) string {
	if n["type"] != "vless" || n["network"] != "xhttp" || (n["flow"] != nil && n["flow"] != "") {
		return xhttpTransport
	}
	if id, ok := n["uuid"].(string); !ok || id == "" {
		return xhttpInvalid
	}
	opts, ok := n["xhttp-opts"].(node)
	if !ok && n["xhttp-opts"] != nil {
		return xhttpInvalid
	}
	if !sbKeys(opts, "host path mode headers no-grpc-header x-padding-bytes sc-max-each-post-bytes sc-min-posts-interval-ms reuse-settings max-receive-buffer-per-stream download-settings") || !xhttpCommon(opts) {
		return xhttpInvalid
	}
	mode, ok := opts["mode"].(string)
	if !ok && opts["mode"] != nil {
		return xhttpInvalid
	}
	switch mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
	default:
		return "XHTTP 模式不支持，请使用 auto、packet-up、stream-up 或 stream-one"
	}
	if !xhttpProtocol(n["alpn"], mode, n["client-fingerprint"]) {
		return xhttpALPN
	}
	if v, ok := opts["no-grpc-header"]; ok && v != true && v != false {
		return xhttpInvalid
	}
	if v, ok := opts["x-padding-bytes"]; ok && !xhttpRange(v, 0, 8192) {
		return xhttpInvalid
	}
	if v, ok := opts["sc-max-each-post-bytes"]; ok && !xhttpRange(v, 1, 1<<20) {
		return xhttpInvalid
	}
	if v, ok := opts["sc-min-posts-interval-ms"]; ok && !xhttpRange(v, 0, 10000) {
		return xhttpInvalid
	}
	if d, ok := opts["download-settings"]; ok && !xhttpDownload(d, n, mode) {
		return xhttpSplit
	}
	return ""
}

// Limit HTTP/2 flow control on this memory tier, including the separate
// download transport. Never mutate the stored subscription.
func limitXHTTP(o *O.XHTTPOptions) {
	if o.MaxReceiveBufferPerStream < 65536 || o.MaxReceiveBufferPerStream > xhttpWindow {
		o.MaxReceiveBufferPerStream = xhttpWindow
	}
	if d := o.DownloadSettings; d != nil {
		if p := d.MaxReceiveBufferPerStream; p != nil && (*p < 65536 || *p > xhttpWindow) {
			*p = xhttpWindow
		}
	}
}
