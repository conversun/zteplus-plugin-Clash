package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"go.yaml.in/yaml/v3"
)

const maxSource = 384 << 10

// Manual or opt-in scheduled HTTPS checks use a separate, short-lived adapter.
func (a *app) probe(ctx context.Context, n node) (map[string]int64, error) {
	p, e := makeProxy(n, a.dial)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	started := time.Now()
	const target = "www.gstatic.com"
	c, e := p.DialContext(ctx, &C.Metadata{Host: target, DstPort: 443, NetWork: C.TCP, Type: C.REDIR})
	if e != nil {
		return nil, transportError(e, "节点连接或认证失败，请检查节点参数与网络")
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	link := tls.Client(c, &tls.Config{ServerName: target, RootCAs: ca.GetCertPool(), MinVersion: tls.VersionTLS12})
	if e = link.HandshakeContext(ctx); e != nil {
		return nil, transportError(e, "测试站点 TLS 握手失败，请检查节点连接")
	}
	if _, e = io.WriteString(link, "GET /generate_204 HTTP/1.1\r\nHost: "+target+"\r\nConnection: close\r\n\r\n"); e != nil {
		return nil, errors.New("测试请求未发送成功")
	}
	var prefix [13]byte
	if _, e = io.ReadFull(link, prefix[:]); e != nil || !strings.HasPrefix(string(prefix[:]), "HTTP/1.1 204 ") {
		return nil, errors.New("测试站点未返回 204，请尝试其他节点")
	}
	return map[string]int64{"Millis": time.Since(started).Milliseconds()}, nil
}

type node = map[string]any
type catalog struct {
	Items   []node
	Skipped int
}
type serverDialer struct{ resolver *net.Resolver }

var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func (d serverDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !strings.HasPrefix(network, "tcp") {
		return nil, errors.New("invalid address")
	}
	ips, err := d.resolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	lastErr := errNoPublicIP
	for _, ip := range ips {
		if !public(ip) {
			continue
		}
		c, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.Unmap().String(), port))
		if e == nil {
			return c, nil
		}
		lastErr = e
	}
	return nil, lastErr
}
func (serverDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.New("TCP only")
}

func fetch(ctx context.Context, addr string, d serverDialer, quota *usage) ([]byte, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || len(addr) > 4096 || u.Fragment != "" {
		return nil, errors.New("仅支持 HTTPS 订阅地址")
	}
	tr := &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: ca.GetCertPool(), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
	client := http.Client{Transport: tr, Timeout: 16 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" || r.URL.User != nil || !strings.EqualFold(r.URL.Host, u.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, errors.New("订阅地址格式错误")
	}
	req.Header.Set("User-Agent", "clash.meta/1.19.35 (LanRoute)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, transportError(err, "直连订阅失败，请检查 HTTPS 服务或改用本地 YAML")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("订阅返回 HTTP %d，请改用最终 HTTPS 地址或导入文件", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSource+1))
	if err != nil {
		return nil, errors.New("订阅读取失败")
	}
	if quota != nil {
		*quota = readUsage(resp.Header.Get("Subscription-Userinfo"))
	}
	return data, nil
}

var allowed = map[string]bool{}

func init() {
	for _, key := range strings.Fields("name type server port username password cipher uuid alterId tls servername sni alpn flow encryption network client-fingerprint fingerprint ws-opts grpc-opts reality-opts http-opts h2-opts plugin plugin-opts headers") {
		allowed[key] = true
	}
}
func validTree(v any, level int) bool {
	if level > 6 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
			if strings.Contains(k, "certificate") || strings.Contains(k, "private-key") || strings.Contains(k, "skip-cert") || strings.Contains(k, "file") || !validTree(val, level+1) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !validTree(item, level+1) {
				return false
			}
		}
	case string:
		return len(x) <= 4096 && !strings.ContainsAny(x, "\r\n\x00")
	case bool, int, uint64, float64, nil:
		return true
	default:
		return false
	}
	return true
}
func parseCatalog(raw []byte) (catalog, error) {
	var out catalog
	if len(raw) > maxSource {
		return out, errors.New("配置超过 384 KiB，请只保留 proxies 部分")
	}
	var doc struct{ Proxies []map[string]any }
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Proxies) == 0 {
		return out, errors.New("没有找到 Clash YAML 的 proxies 节点列表，暂不支持 providers 或 Base64 链接集合")
	}
	if len(doc.Proxies) > 512 {
		return out, errors.New("节点超过 512 个，请先精简")
	}
	seen := map[string]bool{}
	for _, n := range doc.Proxies {
		out.Skipped++
		kind, _ := n["type"].(string)
		name, _ := n["name"].(string)
		server, _ := n["server"].(string)
		port, err := strconv.Atoi(fmt.Sprint(n["port"]))
		if name == "" || len(name) > 180 || seen[name] || err != nil || port < 1 || port > 65535 || !hostname(server) {
			continue
		}
		if ip, e := netip.ParseAddr(server); e == nil && !public(ip) {
			continue
		}
		switch kind {
		case "ss", "trojan", "vmess", "vless", "http", "socks5", "anytls":
		default:
			continue
		}
		if plug := n["plugin"]; plug != nil && plug != "" && plug != "obfs" && plug != "v2ray-plugin" {
			continue
		}
		if network := n["network"]; network != nil && network != "" && network != "ws" && network != "tcp" && network != "grpc" && network != "http" && network != "h2" {
			continue
		}
		if n["dialer-proxy"] != nil || n["private-key"] != nil || n["certificate"] != nil {
			continue
		}
		for k := range n {
			if !allowed[k] {
				delete(n, k)
			}
		}
		if !validTree(n, 0) {
			continue
		}
		n["port"] = port
		if kind == "vmess" {
			if n["alterId"] == nil {
				n["alterId"] = 0
			}
			if n["cipher"] == nil {
				n["cipher"] = "auto"
			}
		}
		out.Items = append(out.Items, n)
		seen[name] = true
		out.Skipped--
	}
	if len(out.Items) == 0 {
		return out, errors.New("未找到支持的节点，请检查协议、名称、服务器和端口")
	}
	return out, nil
}

func makeProxy(n node, d C.Dialer) (proxy C.ProxyAdapter, err error) {
	bad := errors.New("节点参数无效或传输方式不兼容，请换一个节点")
	defer func() {
		if recover() != nil {
			proxy = nil
			err = bad
		}
	}()
	b := O.BasicOption{DialerForAPI: d}
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	switch n["type"] {
	case "ss":
		var v O.ShadowSocksOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewShadowSocks(v)
	case "trojan":
		var v O.TrojanOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewTrojan(v)
	case "vmess":
		var v O.VmessOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewVmess(v)
	case "vless":
		var v O.VlessOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewVless(v)
	case "socks5":
		var v O.Socks5Option
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewSocks5(v)
	case "http":
		var v O.HttpOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewHttp(v)
	case "anytls":
		var v O.AnyTLSOption
		if decoder.Decode(n, &v) != nil {
			return nil, bad
		}
		v.BasicOption = b
		proxy, err = O.NewAnyTLS(v)
	default:
		return nil, bad
	}
	if err != nil {
		return nil, bad
	}
	return proxy, nil
}
