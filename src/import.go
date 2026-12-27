package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/metacubex/mihomo/common/convert"
	"go.yaml.in/yaml/v3"
)

// Do not build a YAML tree for megabytes of rules we never use. Only
// accept a simple root-level block in the large-file path.
const yamlBudget = 512 << 10

func proxyBlock(raw []byte) ([]byte, error) {
	var block []byte
	start := -1
	started := false
	for off := 0; off < len(raw); {
		line, _, _ := bytes.Cut(raw[off:], []byte("\n"))
		pos := off
		off += len(line) + 1
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' || line[0] == '#' || line[0] == '\r' {
			continue
		}
		// As with yaml.Unmarshal, read the first document only. A top-level
		// bare dash is an indentless sequence item, not a mapping key.
		token := bytes.TrimSpace(line)
		if len(token) == 0 {
			continue
		}
		marker, _, _ := bytes.Cut(token, []byte("#"))
		marker = bytes.TrimSpace(marker)
		if bytes.Equal(marker, []byte("---")) && !started {
			started = true
			continue
		}
		if bytes.Equal(marker, []byte("---")) || bytes.Equal(marker, []byte("...")) {
			raw = raw[:pos]
			break
		}
		started = true
		if line[0] == '-' && (len(line) == 1 || line[1] == ' ' || line[1] == '\t' || line[1] == '\r') {
			continue
		}
		if start >= 0 {
			block = raw[start:pos]
			start = -1
		}
		key, _, has := bytes.Cut(line, []byte(":"))
		if has && bytes.Equal(bytes.TrimSpace(key), []byte("proxies")) {
			if block != nil {
				return nil, errors.New("发现多个 proxies 配置段")
			}
			start = pos
		}
	}
	if start >= 0 {
		block = raw[start:]
	}
	if len(block) == 0 || len(block) > yamlBudget {
		return nil, errors.New("大型 YAML 需要独立的顶层 proxies 段，节点部分上限 512 KiB")
	}
	return block, nil
}

// Parse each link independently. One malformed entry must not discard its
// neighbors. Do not derive the persisted selection from list position.
func parseLink(line []byte) (entry node) {
	defer func() {
		if recover() != nil {
			entry = nil
		}
	}()
	data, e := convert.ConvertsV2Ray(line)
	if e != nil || len(data) != 1 {
		return nil
	}
	n := data[0]
	if n["type"] == "hysteria2" {
		// Mihomo parses multi-port authorities. PassWall also accepts mport.
		body, _, _ := strings.Cut(string(line), "#")
		_, query, _ := strings.Cut(body, "?")
		values, err := url.ParseQuery(query)
		if err != nil {
			return nil
		}
		for _, pair := range [][2]string{{"mport", "ports"}, {"hopinterval", "hop-interval"}, {"hop-interval", "hop-interval"}} {
			if x := values[pair[0]]; x != nil {
				if len(x) != 1 {
					return nil
				}
				if x[0] == "" {
					continue // An empty template field must not erase authority ports.
				}
				if n[pair[1]] != nil && n[pair[1]] != x[0] {
					return nil
				}
				n[pair[1]] = x[0]
			}
		}
	}
	if n["network"] == "xhttp" && !prepareXHTTPLink(line, n) {
		return nil
	}
	if name, _ := n["name"].(string); name == "" {
		n["name"] = endpointName(n["type"], n["server"], n["port"])
	}
	return n
}

func endpointName(kind, server, port any) string {
	id := sha256.Sum256([]byte(fmt.Sprintf("%v|%v|%v", kind, server, port)))
	return fmt.Sprintf("%s-%x", kind, id[:6])
}

func decodeSource(raw []byte, out *catalog) (entries []node, skipped int, err error) {
	defer func() {
		if recover() != nil {
			entries = nil
			err = errors.New("无法解析订阅，请检查节点链接格式")
		}
	}()
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(raw) == 0 {
		return nil, 0, errors.New("订阅为空")
	}
	if !bytes.Contains(raw, []byte(":")) {
		if bytes.ContainsAny(raw, "-_") {
			raw = bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("-"), []byte("+")), []byte("_"), []byte("/"))
		}
		raw = bytes.TrimSpace(convert.DecodeBase64(raw))
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(raw) > 0 && raw[0] == '{' {
		if nodes, recognized, e := singBoxSource(raw, out); recognized {
			return nodes, 0, e
		}
	}
	first, rest, _ := bytes.Cut(raw, []byte("\n"))
	for bytes.HasPrefix(first, []byte("#")) && len(rest) > 0 {
		first, rest, _ = bytes.Cut(bytes.TrimSpace(rest), []byte("\n"))
	}
	scheme, _, ok := bytes.Cut(first, []byte("://"))
	if ok && len(scheme) < 24 && !bytes.ContainsAny(scheme, " \t:#") {
		if len(raw) > yamlBudget {
			return nil, 0, errors.New("节点链接内容上限 512 KiB")
		}
		var links []node
		var total int
		for len(raw) > 0 {
			var line []byte
			line, raw, _ = bytes.Cut(raw, []byte("\n"))
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			total++
			if total > maxNodes {
				return nil, 0, errors.New("节点链接超过 512 条")
			}
			protocol, _, ok := strings.Cut(string(line), "://")
			if !ok || len(line) > 16384 {
				continue
			}
			protocol = strings.ToLower(protocol)
			switch protocol {
			case "ss", "trojan", "vmess", "vless", "socks", "socks5", "anytls", "hysteria2", "hy2", "tuic", "http", "https":
			default:
				continue
			}
			if protocol == "http" || protocol == "https" {
				u, e := url.Parse(string(line))
				if e != nil || u.Port() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
					continue
				}
			}
			if n := parseLink(line); n != nil {
				links = append(links, n)
			}
		}
		if len(links) == 0 {
			return nil, 0, errors.New("未识别到支持的节点链接。订阅网址请使用在线订阅入口")
		}
		return links, total - len(links), nil
	}
	if len(raw) > yamlBudget {
		raw, err = proxyBlock(raw)
		if err != nil {
			return nil, 0, err
		}
	}
	var doc struct{ Proxies []node }
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Proxies) == 0 {
		return nil, 0, errors.New("请使用含 proxies 的 Clash YAML、含 outbounds 的 sing-box JSON、节点链接或 Base64 列表")
	}
	return doc.Proxies, 0, nil
}
