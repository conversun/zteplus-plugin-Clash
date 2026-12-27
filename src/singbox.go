package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Decode only the outbound array. The enclosing document may contain large
// DNS and routing lists which must never be applied to the router.
type sbList struct {
	present bool
	entries []node
	skipped int
	notes   map[string]int
}

func (list *sbList) UnmarshalJSON(raw []byte) error {
	if list.present {
		return errors.New("sing-box 配置包含重复的 outbounds")
	}
	list.present = true
	if len(raw) > yamlBudget {
		return errors.New("sing-box 的 outbounds 段上限 512 KiB")
	}
	if len(raw) == 0 || raw[0] != '[' {
		return errors.New("sing-box 的 outbounds 必须是数组")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, err := dec.Token()
	if err != nil {
		return errors.New("无法读取 sing-box 节点列表")
	}
	list.notes = map[string]int{}
	var item json.RawMessage
	for dec.More() {
		if len(list.entries)+list.skipped >= maxNodes {
			return errors.New("sing-box 出站条目超过 512 个，请精简后再试")
		}
		if dec.Decode(&item) != nil {
			return errors.New("无法读取 sing-box 出站条目")
		}
		var src node
		if len(item) > 16384 || json.Unmarshal(item, &src) != nil || src == nil {
			list.notes["出站格式无效或超过 16 KiB"]++
			list.skipped++
			continue
		}
		n, reason := singBoxNode(src)
		if reason != "" {
			list.skipped++
			list.notes[reason]++
			continue
		}
		list.entries = append(list.entries, n)
	}
	return nil
}

func singBoxSource(raw []byte, out *catalog) ([]node, bool, error) {
	var doc struct {
		Outbounds sbList
		Proxies   json.RawMessage
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		if doc.Outbounds.present {
			return nil, true, err
		}
		if bytes.Contains(raw, []byte("\"outbounds\"")) {
			return nil, true, errors.New("sing-box JSON 格式无效，请检查引号、逗号和括号")
		}
		return nil, false, nil // Preserve flow-style Clash YAML.
	}
	l := doc.Outbounds
	if !l.present {
		return nil, false, nil
	}
	if doc.Proxies != nil {
		return nil, true, errors.New("请分别导入 Clash proxies 和 sing-box outbounds")
	}
	if !utf8.Valid(raw) {
		return nil, true, errors.New("sing-box 配置需要 UTF-8 编码")
	}
	out.SingBox = true
	out.Skipped = l.skipped
	out.Notes = l.notes
	if len(l.entries) == 0 {
		reason := "未找到可导入的代理节点"
		for k, v := range l.notes {
			if v == l.skipped {
				reason = k
			}
		}
		return nil, true, fmt.Errorf("sing-box 未导入节点（%s）", reason)
	}
	return l.entries, true, nil
}

func sbString(v any) string { s, _ := v.(string); return s }
func sbInt(v any, max int) (int, bool) {
	x, ok := v.(float64)
	return int(x), ok && x >= 0 && x <= float64(max) && x == float64(int(x))
}

// Never pass unknown options through to a Mihomo adapter.
func sbKeys(m node, keys string) bool {
	for k := range m {
		if k == "" || strings.Contains(k, " ") || !strings.Contains(" "+keys+" ", " "+k+" ") {
			return false
		}
	}
	return true
}
func sbStrings(x any) ([]string, bool) {
	if s, ok := x.(string); ok {
		return []string{s}, s != ""
	}
	a, ok := x.([]any)
	if !ok {
		return nil, false
	}
	var values []string
	for _, v := range a {
		s := sbString(v)
		if s == "" {
			return nil, false
		}
		values = append(values, s)
	}
	return values, true
}
func sbHops(s node) (string, string, int, bool) {
	var parts []string
	if v, present := s["server_ports"]; present {
		var ok bool
		parts, ok = sbStrings(v)
		if !ok || len(parts) > 28 {
			return "", "", 0, false
		}
	}
	for i, part := range parts {
		if strings.TrimSpace(part) == "" {
			return "", "", 0, false
		}
		parts[i] = strings.ReplaceAll(part, ":", "-")
	}
	interval := ""
	for _, key := range []string{"hop_interval", "hop_interval_max"} {
		if v := s[key]; v != nil && v != "" {
			d, err := time.ParseDuration(sbString(v))
			if len(parts) == 0 || err != nil || d <= 0 || d%time.Second != 0 || key == "hop_interval_max" && interval == "" {
				return "", "", 0, false
			}
			if interval != "" {
				interval += "-"
			}
			interval += strconv.FormatInt(int64(d/time.Second), 10)
		}
	}
	if len(parts) == 0 {
		// Some templates emit [] for a fixed port. The caller checks server_port.
		return "", "", 0, true
	}
	return hopSettings(node{"type": "hysteria2", "ports": strings.Join(parts, ","), "hop-interval": interval})
}

func sbHeaders(v any) (node, bool) {
	headers, ok := v.(node)
	if !ok {
		return nil, false
	}
	result := node{}
	for k, value := range headers {
		values, ok := sbStrings(value)
		if !ok || len(values) != 1 || k == "" || strings.ContainsAny(k, ": \t\r\n\x00") {
			return nil, false
		}
		result[k] = values[0]
	}
	return result, true
}

const sbInvalid = "sing-box 节点参数无效"
const sbUnsupported = "不支持的 sing-box 出站选项"

func singBoxNode(s node) (node, string) {
	kind := sbString(s["type"])
	switch kind {
	case "selector", "urltest", "direct", "block", "dns":
		return nil, "已跳过策略组或内置出站"
	case "socks":
		kind = "socks5"
	case "shadowsocks":
		kind = "ss"
	case "http", "vmess", "vless", "trojan", "anytls", "tuic", "hysteria2":
	default:
		return nil, "不支持的协议"
	}
	if s["detour"] != nil && s["detour"] != "" {
		return nil, "不支持链式出站 detour"
	}
	if v := s["multiplex"]; v != nil {
		m, ok := v.(node)
		if !ok || m["enabled"] != false {
			return nil, "不支持启用 multiplex 的出站"
		}
	}
	if v := s["network"]; v != nil && v != "" {
		networks, ok := sbStrings(v)
		tcp := false
		for _, x := range networks {
			if x == "tcp" {
				tcp = true
			}
		}
		if !ok || !tcp {
			return nil, "出站未启用 TCP"
		}
	}
	server := sbString(s["server"])
	port, ok := sbInt(s["server_port"], 65535)
	var ports, interval string
	if kind == "hysteria2" {
		var first int
		var valid bool
		ports, interval, first, valid = sbHops(s)
		if !valid {
			return nil, badHops
		}
		if first != 0 && (s["server_port"] == nil || ok && port == 0) {
			port, ok = first, true
		}
	}
	if !ok || port == 0 || server == "" {
		return nil, sbInvalid
	}
	name := sbString(s["tag"])
	if s["tag"] != nil && name == "" && s["tag"] != "" {
		return nil, sbInvalid
	}
	if name == "" {
		name = endpointName(kind, server, port)
	}
	n := node{"type": kind, "name": name, "server": server, "port": port}
	keys := "type tag server server_port network detour multiplex"
	if kind != "socks5" && kind != "ss" {
		keys += " tls"
	}
	switch kind {
	case "socks5", "http":
		keys += " username password"
		if kind == "socks5" {
			keys += " version"
			if v := s["version"]; v != nil && v != "" && v != "5" && v != float64(5) {
				return nil, "仅支持 SOCKS5"
			}
		} else {
			keys += " headers"
			if v := s["headers"]; v != nil {
				h, ok := sbHeaders(v)
				if !ok {
					return nil, sbInvalid
				}
				n["headers"] = h
			}
		}
		for _, k := range []string{"username", "password"} {
			if v := s[k]; v != nil {
				str, ok := v.(string)
				if !ok {
					return nil, sbInvalid
				}
				n[k] = str
			}
		}
	case "vmess", "vless":
		keys += " uuid transport packet_encoding"
		if sbString(s["uuid"]) == "" {
			return nil, sbInvalid
		}
		n["uuid"] = s["uuid"]
		if kind == "vmess" {
			keys += " security alter_id global_padding authenticated_length"
			if v := s["security"]; v != nil && v != "" {
				if sbString(v) == "" {
					return nil, sbInvalid
				}
				n["cipher"] = v
			}
			if v := s["alter_id"]; v != nil {
				x, ok := sbInt(v, 65535)
				if !ok {
					return nil, sbInvalid
				}
				n["alterId"] = x
			}
			for _, k := range []string{"global_padding", "authenticated_length"} {
				if v := s[k]; v != nil {
					b, ok := v.(bool)
					if !ok {
						return nil, sbInvalid
					}
					n[strings.ReplaceAll(k, "_", "-")] = b
				}
			}
		} else {
			keys += " flow"
			if v := s["flow"]; v != nil && v != "" {
				if v != "xtls-rprx-vision" {
					return nil, sbUnsupported
				}
				n["flow"] = v
			}
		}
	default:
		keys += " password"
		if sbString(s["password"]) == "" {
			return nil, sbInvalid
		}
		n["password"] = s["password"]
		switch kind {
		case "ss":
			keys += " method"
			if sbString(s["method"]) == "" {
				return nil, sbInvalid
			}
			n["cipher"] = s["method"]
		case "trojan":
			keys += " transport"
		case "tuic":
			keys += " uuid congestion_control udp_relay_mode"
			n["uuid"] = s["uuid"]
			if v := s["congestion_control"]; v != nil && v != "" {
				if v != "bbr" && v != "cubic" && v != "new_reno" {
					return nil, sbUnsupported
				}
				n["congestion-controller"] = v
			}
			if v := s["udp_relay_mode"]; v != nil && v != "" {
				if v != "native" && v != "quic" {
					return nil, sbUnsupported
				}
				n["udp-relay-mode"] = v
			}
		case "hysteria2":
			keys += " up_mbps down_mbps obfs server_ports hop_interval hop_interval_max"
			if ports != "" {
				n["ports"] = ports
				if interval != "" {
					n["hop-interval"] = interval
				}
			}
			for _, key := range []string{"up", "down"} {
				if v := s[key+"_mbps"]; v != nil {
					mb, ok := sbInt(v, 1000000)
					if !ok {
						return nil, sbInvalid
					}
					if mb > 0 {
						n[key] = fmt.Sprintf("%d Mbps", mb)
					}
				}
			}
			if v := s["obfs"]; v != nil {
				o, ok := v.(node)
				if !ok || !sbKeys(o, "type password") || o["type"] != "salamander" || sbString(o["password"]) == "" {
					return nil, sbUnsupported
				}
				n["obfs"] = "salamander"
				n["obfs-password"] = o["password"]
			}
		}
	}
	if !sbKeys(s, keys) {
		return nil, sbUnsupported
	}
	if !sbTLS(n, s["tls"]) {
		return nil, "不兼容的 TLS 或证书配置"
	}
	if !sbTransport(n, s["transport"]) {
		return nil, "不兼容的传输方式"
	}
	return n, ""
}

func sbTLS(n node, raw any) bool {
	kind := n["type"]
	intrinsic := kind == "trojan" || kind == "anytls" || kind == "tuic" || kind == "hysteria2"
	if raw == nil {
		return kind != "trojan" && n["flow"] == nil
	}
	t, ok := raw.(node)
	if !ok || !sbKeys(t, "enabled server_name alpn insecure utls reality disable_sni ech") {
		return false
	}
	if t["enabled"] != true {
		if intrinsic || n["flow"] != nil || t["enabled"] != false || !sbKeys(t, "enabled server_name alpn insecure disable_sni") {
			return false
		}
		// Some converters emit zero values even for disabled TLS.
		for _, key := range []string{"insecure", "disable_sni"} {
			if t[key] != nil && t[key] != false {
				return false
			}
		}
		if t["server_name"] != nil && t["server_name"] != "" {
			return false
		}
		alpn, ok := t["alpn"].([]any)
		return t["alpn"] == nil || (ok && len(alpn) == 0)
	}
	if t["disable_sni"] != nil && t["disable_sni"] != false {
		return false
	}
	if !intrinsic {
		n["tls"] = true
	}
	if v := t["insecure"]; v != nil {
		flag, ok := v.(bool)
		if !ok {
			return false
		}
		if flag {
			n["skip-cert-verify"] = true
		}
	}
	if v := t["server_name"]; v != nil && v != "" {
		if sbString(v) == "" {
			return false
		}
		if kind == "vmess" || kind == "vless" {
			n["servername"] = v
		} else {
			n["sni"] = v
		}
	}
	if v := t["alpn"]; v != nil {
		a, ok := sbStrings(v)
		if !ok {
			return false
		}
		if len(a) > 0 {
			if kind == "http" {
				return false
			}
			n["alpn"] = a
		}
	}
	for _, key := range []string{"utls", "reality", "ech"} {
		if t[key] == nil {
			continue
		}
		opts, ok := t[key].(node)
		if !ok {
			return false
		}
		if opts["enabled"] == false {
			continue
		}
		if opts["enabled"] != true {
			return false
		}
		switch key {
		case "utls":
			if kind != "vmess" && kind != "vless" && kind != "trojan" && kind != "anytls" || !sbKeys(opts, "enabled fingerprint") {
				return false
			}
			fp := sbString(opts["fingerprint"])
			if fp == "" {
				fp = "chrome"
			}
			n["client-fingerprint"] = fp
		case "reality":
			if kind != "vless" && kind != "vmess" && kind != "trojan" || !sbKeys(opts, "enabled public_key short_id") || sbString(opts["public_key"]) == "" {
				return false
			}
			if opts["short_id"] != nil {
				if _, ok := opts["short_id"].(string); !ok {
					return false
				}
			}
			n["reality-opts"] = node{"public-key": opts["public_key"], "short-id": sbString(opts["short_id"])}
			if n["client-fingerprint"] == nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func sbTransport(n node, raw any) bool {
	if raw == nil {
		return true
	}
	t, ok := raw.(node)
	if !ok || n["flow"] != nil {
		return false
	}
	switch t["type"] {
	case "ws":
		if !sbKeys(t, "type path headers max_early_data early_data_header_name") {
			return false
		}
		ws := node{}
		if v := t["headers"]; v != nil {
			h, ok := sbHeaders(v)
			if !ok {
				return false
			}
			ws["headers"] = h
		}
		for _, k := range []string{"path", "early_data_header_name"} {
			if v := t[k]; v != nil {
				s, ok := v.(string)
				if !ok {
					return false
				}
				ws[strings.ReplaceAll(k, "_", "-")] = s
			}
		}
		if v := t["max_early_data"]; v != nil {
			size, ok := sbInt(v, 65535)
			if !ok {
				return false
			}
			ws["max-early-data"] = size
		}
		n["network"] = "ws"
		n["ws-opts"] = ws
	case "grpc":
		if !sbKeys(t, "type service_name") || sbString(t["service_name"]) == "" {
			return false
		}
		n["network"] = "grpc"
		n["grpc-opts"] = node{"grpc-service-name": t["service_name"]}
	default:
		return false
	}
	return true
}
