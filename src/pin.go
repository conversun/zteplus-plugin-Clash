package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/metacubex/mihomo/component/ca"
)

// Keep local trust decisions separate from subscription-controlled fields.
type certBinding struct {
	Endpoint    string
	Fingerprint string
}

var errBindingChanged = errors.New("已绑定证书的节点消失或端点变更，请核实来源。若确认更换，请先清除该节点的手动绑定")
var errFingerprint = errors.New("证书指纹须为 SHA-256 的 64 位十六进制值，可用冒号分隔")

func fingerprint(raw string) (string, error) {
	if _, err := ca.NewFingerprintVerifier(raw, nil); err != nil {
		return "", errFingerprint
	}
	return strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, ":", ""))), nil
}

// Mihomo's TLS name key varies by adapter. Never mutate shared catalog maps.
func tlsNode(n node) node {
	primary, alias := "sni", "servername"
	switch n["type"] {
	case "vless", "vmess":
		primary, alias = alias, primary
	case "trojan", "anytls", "http", "hysteria2", "tuic":
	default:
		return n
	}
	if (n[primary] == nil || n[primary] == "") && n[alias] != nil && n[alias] != "" {
		n = maps.Clone(n)
		n[primary] = n[alias]
	}
	return n
}

func supportsPin(n node) bool {
	if n["reality-opts"] != nil {
		return false
	}
	if opts, ok := n["xhttp-opts"].(node); ok && opts["download-settings"] != nil {
		return false
	}
	switch n["type"] {
	case "hysteria2", "tuic", "trojan", "anytls":
		return true
	case "vless", "vmess", "http", "socks5":
		return n["tls"] == true
	}
	return false
}

func pinEndpoint(n node) string {
	// Include transport fields which can affect the implicit TLS name.
	fields := []any{n["type"], n["server"], fmt.Sprint(n["port"]), n["sni"], n["servername"], n["network"], n["ws-opts"], n["xhttp-opts"], n["grpc-opts"], n["h2-opts"]}
	if opts := n["http-opts"]; opts != nil {
		fields = append(fields, opts)
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return ""
	}
	return ca.CalculateFingerprint(data)
}

// Only the existing, locally saved catalog can supply missing HTTP options.
// Never accept the legacy hash against a downloaded replacement catalog.
func (s settings) upgradeLocalPins() {
	for _, src := range s.all() {
		for name, b := range src.Pins {
			n := tlsNode(src.rawNode(name))
			if n["http-opts"] == nil || b.Endpoint == "" {
				continue
			}
			old := maps.Clone(n)
			delete(old, "http-opts")
			if b.Endpoint == pinEndpoint(old) {
				b.Endpoint = pinEndpoint(n)
				src.Pins[name] = b
			}
		}
	}
}

func (s source) validatePins() error {
	for name, b := range s.Pins {
		n := s.rawNode(name)
		if !supportsPin(n) || b.Endpoint == "" || b.Endpoint != pinEndpoint(tlsNode(n)) {
			return errBindingChanged
		}
		if _, err := fingerprint(b.Fingerprint); err != nil {
			return err
		}
	}
	return nil
}

func (s source) get(name string) node {
	n := tlsNode(s.rawNode(name))
	if b, ok := s.Pins[name]; ok && n != nil {
		n = maps.Clone(n)
		n["fingerprint"] = b.Fingerprint
	}
	return n
}

func (a *app) setPin(in request) error {
	s, ok := a.saved.find(in.Source)
	name := in.Policy.Choice
	n := tlsNode(s.rawNode(name))
	if !ok || in.Source == "" || in.Serial == 0 || !supportsPin(n) {
		return errors.New("节点已变更或不支持绑定，请刷新后重试")
	}
	s.Pins = maps.Clone(s.Pins)
	if in.ClearPin {
		if _, ok := s.Pins[name]; !ok || in.Fingerprint != "" {
			return errors.New("没有可清除的手动绑定")
		}
		delete(s.Pins, name)
	} else {
		fp, err := fingerprint(in.Fingerprint)
		if err != nil {
			return err
		}
		if s.Pins == nil {
			s.Pins = make(map[string]certBinding)
		}
		s.Pins[name] = certBinding{pinEndpoint(n), fp}
	}
	next := a.saved.put(s)
	p := pick{s.ID, name}
	if next.primary() == p || next.Plan.targets()[p] {
		return a.apply(next, true)
	}
	return a.storeOnly(next)
}

func (s source) labels() []label {
	out := labels(s.Catalog)
	for i, l := range out {
		if b, ok := s.Pins[l.Name]; ok {
			out[i].Pinned = true
			out[i].TLS = "手动绑定 SHA-256 · " + shortPin(b.Fingerprint)
		}
	}
	return out
}

func shortPin(raw string) string {
	if fp, err := fingerprint(raw); err == nil {
		return fp[:12] + "…"
	}
	return "格式无效"
}

func (l *label) describeTLS(n node) {
	if !supportsPin(n) {
		return
	}
	l.TLS = "系统信任库"
	if fp, ok := n["fingerprint"].(string); ok && fp != "" {
		l.TLS = "来源绑定 SHA-256 · " + shortPin(fp)
	}
	l.TLSName = "协议默认名称"
	if n["type"] == "socks5" {
		l.TLSName = "使用服务器地址"
	} else if n["sni"] != "" && n["sni"] != nil || n["servername"] != "" && n["servername"] != nil {
		l.TLSName = "指定 TLS 名称"
	}
}
