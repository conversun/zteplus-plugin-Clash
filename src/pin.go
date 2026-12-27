package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"strings"

	"github.com/metacubex/mihomo/component/ca"
)

// Keep local trust decisions separate from subscription-controlled fields.
type certBinding struct {
	Endpoint    string
	Fingerprint string
	CertName    string `json:",omitempty"`
	Rev         int    `json:",omitempty"`
}

const badCertName = "证书校验名称无效或该节点不支持单独指定名称"

func validCertName(name string) bool {
	return hostname(name) || net.ParseIP(name) != nil
}

func canSetName(n node) bool {
	return supportsPin(n) && (n["fingerprint"] == nil || n["fingerprint"] == "")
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

func supportsTLS(n node) bool {
	if n == nil || n["reality-opts"] != nil {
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

func supportsPin(n node) bool {
	if !supportsTLS(n) {
		return false
	}
	if opts, ok := n["xhttp-opts"].(node); ok && opts["download-settings"] != nil {
		return false
	}
	return true
}

// Explicit certificate bindings or verify-name rules always take precedence
// over a source-level local insecure override.
func (s source) nodeInsecure(name string, n node) bool {
	if !s.AllowInsecure || !supportsTLS(n) {
		return false
	}
	if _, pinned := s.Pins[name]; pinned {
		return false
	}
	if fp, _ := n["fingerprint"].(string); fp != "" {
		return false
	}
	if cn, _ := n["name-cert-verify"].(string); cn != "" {
		return false
	}
	return true
}

func pinEndpoint(n node) string {
	// Include transport fields which can affect the implicit TLS name.
	fields := []any{n["type"], n["server"], fmt.Sprint(n["port"]), n["sni"], n["servername"], n["network"], n["ws-opts"], n["xhttp-opts"], n["grpc-opts"], n["h2-opts"]}
	if opts := n["http-opts"]; opts != nil {
		fields = append(fields, opts)
	}
	// Keep the exact digest of legacy nodes without these fields.
	if n["ports"] != nil || n["name-cert-verify"] != nil {
		fields = append(fields, n["ports"], n["name-cert-verify"])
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
		if b.CertName != "" {
			if b.Fingerprint != "" || !canSetName(n) || !validCertName(b.CertName) {
				return errBindingChanged
			}
		} else if _, err := fingerprint(b.Fingerprint); err != nil {
			return err
		}
	}
	return nil
}

func (s source) get(name string) node {
	n := tlsNode(s.rawNode(name))
	if n == nil {
		return nil
	}
	if b, ok := s.Pins[name]; ok {
		n = maps.Clone(n)
		if b.CertName != "" {
			n["name-cert-verify"] = b.CertName
		} else {
			n["fingerprint"] = b.Fingerprint
		}
		return n
	}
	if s.nodeInsecure(name, n) {
		n = maps.Clone(n)
		n["skip-cert-verify"] = true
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
		if _, ok := s.Pins[name]; !ok || in.Fingerprint != "" || in.CertName != "" {
			return errors.New("没有可清除的手动绑定")
		}
		delete(s.Pins, name)
	} else {
		b := certBinding{Endpoint: pinEndpoint(n), CertName: in.CertName, Rev: s.Pins[name].Rev + 1}
		if in.CertName != "" {
			if in.Fingerprint != "" || !canSetName(n) || !validCertName(in.CertName) {
				return errors.New(badCertName)
			}
		} else {
			fp, err := fingerprint(in.Fingerprint)
			if err != nil {
				return err
			}
			b.Fingerprint = fp
		}
		if s.Pins == nil {
			s.Pins = make(map[string]certBinding)
		}
		s.Pins[name] = b
	}
	next := a.saved.put(s)
	p := pick{s.ID, name}
	if next.primary() == p || next.Plan.targets()[p] {
		return a.apply(next, true)
	}
	if h := a.health(); h != nil && h.Selected == p {
		return a.apply(next, true)
	}
	return a.storeOnly(next)
}

func (s source) labels() []label {
	out := labels(s.Catalog)
	for i, l := range out {
		if b, ok := s.Pins[l.Name]; ok {
			out[i].Pinned = true
			out[i].PinRev = b.Rev
			if b.CertName != "" {
				out[i].TLSName = "手动指定证书校验名称"
			} else {
				out[i].TLS = "手动绑定 SHA-256 · " + shortPin(b.Fingerprint)
			}
			continue
		}
		if s.nodeInsecure(l.Name, s.rawNode(l.Name)) {
			out[i].Insecure = true
			if out[i].TLS != "" {
				out[i].TLS = "未校验节点证书（本机放行）"
				out[i].TLSName = "已跳过验证"
			}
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
	l.CanSetName = canSetName(n)
	if fp, ok := n["fingerprint"].(string); ok && fp != "" {
		l.TLS = "来源绑定 SHA-256 · " + shortPin(fp)
	}
	l.TLSName = "协议默认名称"
	if n["name-cert-verify"] != nil {
		l.TLSName = "来源指定证书校验名称"
	} else if n["type"] == "socks5" {
		l.TLSName = "使用服务器地址"
	} else if n["sni"] != "" && n["sni"] != nil || n["servername"] != "" && n["servername"] != nil {
		l.TLSName = "指定 TLS 名称"
	}
}
