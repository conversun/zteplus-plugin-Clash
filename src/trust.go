package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/component/ca"
)

// The stock firmware may have no /etc/ssl. ZTEPlus-Tool provisions its own
// Mozilla roots here. Never accept certificates from subscription input.
const hostCAFile = "/Plugin/zteplus/config/ca-certificates.crt"

// Recognize both generations of the internal host layout.
// Never search plugin-writable data or use a path provided by a subscription.
func hostBundle(dataDir string) string {
	dir := filepath.Clean(dataDir)
	pkg := filepath.Dir(dir)
	plugins := filepath.Dir(pkg)
	if filepath.Base(plugins) == "rpkg-v1" {
		plugins = filepath.Dir(plugins)
	}
	if !filepath.IsAbs(dir) || filepath.Base(dir) != "data" || filepath.Base(pkg) != "lanroute" || filepath.Base(plugins) != "plugins" || filepath.Base(filepath.Dir(plugins)) == ".zteplus" {
		return hostCAFile
	}
	return filepath.Join(filepath.Dir(plugins), "config", "ca-certificates.crt")
}

func loadRouterRoots(dataDir string) bool {
	// ZTEPlus 2.3 exports this path for both internal and USB installations.
	if path := os.Getenv("SSL_CERT_FILE"); filepath.IsAbs(path) && loadHostRoots(path) {
		return true
	}
	path := hostBundle(dataDir)
	return loadHostRoots(path) || (path != hostCAFile && loadHostRoots(hostCAFile))
}

func loadHostRoots(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	const limit = 1 << 20
	pem, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(pem) == 0 || len(pem) > limit {
		return false
	}
	return ca.GetCertPool().AppendCertsFromPEM(pem)
}

var errNoPublicIP = errors.New("没有可用的公网 IP 地址")

// Never return the original URL, host, token, or server error to the UI.
func transportError(err error, fallback string) error {
	var untrusted x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var wrongName x509.HostnameError
	var verification *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	var opErr *net.OpError
	var timeout net.Error
	// Some Mihomo adapters stringify the cause. Recognize only fixed x509
	// diagnostics and never include arbitrary adapter text in the UI.
	text := err.Error()
	switch {
	case strings.Contains(text, "certificate fingerprints do not match"):
		return errors.New("节点证书指纹不匹配，请通过可信渠道核实证书是否更换")
	case errors.As(err, &untrusted), strings.Contains(text, "x509: certificate signed by unknown authority"):
		return errors.New("TLS 证书链不受信任，请检查 ZTEPlus 根证书和服务端证书链")
	case errors.As(err, &wrongName), strings.Contains(text, "x509: certificate is valid for "), strings.Contains(text, "x509: cannot validate certificate for "), strings.Contains(text, "x509: certificate is not valid for any names"):
		return errors.New("TLS 证书与域名不匹配，请核对地址和 DNS")
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired, strings.Contains(text, "x509: certificate has expired or is not yet valid"):
		return errors.New("TLS 证书不在有效期内，请核对设备时间和证书有效期")
	case errors.As(err, &verification), strings.Contains(text, "tls: failed to verify certificate: x509:"):
		return errors.New("TLS 证书校验失败，已停止连接")
	case errors.As(err, &dnsErr):
		return errors.New("域名解析失败，请检查路由器 DNS 上游")
	case errors.Is(err, errNoPublicIP):
		return errors.New("没有可用的公网 IP 地址，请检查 DNS 是否返回内网或虚拟地址")
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		return errors.New("连接超时，请检查路由器直连网络和服务端口")
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return errors.New("TCP 连接失败，请核对服务端口和网络可达性")
	default:
		return errors.New(fallback)
	}
}
