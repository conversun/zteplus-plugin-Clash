package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
)

func TestTLSStages(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"www.gstatic.com", "sub.example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "www.gstatic.com" && r.URL.Path == "/generate_204" {
			w.WriteHeader(204)
			return
		}
		if r.Host == "sub.example.org" {
			io.WriteString(w, sample)
			return
		}
		w.WriteHeader(400)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	defer ca.ResetCertificate()
	p := reviewPeer()
	var observed atomic.Int32
	ctx := context.Background()
	check := func(t *testing.T, err error, stage string) {
		t.Helper()
		if err == nil || !strings.HasPrefix(err.Error(), stage+" · ") || !strings.Contains(err.Error(), "证书链不受信任") || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "sub.example.org") {
			t.Fatal("TLS stage or error redaction", stage)
		}
	}
	p.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, x509.UnknownAuthorityError{} }
	_, err = probeAdapter(ctx, p, &observed)
	check(t, err, "连接节点")
	// Exercise adapters which stringify TLS errors, through real loopback
	// sockets. No DNS or external service is involved.
	for _, kind := range []string{"http", "socks5", "trojan", "vmess", "vless", "anytls"} {
		t.Run(kind, func(t *testing.T) {
			c, e := net.DialTimeout("tcp", s.Listener.Addr().String(), 2*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			cfg := node{"name": "test", "type": kind, "tls": true, "server": "sub.example.org", "port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "password": "example", "cipher": "auto", "alterId": 0}
			adapter, e := makeProxy(cfg, simulated{conn: c})
			if e != nil {
				t.Fatal(e)
			}
			defer adapter.Close()
			_, e = probeAdapter(ctx, adapter, &observed)
			check(t, e, "连接节点")
		})
	}
	p.dial = func(ctx context.Context, m *C.Metadata) (C.Conn, error) {
		if m.DstPort != 443 || (m.Host != "www.gstatic.com" && m.Host != "sub.example.org") {
			return nil, net.ErrClosed
		}
		c, e := (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		if e != nil {
			return nil, e
		}
		return O.NewConn(c, p), nil
	}
	_, err = probeAdapter(ctx, p, &observed)
	check(t, err, "经节点访问 www.gstatic.com")
	const addr = "https://sub.example.org/secret"
	_, err = fetch(ctx, addr, serverDialer{via: p}, nil)
	check(t, err, "下载订阅")
	root := t.TempDir()
	file := filepath.Join(root, "host.crt")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", file)
	if !loadRouterRoots(filepath.Join(root, ".zteplus", "plugins", "lanroute", "data")) {
		t.Fatal("host environment root not loaded")
	}
	result, err := probeAdapter(ctx, p, &observed)
	if connected, ok := result["ConnectMillis"]; err != nil || !ok || connected < 0 || connected > result["Millis"] {
		t.Fatal("probe timings", err)
	}
	if body, e := fetch(ctx, addr, serverDialer{via: p}, nil); e != nil || string(body) != sample {
		t.Fatal("trusted subscription failed")
	}
}

func TestAdapterTLSMessages(t *testing.T) {
	for cause, want := range map[string]string{
		"certificate signed by unknown authority":                                       "不受信任",
		"certificate is valid for secret, not other":                                    "不匹配",
		"cannot validate certificate for secret because it doesn't contain any IP SANs": "不匹配",
		"certificate has expired or is not yet valid":                                   "有效期",
		"unhandled critical extension":                                                  "校验失败",
	} {
		e := errors.New("node.secret:443: tls: failed to verify certificate: x509: " + cause)
		message := transportError(e, "fallback").Error()
		if !strings.Contains(message, want) || strings.Contains(message, "secret") {
			t.Fatal("adapter error classification", want)
		}
	}
	root := t.TempDir()
	if hostBundle(filepath.Join(root, "plugins", "rpkg-v1", "lanroute", "data")) != filepath.Join(root, "config", "ca-certificates.crt") || hostBundle(filepath.Join(root, ".zteplus", "plugins", "rpkg-v1", "lanroute", "data")) != hostCAFile {
		t.Fatal("unexpected inferred bundle")
	}
}

func TestNodeTLSNoticeRestart(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	addList(t, a, "test", "proxies:\n - {name: skip, type: madeup, server: example.org, port: 443}\n - {name: normal, type: http, server: example.org, port: 443}\n - {name: verify, type: http, tls: true, server: example.org, port: 443, skip-cert-verify: true}\n")
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	for _, app := range []*app{a, b} {
		nodes := api(t, app, "/status", nil, 200)["Nodes"].([]any)
		if len(nodes) != 2 || nodes[0].(map[string]any)["VerifyRequired"] != nil || nodes[1].(map[string]any)["VerifyRequired"] != true || app.saved.Catalog.Items[1]["skip-cert-verify"] != nil {
			t.Fatal("verification notice lost or misattributed")
		}
	}
}
