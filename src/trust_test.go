package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
)

func TestHostTrustOnEmptyFirmware(t *testing.T) {
	system, embedded := ca.DisableSystemCa, ca.DisableEmbedCa
	ca.DisableSystemCa, ca.DisableEmbedCa = true, true
	ca.ResetCertificate()
	defer func() { ca.DisableSystemCa, ca.DisableEmbedCa = system, embedded; ca.ResetCertificate() }()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	check := func(name string) error {
		addr := s.Listener.Addr().String()
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.GetCertPool(), ServerName: name, MinVersion: tls.VersionTLS12})
		if err == nil {
			c.Close()
		}
		return err
	}
	path := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if loadHostRoots(path) {
		t.Fatal("missing CA accepted")
	}
	if err := os.WriteFile(path, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if loadHostRoots(path) {
		t.Fatal("invalid CA accepted")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(check("127.0.0.1"), &unknown) {
		t.Fatal("untrusted server accepted before import")
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(path, root, 0600); err != nil {
		t.Fatal(err)
	}
	if !loadHostRoots(path) {
		t.Fatal("valid CA rejected")
	}
	if err := check("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	var mismatch x509.HostnameError
	if !errors.As(check("wrong.invalid"), &mismatch) {
		t.Fatal("name verification not enforced")
	}
}

func TestTransportErrorRedaction(t *testing.T) {
	for want, inner := range map[string]error{
		"DNS":  &net.DNSError{Name: "private.invalid", Err: "secret"},
		"TCP":  &net.OpError{Op: "dial", Err: errors.New("secret")},
		"不受信任": x509.UnknownAuthorityError{},
		"不匹配":  x509.HostnameError{Host: "private.invalid"},
		"有效期":  x509.CertificateInvalidError{Reason: x509.Expired},
		"公网":   errNoPublicIP, "超时": context.DeadlineExceeded, "fallback": errors.New("secret"),
	} {
		err := transportError(&url.Error{Op: "Get", URL: "https://private.invalid/secret", Err: inner}, "fallback").Error()
		if !strings.Contains(err, want) || strings.Contains(err, "secret") || strings.Contains(err, "private.invalid") {
			t.Fatal("incorrect or unsafe network error")
		}
	}
}

func TestHostBundleLocation(t *testing.T) {
	root := t.TempDir()
	if hostBundle(filepath.Join(root, "plugins", "lanroute", "data")) != filepath.Join(root, "config", "ca-certificates.crt") {
		t.Fatal("wrong host bundle")
	}
	for _, dir := range []string{"", "plugins/lanroute/data", filepath.Join(root, "data"), filepath.Join(root, "plugins", "other", "data")} {
		if hostBundle(dir) != hostCAFile {
			t.Fatal("inferred a non-host certificate path")
		}
	}
}
