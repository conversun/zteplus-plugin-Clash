package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
)

func TestHopCatalog(t *testing.T) {
	for _, raw := range []string{
		"proxies: [{type: hysteria2, name: test, server: example.org, password: demo, ports: '443,5000-6000', hop-interval: 10-30}]",
		"hy2://demo@example.org:443,5000-6000?hop-interval=10-30#test",
		"hysteria2://demo@example.org:443?mport=443%2C5000-6000&hopinterval=10-30#test",
		`{"outbounds":[{"type":"hysteria2","tag":"test","server":"example.org","server_ports":["443","5000:6000"],"hop_interval":"10s","hop_interval_max":"30s","password":"demo","tls":{"enabled":true}}]}`,
	} {
		cat, err := parseCatalog([]byte(raw))
		if err != nil || len(cat.Items) != 1 {
			t.Fatalf("import %v %v", err, cat.Notes)
		}
		n := cat.Items[0]
		if n["ports"] != "443,5000-6000" || n["hop-interval"] != "10-30" || n["port"] != 443 || !labels(cat)[0].PortHopping {
			t.Fatal(n)
		}
		data, _ := json.Marshal(n)
		var saved node
		if json.Unmarshal(data, &saved) != nil || pinEndpoint(n) != pinEndpoint(saved) {
			t.Fatal("persistence")
		}
		p, err := buildQUIC(saved, serverDialer{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := p.client(netip.MustParseAddr("1.1.1.1"))
		if err != nil {
			t.Fatal(err)
		}
		p.releasePeer(peer, false)
		p.Close()
		saved["ports"] = "444"
		if pinEndpoint(n) == pinEndpoint(saved) {
			t.Fatal("port changes not bound")
		}
	}
	for _, s := range []string{"0", "0-2", "3-1", "1,,2", "1-65535,2", "65536", "*", strings.Repeat("1,", 28) + "1", "1:2", "1.5"} {
		if _, _, _, ok := hopSettings(node{"type": "hysteria2", "ports": s}); ok {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"5s", "10-2", "9223372037", "-10", "1-2-3"} {
		if _, _, _, ok := hopSettings(node{"type": "hysteria2", "ports": "443", "hop-interval": s}); ok {
			t.Fatal(s)
		}
	}
	for _, raw := range []string{
		"hy2://demo@example.org:443,5000-6000?mport=123",
		"hy2://demo@127.0.0.1:443?mport=5000-6000",
		"hy2://demo@example.org:443?mport=1-65536",
		`{"outbounds":[{"type":"hysteria2","server":"example.org","server_ports":["5000:6000"],"hop_interval":"1.5s","password":"demo"}]}`,
	} {
		if _, err := parseCatalog([]byte(raw)); err == nil {
			t.Fatal("unsafe hop option accepted")
		}
	}
}

func TestHY2OptionalFields(t *testing.T) {
	const link = "hy2://demo@example.org:443?"
	const sb = `{"outbounds":[{"type":"hysteria2","server":"example.org","password":"demo",`
	const fixed = sb + `"server_port":443,`
	const multi = sb + `"server_ports":["5000:6000"],`
	const end = `}]}`
	const yaml = "proxies: [{name: test, type: hysteria2, server: example.org, password: demo, ports: 5000-6000, hop-interval: "
	const note = hopIntervalNotice
	for _, tc := range []struct {
		name, raw       string
		port            int
		ports, interval string
		adjusted        int
	}{
		{"empty-link", link + "sni=example.org&mport=&hop-interval=#HK", 443, "", "", 0},
		{"empty-alias", link + "hopinterval=", 443, "", "", 0},
		{"authority", "hy2://demo@example.org:5000-6000?mport=&hopinterval=&hop-interval=10", 5000, "5000-6000", "10", 0},
		{"empty-ports", fixed + `"server_ports":[]` + end, 443, "", "", 0},
		{"fixed-empty", fixed + `"hop_interval":"","hop_interval_max":""` + end, 443, "", "", 0},
		{"multi-empty", multi + `"hop_interval":"","hop_interval_max":""` + end, 5000, "5000-6000", "", 0},
		{"empty-max", multi + `"hop_interval":"10s","hop_interval_max":""` + end, 5000, "5000-6000", "10", 0},
		{"short-json", multi + `"hop_interval":"1s"` + end, 5000, "5000-6000", "5", 1},
		{"range-json", multi + `"hop_interval":"2s","hop_interval_max":"12s"` + end, 5000, "5000-6000", "5-12", 1},
		{"short-link", link + "mport=5000-6000&hopinterval=1", 443, "5000-6000", "5", 1},
		{"short-yaml", yaml + "1-3}]", 5000, "5000-6000", "5", 1},
		{"minimum", yaml + "5}]", 5000, "5000-6000", "5", 0},
		{"default", yaml + "0}]", 5000, "5000-6000", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parseCatalog([]byte(tc.raw))
			if err != nil || len(c.Items) != 1 || c.Skipped != 0 || c.Notes[note] != tc.adjusted {
				t.Fatalf("import %v skipped=%d notes=%v", err, c.Skipped, c.Notes)
			}
			n := c.Items[0]
			if n["port"] != tc.port || sbString(n["ports"]) != tc.ports || sbString(n["hop-interval"]) != tc.interval ||
				(n["ports"] == nil) != (tc.ports == "") || (n["hop-interval"] == nil) != (tc.interval == "") {
				t.Fatalf("port=%v ports=%v interval=%v", n["port"], n["ports"], n["hop-interval"])
			}
		})
	}
	for _, bad := range []string{
		link + "mport=&mport=5000", link + "hopinterval=&hopinterval=", link + "hopinterval=3&hop-interval=4",
		sb + `"server_ports":[]` + end, sb + `"server_port":0,"server_ports":[]` + end,
		fixed + `"server_ports":[""]` + end, fixed + `"server_ports":false` + end,
		fixed + `"server_ports":[" "]` + end, fixed + `"server_ports":null` + end,
		fixed + `"hop_interval":"5s"` + end, multi + `"hop_interval":false` + end,
		multi + `"hop_interval":"0s"` + end, multi + `"hop_interval":"","hop_interval_max":"10s"` + end,
		multi + `"hop_interval":"4s","hop_interval_max":"2s"` + end, yaml + "4-2}]",
	} {
		if _, err := parseCatalog([]byte(bad)); err == nil {
			t.Errorf("accepted invalid sample %s", bad)
		}
	}
	mixed := link + "mport=5000&hopinterval=2#ok\n" + link + "mport=5000&hopinterval=1#ok\n" + link + "mport=70000#bad"
	c, err := parseCatalog([]byte(mixed))
	if err != nil || len(c.Items) != 1 || c.Skipped != 2 || c.Notes[note] != 1 || noteName(note) != note {
		t.Fatalf("mixed import %v skipped=%d notes=%v", err, c.Skipped, c.Notes)
	}
}

func TestCertNameTrojan(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	defer ca.ResetCertificate()
	for _, tc := range []struct {
		trusted    bool
		name, want string
	}{
		{false, "example.com", "不受信任"}, {true, "wrong.example.org", "不匹配"}, {true, "example.com", ""},
	} {
		if tc.trusted {
			ca.GetCertPool().AddCert(srv.Certificate())
		}
		cat, err := parseCatalog([]byte(fmt.Sprintf("proxies: [{name: test, type: trojan, server: example.org, port: 443, password: demo, sni: front.example.org, name-cert-verify: %s, skip-cert-verify: true}]", tc.name)))
		if err != nil {
			t.Fatal(err)
		}
		n := cat.Items[0]
		if n["skip-cert-verify"] != nil || n["sni"] != "front.example.org" || n["name-cert-verify"] != tc.name {
			t.Fatal("TLS parameters")
		}
		c, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		p, err := makeProxy(n, simulated{conn: c})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := p.DialContext(context.Background(), &C.Metadata{Host: "example.org", DstPort: 443, NetWork: C.TCP, Type: C.REDIR})
		if conn != nil {
			conn.Close()
		}
		p.Close()
		c.Close()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(transportError(err, "").Error(), tc.want)) {
			t.Fatalf("%s: %v", tc.want, err)
		}
	}
}

func TestCertNameLifecycle(t *testing.T) {
	a := fixture(t)
	defer a.shutdown()
	raw := "proxies: [{name: test, type: trojan, server: node.example.org, port: 443, password: demo, sni: front.example.org, name-cert-verify: provider.example.org}]"
	id := addList(t, a, "main", raw)
	req := request{Source: id, Policy: policy{Choice: "test"}, Serial: a.serial.Load(), CertName: "*.example.org"}
	api(t, a, "/pin", req, 400)
	req.CertName = "private.example.org"
	req.Fingerprint = strings.Repeat("ab", 32)
	api(t, a, "/pin", req, 400)
	req.Fingerprint = ""
	api(t, a, "/pin", req, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	defer b.shutdown()
	if b.saved.get("test")["name-cert-verify"] != req.CertName || b.saved.rawNode("test")["name-cert-verify"] != "provider.example.org" {
		t.Fatal("reload")
	}
	for _, v := range []any{api(t, b, "/status", nil, 200), b.support()} {
		data, _ := json.Marshal(v)
		if strings.Contains(string(data), "example.org") {
			t.Fatal("leaked endpoint")
		}
	}
	for _, change := range []string{"other.example.org", "provider.example.org, fingerprint: '" + strings.Repeat("aa", 32) + "'"} {
		api(t, b, "/preview", request{Source: id, YAML: strings.Replace(raw, "provider.example.org", change, 1)}, 400)
	}
	req.Serial = b.serial.Load()
	req.CertName = ""
	req.ClearPin = true
	api(t, b, "/pin", req, 200)
	if b.saved.get("test")["name-cert-verify"] != "provider.example.org" {
		t.Fatal("source not restored")
	}
}
