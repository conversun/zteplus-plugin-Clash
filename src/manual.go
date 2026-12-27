package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/sing/common/network"
)

const manualPort = "7890"
const manualUser = "lanroute"

// Only a digest of the generated 128-bit random password is persisted.
// This is independent of the transparent DNS and TCP switches.
type manualConfig struct {
	Enabled        bool
	Client, Digest string
}

type manualServer struct {
	net.Listener
	config manualConfig
	ctx    context.Context
	cancel context.CancelFunc
}

func (a *app) manualView() any {
	m := a.saved.Manual
	return map[string]any{"Enabled": m.Enabled, "Client": m.Client, "Host": a.lan, "Port": manualPort, "User": manualUser, "Configured": m.Digest != ""}
}

func (a *app) setManual(in request) (any, error) {
	s := a.saved
	m := &s.Manual
	m.Enabled = in.Enable
	result := map[string]any{"OK": true}
	if m.Enabled {
		m.Client = strings.TrimSpace(in.Client)
		if m.Digest == "" || in.Rotate || m.Client != a.saved.Manual.Client {
			pass := token()
			digest := sha256.Sum256([]byte(pass))
			m.Digest = hex.EncodeToString(digest[:])
			result["Password"] = pass
		}
	}
	if err := a.apply(s, true); err != nil {
		return nil, err
	}
	return result, nil
}

func sameLAN(lan, client netip.Addr, addrs []net.Addr) bool {
	if !lan.Is4() || !client.Is4() || !lan.IsPrivate() || !client.IsPrivate() || lan == client {
		return false
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err == nil && p.Addr() == lan && p.Bits() > 0 && p.Contains(client) {
			if p.Bits() < 31 {
				// Exclude the network and directed broadcast addresses.
				next := client.Next()
				return client != p.Masked().Addr() && p.Contains(next)
			}
			return true
		}
	}
	return false
}

func allowedClient(lan, client netip.Addr) bool {
	if lan.Is4() && lan.IsLoopback() {
		return client.Is4() && client.IsLoopback()
	}
	addrs, err := net.InterfaceAddrs()
	return err == nil && sameLAN(lan, client, addrs)
}

// Reserve the socket before committing the settings. Failed writes must not
// leave a listener running, or displace a working transparent configuration.
func (a *app) prepareManual(m manualConfig) (net.Listener, error) {
	if !m.Enabled {
		return nil, nil
	}
	lan, _ := netip.ParseAddr(a.lan)
	client, _ := netip.ParseAddr(m.Client)
	digest, err := hex.DecodeString(m.Digest)
	if err != nil || len(digest) != sha256.Size || !allowedClient(lan, client) {
		return nil, errors.New("请填写与路由器同网段的设备 IPv4，不能填写路由器地址")
	}
	if a.manual != nil {
		return nil, nil
	}
	l, err := net.Listen("tcp4", net.JoinHostPort(a.lan, manualPort))
	if err != nil {
		return nil, errors.New("无法监听局域网 7890 端口，请检查地址或端口占用")
	}
	return l, nil
}

// Caller holds a.mu or is restoring settings before the API starts.
// Cancellation also closes pending handshakes and already established streams.
func (a *app) updateManual(m manualConfig, l net.Listener) {
	reuse := a.manual != nil
	if old := a.manual; old != nil {
		if old.config == m {
			return
		}
		old.cancel()
		if !m.Enabled {
			old.Close()
			a.manual = nil
			return
		}
		l = old.Listener
	}
	if !m.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.manual = &manualServer{l, m, ctx, cancel}
	if reuse {
		// An existing accept loop reads the current configuration on each connection.
		return
	}
	go a.acceptManual(l)
}

func (a *app) acceptManual(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Temporary() {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			a.mu.Lock()
			if a.manual != nil && a.manual.Listener == l {
				a.saved.Manual.Enabled = false
				a.updateManual(a.saved.Manual, nil)
				if !a.saved.Policy.Enabled {
					a.publish(&live{})
				}
				a.warning = "手动代理监听中断，请检查后重新开启。重启时将按保存的配置重试。"
				a.draft = nil
				a.serial.Add(1)
			}
			a.mu.Unlock()
			return
		}
		a.mu.Lock()
		srv := a.manual
		a.mu.Unlock()
		if srv == nil || srv.Listener != l || c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String() != srv.config.Client {
			c.Close()
			continue
		}
		select {
		case a.slots <- struct{}{}:
			go func() {
				defer func() {
					<-a.slots
					c.Close()
					if recover() != nil {
						a.failed.Add(1)
					}
				}()
				a.handleManual(srv, c)
			}()
		default:
			a.refused.Add(1)
			a.failed.Add(1)
			c.Close()
		}
	}
}

func (m manualConfig) verify(user, pass string) bool {
	hash := sha256.Sum256([]byte(pass))
	return user == manualUser && len(pass) == 32 && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash[:])), []byte(m.Digest)) == 1
}

type manualRequest struct {
	kind           C.Type
	addr           string
	plain          *http.Request
	expectContinue bool
}

// Delay success until the outbound TCP connection is actually established.
func socksReply(w io.Writer, code byte) error {
	_, e := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return e
}

func (m manualConfig) socksRequest(r *bufio.Reader, w io.Writer) *manualRequest {
	var buf [socks5.MaxAddrLen]byte
	read := func(n int) bool { _, e := io.ReadFull(r, buf[:n]); return e == nil }
	if !read(2) || buf[0] != 5 {
		return nil
	}
	rMethods := int(buf[1])
	if !read(rMethods) {
		return nil
	}
	// The methods vector immediately follows the version and length.
	if !bytes.Contains(buf[:rMethods], []byte{2}) {
		w.Write([]byte{5, 255})
		return nil
	}
	if _, err := w.Write([]byte{5, 2}); err != nil {
		return nil
	}
	if !read(2) || buf[0] != 1 || buf[1] == 0 {
		return nil
	}
	size := int(buf[1])
	if !read(size) {
		return nil
	}
	user := string(buf[:size])
	if !read(1) {
		return nil
	}
	size = int(buf[0])
	if !read(size) || !m.verify(user, string(buf[:size])) {
		w.Write([]byte{1, 1})
		return nil
	}
	if _, err := w.Write([]byte{1, 0}); err != nil {
		return nil
	}
	if !read(3) || buf[0] != 5 || buf[1] != socks5.CmdConnect || buf[2] != 0 {
		socksReply(w, 7)
		return nil
	}
	addr, err := socks5.ReadAddr(r, buf[:])
	if err != nil {
		socksReply(w, 8)
		return nil
	}
	return &manualRequest{kind: C.SOCKS5, addr: addr.String()}
}

func httpFailure(w io.Writer, code int) {
	challenge := ""
	if code == 407 {
		challenge = "Proxy-Authenticate: Basic realm=\"LanRoute\"\r\n"
	}
	io.WriteString(w, "HTTP/1.1 "+strconv.Itoa(code)+" "+http.StatusText(code)+"\r\n"+challenge+"Connection: close\r\nContent-Length: 0\r\n\r\n")
}

func (m manualConfig) httpRequest(r *bufio.Reader, w io.Writer) *manualRequest {
	req, err := http.ReadRequest(r)
	if err != nil {
		httpFailure(w, 400)
		return nil
	}
	scheme, value, _ := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	decoded, err := base64.StdEncoding.DecodeString(value)
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || err != nil || !strings.EqualFold(scheme, "Basic") || !m.verify(user, pass) {
		httpFailure(w, 407)
		return nil
	}
	if req.Method == http.MethodConnect {
		if req.ContentLength != 0 || len(req.TransferEncoding) > 0 || req.RequestURI != req.Host {
			httpFailure(w, 400)
			return nil
		}
		return &manualRequest{kind: C.HTTPS, addr: req.Host}
	}
	if req.URL.Scheme != "http" || req.URL.Host == "" || req.URL.User != nil || req.URL.Opaque != "" || req.Header.Get("Upgrade") != "" || len(req.Trailer) > 0 {
		httpFailure(w, 400)
		return nil
	}
	port := req.URL.Port()
	if port == "" {
		port = "80"
	}
	expect := strings.EqualFold(req.Header.Get("Expect"), "100-continue")
	stripHopHeaders(req.Header)
	req.Header.Del("Expect")
	req.Close = true
	req.RequestURI = ""
	req.Host = req.URL.Host
	return &manualRequest{kind: C.HTTP, addr: net.JoinHostPort(req.URL.Hostname(), port), plain: req, expectContinue: expect}
}

func stripHopHeaders(header http.Header) {
	for _, v := range header.Values("Connection") {
		for _, key := range strings.Split(v, ",") {
			header.Del(strings.TrimSpace(key))
		}
	}
	for _, key := range []string{"Proxy-Authorization", "Proxy-Connection", "Proxy-Authenticate", "Keep-Alive", "Connection", "TE", "Upgrade", "Trailer"} {
		header.Del(key)
	}
}

func (r *manualRequest) destination() *C.Metadata {
	host, p, err := net.SplitHostPort(r.addr)
	port, e := strconv.ParseUint(p, 10, 16)
	if err != nil || e != nil || port == 0 {
		return nil
	}
	dst := &C.Metadata{NetWork: C.TCP, Type: r.kind, DstPort: uint16(port)}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, e := netip.ParseAddr(host); e == nil {
		if !public(ip) {
			return nil
		}
		dst.DstIP = ip.Unmap()
	} else {
		if !remoteHostname(host) {
			return nil
		}
		suffix := host[strings.LastIndexByte(host, '.')+1:]
		if strings.HasPrefix(suffix, "0x") || suffix == "test" {
			return nil
		}
		dst.Host = host
	}
	return dst
}

func (r *manualRequest) reject(w io.Writer, code int) {
	if r.kind != C.SOCKS5 {
		httpFailure(w, code)
		return
	}
	if code == 403 {
		socksReply(w, 2)
	} else {
		socksReply(w, 5)
	}
}

func (a *app) handleManual(srv *manualServer, c net.Conn) {
	stop := context.AfterFunc(srv.ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	limited := &io.LimitedReader{R: c, N: 16 << 10}
	reader := bufio.NewReader(limited)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	var req *manualRequest
	if first[0] == 5 {
		req = srv.config.socksRequest(reader, c)
	} else {
		req = srv.config.httpRequest(reader, c)
	}
	if req == nil {
		return
	}
	limited.N = 1 << 62
	dst := req.destination()
	if dst == nil {
		req.reject(c, 403)
		return
	}
	s := a.acquire()
	if s == nil {
		req.reject(c, 503)
		return
	}
	defer a.release(s)
	if s.engine == nil || srv.ctx.Err() != nil {
		req.reject(c, 503)
		return
	}
	dstPick := s.engine.plan.ManualExit
	var proxy C.ProxyAdapter
	releaseExit := func() {}
	if dstPick == (pick{}) {
		_, proxy, releaseExit = s.engine.acquireDefault()
	} else {
		proxy = s.engine.adapters[dstPick]
	}
	defer releaseExit()
	if proxy == nil {
		req.reject(c, 503)
		return
	}
	ctx, cancel := context.WithTimeout(srv.ctx, 10*time.Second)
	c.SetDeadline(time.Now().Add(12 * time.Second))
	remote, err := proxy.DialContext(ctx, dst)
	cancel()
	if err != nil {
		a.failed.Add(1)
		req.reject(c, 502)
		return
	}
	defer remote.Close()
	closeRemote := context.AfterFunc(srv.ctx, func() { remote.Close() })
	defer closeRemote()
	via := "HTTP 手动代理"
	switch req.kind {
	case C.SOCKS5:
		via = "SOCKS5 手动代理"
		err = socksReply(c, 0)
	case C.HTTPS:
		_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	host, _, _ := net.SplitHostPort(req.addr)
	if req.plain != nil {
		// Emit exactly one origin-form request, dropping all proxy credentials.
		// A second request must go through authentication and routing again.
		f := a.meter.start(a.opened.Add(1), c.RemoteAddr(), host, dst.DstPort, proxy.Name(), via, func() { c.Close(); remote.Close() })
		defer a.meter.finish(f.id)
		a.active.Add(1)
		defer a.active.Add(-1)
		if req.expectContinue && req.plain.ContentLength != 0 {
			io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
		}
		a.forwardHTTP(c, remote, req.plain, f)
		return
	}
	a.pipe(c, reader, remote, host, dst.DstPort, proxy.Name(), via, false)
}

// A server may reject an upload before reading it, or leave a framed
// response open. Read concurrently and finish after one complete response.
func (a *app) forwardHTTP(c, remote net.Conn, req *http.Request, f *flow) {
	a.forwardUpload(c, remote, req, f, 5*time.Second)
}

func (a *app) forwardUpload(c, remote net.Conn, req *http.Request, f *flow, grace time.Duration) {
	method := req.Method
	done := make(chan struct{})
	headers := make(chan struct{})
	go func() {
		defer close(done)
		if e := req.Write(measuredWriter{remote, &f.up, &a.meter.up}); e != nil {
			// Some adapters cannot half-close or apply a read deadline.
			// Bound the wait for final headers, never an accepted response body.
			timer := time.AfterFunc(grace, func() {
				select {
				case <-headers:
				default:
					remote.Close()
				}
			})
			defer timer.Stop()
			_ = network.CloseWrite(remote)
			<-headers
		}
	}()
	defer func() {
		c.Close()
		remote.Close()
		<-done
	}()
	limited := &io.LimitedReader{R: remote, N: 32 << 10}
	r := bufio.NewReader(limited)
	for {
		resp, err := http.ReadResponse(r, &http.Request{Method: method})
		if err != nil || resp.StatusCode == http.StatusSwitchingProtocols {
			close(headers)
			httpFailure(c, 502)
			return
		}
		if resp.StatusCode < 200 {
			continue
		}
		close(headers)
		limited.N = 1 << 62
		stripHopHeaders(resp.Header)
		resp.Close = true
		resp.Trailer = nil
		_ = resp.Write(measuredWriter{c, &f.down, &a.meter.down})
		return
	}
}
