package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	O "github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
)

type reviewAdapter struct {
	*O.Base
	dial    func(context.Context, *C.Metadata) (C.Conn, error)
	closed  atomic.Int32
	onClose func()
}

func (p *reviewAdapter) Close() error {
	p.closed.Add(1)
	if p.onClose != nil {
		p.onClose()
	}
	return nil
}
func (p *reviewAdapter) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	return p.dial(ctx, m)
}
func reviewPeer() *reviewAdapter {
	p := &reviewAdapter{Base: O.NewBase(O.BaseOption{Name: "test", Addr: "example.org:443"})}
	p.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
		l, r := net.Pipe()
		r.Close()
		return O.NewConn(l, p), nil
	}
	return p
}

func TestProxyDownloadUsesHostname(t *testing.T) {
	a := running(t)
	var dns, via atomic.Int32
	a.dial.resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		dns.Add(1)
		return nil, errors.New("local DNS unavailable")
	}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "example.com" || r.Host != "example.com" {
			t.Error("lost TLS name or authority")
		}
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/finish", http.StatusFound)
			return
		}
		if r.Referer() != "" {
			t.Error("unexpected referer")
		}
		io.WriteString(w, sample)
	}))
	defer server.Close()
	ca.GetCertPool().AddCert(server.Certificate())
	defer ca.ResetCertificate()
	exit := reviewPeer()
	exit.dial = func(ctx context.Context, m *C.Metadata) (C.Conn, error) {
		via.Add(1)
		if m.Host != "example.com" || m.DstIP.IsValid() || m.DstPort != 443 {
			return nil, errors.New("expected a hostname")
		}
		c, e := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		if e != nil {
			return nil, e
		}
		return O.NewConn(c, exit), nil
	}
	s := a.current.Load()
	dst := s.engine.status.Load().Selected
	old := s.engine.adapters[dst]
	defer old.Close()
	s.engine.adapters[dst] = exit
	src := source{URL: "https://example.com/start", Options: downloadOptions{Via: true, Family: "6"}}
	body, err := a.download(context.Background(), src, nil, fetch)
	if err != nil || string(body) != sample || dns.Load() != 0 || via.Load() != 2 {
		t.Fatalf("download err=%v dns=%d via=%d", err, dns.Load(), via.Load())
	}
	d := a.dial
	d.via = exit
	for _, bad := range []string{"localhost", "host.lan", "127.0.0.1", "192.168.5.2", "::1", "127.1", "198.18.0.2", "host.local."} {
		if _, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort(bad, "443")); !errors.Is(err, errNoPublicIP) {
			t.Fatal(bad, err)
		}
	}
	if via.Load() != 2 || dns.Load() != 0 {
		t.Fatal("unexpected outbound attempt")
	}
	exit.dial = func(_ context.Context, m *C.Metadata) (C.Conn, error) {
		if m.Host != "" || m.DstIP.String() != "1.1.1.1" {
			return nil, errNoPublicIP
		}
		return nil, net.ErrClosed
	}
	if _, e := d.DialContext(context.Background(), "tcp", "1.1.1.1:443"); !errors.Is(e, net.ErrClosed) {
		t.Fatal("public literal was not retained")
	}
}

func simulatedQUIC(t *testing.T) *quicNode {
	t.Helper()
	q, err := buildQUIC(node{"name": "test", "server": "node.example.org", "type": "hysteria2", "port": 443, "password": "demo"}, serverDialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}

func TestQUICSingleAddressCancellation(t *testing.T) {
	q := simulatedQUIC(t)
	ip := netip.MustParseAddr("1.1.1.1")
	q.resolve = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	deadline, _ := ctx.Deadline()
	var cancel context.CancelFunc
	var created int
	q.makeClient = func(string) (C.ProxyAdapter, error) {
		created++
		p := reviewPeer()
		success := p.dial
		p.dial = func(attempt context.Context, m *C.Metadata) (C.Conn, error) {
			if got, _ := attempt.Deadline(); !got.Equal(deadline) {
				t.Fatal("single address budget shortened")
			}
			switch m.Host {
			case "cancel":
				cancel()
				return nil, net.ErrClosed
			case "late":
				cancel()
			case "fail":
				return nil, errors.New("temporary dial failure")
			}
			return success(attempt, m)
		}
		return p, nil
	}
	for i := 0; i < 2*maxQUICPeers; i++ {
		c, err := q.DialContext(ctx, &C.Metadata{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for _, op := range []string{"fail", "cancel", "late"} {
			var child context.Context
			child, cancel = context.WithCancel(ctx)
			_, err := q.DialContext(child, &C.Metadata{Host: op})
			cancel()
			if err == nil {
				t.Fatal("unexpected success", op)
			}
		}
		if created != 1 || len(q.retiring) != 0 || q.clients[ip].failures != 1 || q.clients[ip].users != i+1 {
			t.Fatal("canceled attempt damaged the cached peer", i)
		}
	}
}

func TestQUICFailureLimitWithLongStreams(t *testing.T) {
	q := simulatedQUIC(t)
	ip := netip.MustParseAddr("1.1.1.1")
	q.resolve = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	var peers []*reviewAdapter
	q.makeClient = func(string) (C.ProxyAdapter, error) {
		p := reviewPeer()
		peers = append(peers, p)
		return p, nil
	}
	dial := func() (C.Conn, error) { return q.DialContext(context.Background(), &C.Metadata{}) }
	var held []C.Conn
	for i := 0; i < maxQUICPeers; i++ {
		c, err := dial()
		if err != nil || len(peers) != i+1 {
			t.Fatal("replacement failed", err)
		}
		held = append(held, c)
		p := peers[i]
		healthy := p.dial
		p.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, net.ErrClosed }
		for j := 0; j < quicFailureLimit; j++ {
			if _, err := dial(); !errors.Is(err, net.ErrClosed) {
				t.Fatal("wrong failure", err)
			}
			if j+1 < quicFailureLimit && q.clients[ip] == nil {
				t.Fatal("retired too early")
			}
		}
		p.dial = healthy
		if p.closed.Load() != 0 {
			t.Fatal("active stream interrupted")
		}
	}
	c, err := dial()
	if err != nil || len(peers) != maxQUICPeers || len(q.retiring) != maxQUICPeers-1 {
		t.Fatal("lost last reusable slot", err)
	}
	c.Close()
	for _, c := range held {
		c.Close()
	}
	if len(q.retiring) != 0 || len(q.clients) != 1 || q.clients[ip].failures != 0 {
		t.Fatal("failed to drain or recover")
	}
}

func TestQUICConcurrentCancel(t *testing.T) {
	q := simulatedQUIC(t)
	ip := netip.MustParseAddr("1.1.1.1")
	q.resolve = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	p := reviewPeer()
	q.makeClient = func(string) (C.ProxyAdapter, error) { return p, nil }
	c, err := q.DialContext(context.Background(), &C.Metadata{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ready := make(chan struct{}, 32)
	p.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
		ready <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range cap(ready) {
		wg.Go(func() {
			if _, err := q.DialContext(ctx, &C.Metadata{}); !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	for range cap(ready) {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("waiting for concurrent dials")
		}
	}
	cancel()
	wg.Wait()
	if q.preferred != ip || len(q.retiring) != 0 || q.clients[ip].users != 1 || q.clients[ip].failures != 0 {
		t.Fatal("concurrent cancellation evicted peer")
	}
}

func TestCachedQUICFailsOverWithActiveStream(t *testing.T) {
	q := simulatedQUIC(t)
	a, b := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")
	old, next := reviewPeer(), reviewPeer()
	var searches int
	q.resolve = func(context.Context, string, string) ([]netip.Addr, error) {
		searches++
		return []netip.Addr{a, b}, nil
	}
	q.makeClient = func(ip string) (C.ProxyAdapter, error) {
		if ip == a.String() {
			return old, nil
		}
		return next, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := &C.Metadata{Host: "target.example.org"}
	prior, e := q.DialContext(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	old.dial = func(ctx context.Context, copy *C.Metadata) (C.Conn, error) {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 4*time.Second {
			t.Error("no fallback budget")
		}
		copy.Host = "changed.example.org"
		return nil, errors.New("endpoint down")
	}
	now, e := q.DialContext(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	defer now.Close()
	if searches != 2 || q.preferred != b || old.closed.Load() != 0 || q.clients[a] == nil || m.Host != "target.example.org" {
		t.Fatal("failed to preserve the old stream while switching")
	}
	prior.Close()
	prior.Close()
	if old.closed.Load() != 1 || len(q.retiring) != 0 {
		t.Fatal("retired peer was not closed exactly once")
	}
}

func TestQUICFailureDisposesAndRetries(t *testing.T) {
	q := simulatedQUIC(t)
	a, b := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")
	bad, good := reviewPeer(), reviewPeer()
	bad.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, net.ErrClosed }
	bad.onClose = func() {
		if !q.mu.TryLock() {
			t.Error("close under peer lock")
			return
		}
		q.mu.Unlock()
	}
	q.resolve = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{a, b}, nil }
	q.makeClient = func(ip string) (C.ProxyAdapter, error) {
		if ip == a.String() {
			return bad, nil
		}
		return good, nil
	}
	c, e := q.DialContext(context.Background(), &C.Metadata{})
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	if bad.closed.Load() != 1 || len(q.clients) != 1 || q.preferred != b {
		t.Fatal("failed peer retained")
	}
}

func TestQUICConcurrentRotationAndLimit(t *testing.T) {
	q := simulatedQUIC(t)
	var peers []*reviewAdapter
	q.makeClient = func(string) (C.ProxyAdapter, error) { p := reviewPeer(); peers = append(peers, p); return p, nil }
	var streams []C.Conn
	ip := netip.MustParseAddr("1.1.1.1")
	for i := 0; i < maxQUICPeers; i++ {
		c, err := q.dialPeer(context.Background(), ip, &C.Metadata{}, false)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, c)
		ip = ip.Next()
	}
	if _, err := q.client(ip); err == nil {
		t.Fatal("unbounded rotation")
	}
	for _, p := range peers {
		if p.closed.Load() != 0 {
			t.Fatal("evicted active peer")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, s := range streams {
				s.Close()
			}
			q.Close()
		}()
	}
	wg.Wait()
	for _, p := range peers {
		if p.closed.Load() != 1 {
			t.Fatal("close race")
		}
	}
}

func TestLargeIndentlessAndDocumentBoundary(t *testing.T) {
	tail := "rules:\n" + strings.Repeat("- DOMAIN,sample.example.org,DIRECT\n", 17000)
	for _, sep := range []string{"\n", "\r\n"} {
		raw := "---\nproxies:\n-\n  name: first\n  type: socks5\n  server: proxy.example.org\n  port: 9999\n- # second\n  name: second\n  type: socks5\n  server: proxy.example.org\n  port: 9998\n" + tail + "...\n---\n" + sample
		cat, err := parseCatalog([]byte(strings.ReplaceAll(raw, "\n", sep)))
		if err != nil || len(cat.Items) != 2 || cat.Items[1]["name"] != "second" {
			t.Fatal("document split", err)
		}
	}
	if _, err := parseCatalog([]byte(tail + "---\n" + sample)); err == nil {
		t.Fatal("silently imported a different YAML document")
	}
}

func TestMACAPINormalizationAndCollisions(t *testing.T) {
	a := running(t)
	p := plan{Devices: map[string]pick{"AA-BB-CC-DD-EE-FF": {}}}
	api(t, a, "/plan", request{Plan: &p}, 200)
	if _, ok := a.saved.Plan.Devices["aa:bb:cc:dd:ee:ff"]; !ok {
		t.Fatal("MAC not normalized")
	}
	r := api(t, a, "/check", request{Domain: "example.org", Policy: policy{Mode: "global"}, Client: "AA:BB:CC:DD:EE:FF"}, 200)
	if r["Via"] != "设备规则" || r["Proxy"] != false {
		t.Fatal(r)
	}
	p.Devices["aa:bb:cc:dd:ee:ff"] = a.saved.primary()
	api(t, a, "/plan", request{Plan: &p}, 400)
	if len(a.saved.Plan.Devices) != 1 {
		t.Fatal("ambiguous device rule accepted")
	}
}

func TestPauseWarningClearsOnSuccessfulSave(t *testing.T) {
	a := running(t)
	path := a.file
	a.file = t.TempDir()
	api(t, a, "/pause", request{}, 200)
	if a.warning == "" {
		t.Fatal("missing unsaved warning")
	}
	a.file = path
	api(t, a, "/favorite", request{Source: a.saved.ID, Policy: a.saved.Policy}, 200)
	if a.warning != "" || a.saved.Policy.Enabled {
		t.Fatal("stale warning")
	}
	b := newApp(a.upstream, path)
	b.load()
	if b.saved.Policy.Enabled || len(b.saved.Favorites) != 1 {
		t.Fatal("pause not persisted")
	}
}
func TestShutdownIncludesDraining(t *testing.T) {
	a := fixture(t)
	var adapters []*trackedAdapter
	var active []*live
	for i := 0; i < 3; i++ {
		p := &trackedAdapter{}
		adapters = append(adapters, p)
		a.publish(&live{proxy: p})
		active = append(active, a.acquire())
	}
	a.shutdown()
	a.shutdown()
	for i, p := range adapters {
		a.release(active[i])
		if p.closed != 1 {
			t.Fatal("double close or missed adapter")
		}
	}
	if a.current.Load() != nil || len(a.draining) != 0 {
		t.Fatal("retained generations")
	}
}

// Regression fixture from 1.0.1, not used for routing.
const directDomains = `cn xn--fiqs8s xn--fiqz9s
baidu.com bdstatic.com bcebos.com baidubce.com baidupcs.com bdimg.com baidustatic.com baiducontent.com hao123.com
qq.com qpic.cn weixin.com wechat.com weixin.qq.com gtimg.com myqcloud.com qcloud.com tencent.com tencent-cloud.net weiyun.com soso.com tencentmusic.com kugou.com foxmail.com
taobao.com tmall.com alipay.com alicdn.com aliyun.com aliyuncs.com alipayobjects.com alibabagroup.com alibaba-inc.com alikunlun.com alikunlun.net alicdn.net aliyundrive.com alipan.com aliyundrive.net 1688.com mmstat.com taobao.org taobaocdn.com etao.com goofish.com xiami.com fliggy.com ele.me elemecdn.com dingtalk.com dingding.xin amap.com autonavi.com gaode.com ucweb.com
jd.com 360buyimg.com jdcloud.com jdstatic.com jdpay.com jd.hk jdwl.com 360buy.com pinduoduo.com yangkeduo.com pddpic.com pinduoduo.net vip.com vipstatic.com suning.com smzdm.com zdmimg.com dangdang.com dewu.com
douyin.com douyincdn.com byteimg.com toutiao.com douyinvod.com snssdk.com pstatp.com bytegoofy.com bytedance.com bytedance.net bytedanceapi.com bytescm.com bytetos.com douyinpic.com douyinstc.com douyinstatic.com ixigua.com toutiaoimg.com toutiaostatic.com toutiaovod.com zijieapi.com feishucdn.com volces.com volcengine.com volcengineapi.com oceanengine.com
kuaishou.com gifshow.com kuaishouzt.com kscdn.com ksapisrv.com yximgs.com kspkg.com
163.com 126.com netease.com music.163.com 126.net 163yun.com 163img.com 127.net 188.com youdao.com ydstatic.com lofter.com
bilibili.com bilivideo.com hdslb.com biliapi.net biliapi.com biligame.com b23.tv iqiyi.com iqiyipic.com qiyi.com qiyipic.com qy.net youku.com ykimg.com tudou.com mgtv.com hitv.com douyu.com douyucdn.com huya.com msstatic.com yy.com ximalaya.com xmcdn.com lizhi.fm
zhihu.com zhimg.com weibo.com sinaimg.com sina.com weibocdn.com xiaohongshu.com xhscdn.com xhslink.com douban.com doubanio.com jianshu.com jianshu.io cnblogs.com csdn.net gitee.com oschina.net segmentfault.com juejin.im 51cto.com ifeng.com ifengimg.com sohu.com sogou.com sogoucdn.com sgtlb.com xinhuanet.com cctv.com
meituan.com dianping.com meituan.net mtyun.com maoyan.com maoyan.net didiglobal.com xiaojukeji.com udache.com ctrip.com qunar.com qunarzz.com ly.com sf-express.com zto.com cainiao.com
cmbchina.com cmbimg.com bankcomm.com bankofchina.com abchina.com ccb.com cebbank.com pingan.com citicbank.com psbc.com unionpay.com 95516.com chinaums.com tenpay.com eastmoney.com xueqiu.com
mi.com xiaomi.com miui.com mi-img.com miwifi.com xiaomi.net xiaomiyoupin.com huawei.com huawei.net huaweicloud.com dbankcdn.com dbankcloud.com hicloud.com vmall.com honor.com oppo.com oppomobile.com coloros.com vivo.com zte.com zteplus.org 360.com 360safe.com 360tpcdn.com 360img.com kingsoft.com ksosoft.com 10010.com 21cn.com`

func TestOutsideCoverageAndOverrides(t *testing.T) {
	m, e := compile(policy{Mode: "outside", More: "video.gtimg.com =shop.ele.me"}, plan{})
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, s := range strings.Fields(directDomains) {
		if !hostname(s) || seen[s] || m.rules.match("a."+s) {
			t.Fatal(s)
		}
		seen[s] = true
	}
	for _, s := range strings.Fields("pinduoduo.com yangkeduo.com amap.com autonavi.com ele.me kuaishou.com dingtalk.com cmbchina.com gtimg.com myqcloud.com qcloud.com douyinvod.com snssdk.com pstatp.com bytegoofy.com mmstat.com tbcdn.cn") {
		if m.rules.match("a." + s) {
			t.Fatal("unexpected proxy", s)
		}
	}
	for _, s := range []string{"video.gtimg.com", "shop.ele.me", "notgtimg.com", "example.org"} {
		if !m.rules.match(s) {
			t.Fatal("unexpected direct", s)
		}
	}
}

func BenchmarkRelayBuffers(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 4096)
	for _, pool := range []bool{false, true} {
		name := "new"
		if pool {
			name = "pool"
		}
		b.Run(name, func(b *testing.B) {
			var count atomic.Int64
			writer := measuredWriter{w: io.Discard, counter: &count}
			r := bytes.NewReader(payload)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r.Reset(payload)
				if pool {
					copyRelay(writer, r)
				} else {
					_, _ = io.CopyBuffer(writer, struct{ io.Reader }{r}, make([]byte, 8192))
				}
			}
			if count.Load() != int64(len(payload))*int64(b.N) {
				b.Fatal("short copy")
			}
		})
	}
}

func TestResidentCounters(t *testing.T) {
	rss, peak := readResident(strings.NewReader("Name: lanroute\nVmHWM:\t29056 kB\nVmRSS: 21920 kB\n"))
	if rss != 21920<<10 || peak != 29056<<10 {
		t.Fatal(rss, peak)
	}
	rss, peak = readResident(strings.NewReader("VmRSS: -1 kB\nVmHWM: 123 MB\n"))
	if rss != 0 || peak != 0 {
		t.Fatal("invalid counters")
	}
}
