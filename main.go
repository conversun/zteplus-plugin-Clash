package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	C "github.com/metacubex/mihomo/constant"
	M "github.com/metacubex/mihomo/log"
	"github.com/miekg/dns"
)

const webAddr = "127.0.0.1:9187"
const dnsAddr = "127.0.0.1:1157"

type policy struct {
	Enabled, Builtin     bool
	More, Except, Choice string
}
type live struct {
	engine *engine
	proxy  C.ProxyAdapter
	routes ruleset
}
type app struct {
	monitorProbe                         func(context.Context, node) (map[string]int64, error)
	current                              atomic.Pointer[live]
	pool                                 pool
	hits, bypass, failed, opened, active atomic.Int64
	slots, lookups, admin                chan struct{}
	upstream, file                       string
	dial                                 serverDialer
	saved                                settings
	draft                                *source
	meter                                meter
	started                              time.Time
	serial                               atomic.Int64
	issues                               map[string]string
	retryAt                              map[string]time.Time
	ticket                               string
	expires                              time.Time
	warning                              string
}

func newApp(upstream, file string) *app {
	a := &app{upstream: upstream, file: file, slots: make(chan struct{}, 96), lookups: make(chan struct{}, 64), admin: make(chan struct{}, 1)}
	a.dial = serverDialer{&net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upstream)
	}}}
	a.saved.Policy.Builtin = true
	a.monitorProbe = a.probe
	a.started = time.Now()
	// Do not accept a stale tab's serial after a service restart.
	a.serial.Store(a.started.UnixMilli())
	a.meter.sample(a.started)
	a.issues = make(map[string]string)
	a.retryAt = make(map[string]time.Time)
	return a
}
func (a *app) apply(s settings, save bool) error {
	if len(s.Catalog.Items) > 0 && s.ID == "" {
		s.ID = "original"
		s.Title = "原有配置"
	}
	if err := s.valid(); err != nil {
		return err
	}
	s.cleanStars()
	next, err := a.build(s)
	if err != nil {
		return err
	}
	if save {
		if err := persist(a.file, s); err != nil {
			next.close()
			return err
		}
	}
	var monitor context.Context
	if next.proxy != nil && s.Plan.Auto != "" {
		if prior := a.current.Load(); prior != nil && prior.proxy != nil && prior.engine != nil && prior.engine.primary == s.primary() && prior.engine.plan.Backup == s.Plan.Backup {
			previous := prior.engine.status.Load()
			next.engine.status.Store(&health{Selected: previous.Selected, Reason: "重新检测中"})
		}
		monitor, next.engine.stop = context.WithCancel(context.Background())
	}
	old := a.current.Swap(next)
	old.close()
	if monitor != nil {
		go a.watch(monitor, next.engine, s.lookup(s.primary()), s.lookup(s.Plan.Backup))
	}
	a.saved = s
	a.serial.Add(1)
	a.draft = nil
	a.warning = ""

	return nil
}
func persist(file string, s settings) error {
	fail := errors.New("未保存，请检查配置大小和插件分区剩余空间")
	data, e := json.Marshal(s)
	if e != nil || len(data) > 512<<10 || !spaceOK(filepath.Dir(file), len(data)) {
		return fail
	}
	tmp, e := os.CreateTemp(filepath.Dir(file), ".route-")
	if e != nil {
		return fail
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	if e == nil {
		e = tmp.Sync()
	}
	ec := tmp.Close()
	if e != nil || ec != nil || os.Rename(tmp.Name(), file) != nil {
		return fail
	}
	return nil
}
func (a *app) load() {
	raw, e := os.ReadFile(a.file)
	if os.IsNotExist(e) {
		return
	}
	var st settings
	if e != nil || len(raw) > 512<<10 || json.Unmarshal(raw, &st) != nil || a.apply(st, false) != nil {
		a.warning = "上次配置未成功加载，现保持直连。请重新导入。"
	}
}

type label struct{ Name, Kind string }

func labels(cat catalog) []label {
	r := []label{}
	for _, n := range cat.Items {
		name, _ := n["name"].(string)
		kind, _ := n["type"].(string)
		r = append(r, label{name, kind})
	}
	return r
}

type request struct {
	Plan                                     *plan
	Client                                   string
	Connection                               int64
	URL, YAML, Ticket, Domain, Title, Source string
	Interval                                 int
	Serial                                   int64
	Refresh                                  bool
	Policy                                   policy
}

func (a *app) action(r *http.Request) (any, error) {
	if r.URL.Path == "/status" && r.Method == "GET" {
		return map[string]any{"Categories": categories, "Plan": a.saved.Plan, "Favorites": a.saved.Favorites, "Sources": a.saved.views(a.issues), "Current": a.saved.ID, "Serial": a.serial.Load(), "Nodes": labels(a.saved.Catalog), "Policy": a.saved.Policy, "HasURL": a.saved.URL != "", "Warning": a.warning,
			"Hits": a.hits.Load(), "Bypass": a.bypass.Load(), "Failed": a.failed.Load(), "Opened": a.opened.Load(), "Active": a.active.Load(), "Domains": len(strings.Fields(preset))}, nil
	}
	if r.Method != "POST" || r.Header.Get("X-LanRoute") != "1" || r.Header.Get("Origin") != "http://"+webAddr {
		return nil, errors.New("请从面板打开插件")
	}
	var in request
	if json.NewDecoder(io.LimitReader(r.Body, 850<<10)).Decode(&in) != nil {
		return nil, errors.New("请求过大或格式无效")
	}

	if in.Serial != 0 && in.Serial != a.serial.Load() && r.URL.Path != "/pause" {
		return nil, errors.New("配置有更新，请刷新后再操作")
	}
	switch r.URL.Path {
	case "/plan":
		if in.Plan == nil {
			return nil, errors.New("缺少策略设置")
		}
		s := a.saved
		s.Plan = *in.Plan
		if err := a.apply(s, true); err != nil {
			return nil, err
		}
	case "/favorite":
		s := a.saved
		v := pick{in.Source, in.Policy.Choice}
		if s.lookup(v) == nil {
			return nil, errors.New("找不到节点")
		}
		s.Favorites = slices.Clone(s.Favorites)
		if i := slices.Index(s.Favorites, v); i >= 0 {
			s.Favorites = slices.Delete(s.Favorites, i, i+1)
		} else {
			s.Favorites = append(s.Favorites, v)
		}
		if err := a.storeOnly(s); err != nil {
			return nil, err
		}
	case "/disconnect":
		if !a.meter.disconnect(in.Connection) {
			return nil, errors.New("该连接已结束")
		}
	case "/diagnose":
		return a.diagnose(r.Context()), nil
	case "/preview":
		return a.preview(r.Context(), in)
	case "/select", "/edit", "/remove":
		if err := a.sourceAction(r.URL.Path, in); err != nil {
			return nil, err
		}
	case "/save", "/probe", "/import":
		s := a.saved
		src, ok := s.find(in.Source)
		if in.Ticket != "" {
			if a.draft == nil || a.ticket != in.Ticket || time.Now().After(a.expires) {
				return nil, errors.New("预览过期，请重新解析")
			}
			src = *a.draft
			ok = true
		}
		if r.URL.Path == "/probe" {
			if !ok || src.get(in.Policy.Choice) == nil {
				return nil, errors.New("请先选择要测试的节点")
			}
			return a.probe(r.Context(), src.get(in.Policy.Choice))
		}
		if r.URL.Path == "/import" {
			if in.Ticket == "" {
				return nil, errors.New("请先预览")
			}
			if err := a.commitSource(src, in.Policy.Choice); err != nil {
				return nil, err
			}
			delete(a.issues, src.ID)
			delete(a.retryAt, src.ID)
		} else {
			if in.Ticket != "" {
				s = s.put(src)
				var e error
				s, e = s.activate(src.ID, in.Policy.Choice)
				if e != nil {
					return nil, e
				}
			}
			s.Policy = in.Policy
			if err := a.apply(s, true); err != nil {
				return nil, err
			}
		}
	case "/pause":
		s := a.saved
		s.Policy.Enabled = false
		if err := a.apply(s, true); err != nil {
			return nil, err
		}
	case "/check":
		m, e := compile(in.Policy, a.saved.Plan)
		if e != nil {
			return nil, e
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
		if !hostname(host) || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
			return nil, errors.New("请输入域名，例如 www.example.com")
		}
		if in.Client != "" {
			addr, e := netip.ParseAddr(in.Client)
			if e != nil || !addr.Is4() || !addr.IsPrivate() {
				return nil, errors.New("请输入设备的局域网 IPv4 地址")
			}
		}
		if !m.rules.match(host) {
			return map[string]any{"Proxy": false, "Via": "域名直连"}, nil
		}
		primary := a.saved.primary()
		if h := a.health(); h != nil {
			primary = h.Selected
		}
		v, via := a.saved.Plan.route(in.Client, m.group(host), primary)
		return map[string]any{"Proxy": v != (pick{}) || via != "设备规则", "Via": via, "Target": v}, nil
	default:
		return nil, errors.New("请求无效")
	}
	return map[string]bool{"OK": true}, nil
}
func (a *app) web(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != webAddr {
		http.Error(w, "Forbidden", 403)
		return
	}
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/", "/app.js", "/style.css":
			name := strings.TrimPrefix(r.URL.Path, "/")
			if name == "" {
				name = "index.html"
			}
			http.ServeFile(w, r, filepath.Join(os.Getenv("RPKG_PKG_DIR"), "assets", name))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == "GET" && r.URL.Path == "/metrics" {
		_ = json.NewEncoder(w).Encode(a.metrics(r.URL.Query().Get("details") == "1"))
		return
	}
	select {
	case a.admin <- struct{}{}:
		defer func() { <-a.admin }()
	default:
		w.WriteHeader(429)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "操作进行中，请稍候"})
		return
	}
	out, err := a.action(r)
	if err != nil {
		w.WriteHeader(400)
		out = map[string]string{"error": err.Error()}
	}
	_ = json.NewEncoder(w).Encode(out)
}
func main() {
	M.SetLevel(M.SILENT)
	// Initialise the shared Mihomo trust pool before any TLS clients or nodes.
	if loadHostRoots(hostCAFile) {
		log.Print("已加载 ZTEPlus 根证书")
	} else {
		log.Print("未加载 ZTEPlus 根证书，仅使用现有信任库")
	}
	lan := os.Getenv("RPKG_LAN_IP")
	addr, e := netip.ParseAddr(lan)
	if e != nil || !addr.Is4() || !(addr.IsPrivate() || addr.IsLoopback()) {
		log.Fatal("未取得私有 LAN 地址")
	}
	upstream := os.Getenv("RPKG_UPSTREAM_DNS")
	if upstream == "" {
		upstream = net.JoinHostPort(lan, "53")
	}
	dst, e := netip.ParseAddrPort(upstream)
	stock := dst.Addr() == addr && dst.Port() == 53
	if e != nil || (!dst.Addr().IsLoopback() && !stock) || dst.Port() == 0 || dst.Port() == 1157 || dst.Port() == 1054 {
		log.Fatal("宿主上游 DNS 地址无效")
	}
	dir := os.Getenv("RPKG_DATA_DIR")
	if dir == "" {
		log.Fatal("缺少数据目录")
	}
	a := newApp(upstream, filepath.Join(dir, "routes.json"))
	a.load()
	listener, e := net.Listen("tcp4", net.JoinHostPort(lan, "17943"))
	if e != nil {
		log.Fatal(e)
	}
	web := &http.Server{Addr: webAddr, Handler: http.HandlerFunc(a.web), ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan error, 4)
	servers := []*dns.Server{{Addr: dnsAddr, Net: "udp", Handler: a, UDPSize: 4096}, {Addr: dnsAddr, Net: "tcp", Handler: a}}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for _, s := range servers {
		go func() { done <- s.ListenAndServe() }()
	}
	go a.background(ctx)
	go func() { done <- a.listen(listener) }()
	go func() { done <- web.ListenAndServe() }()
	select {
	case <-ctx.Done():
	case e := <-done:
		log.Fatal(e)
	}
	listener.Close()
	web.Close()
	for _, s := range servers {
		_ = s.Shutdown()
	}
	a.current.Load().close()
}
