package main

import (
	"encoding/binary"
	"encoding/json"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/component/trie"
)

func TestSnapshotInspect(t *testing.T) {
	old := debug.SetMemoryLimit(19 << 20)
	defer debug.SetMemoryLimit(old)
	groups := map[string]pick{}
	for _, g := range categories {
		groups[g.ID] = pick{"src", g.ID}
	}
	for _, tc := range []struct {
		name, mode string
		groups     map[string]pick
		n          int
	}{
		{"metadata", "", nil, 0}, {"global", "global", nil, 1}, {"default", "community", nil, 3},
		{"outside", "outside", nil, 2}, {"all", "community", groups, 13},
	} {
		runtime.GC()
		var a, b, c runtime.MemStats
		runtime.ReadMemStats(&a)
		start := time.Now()
		catalog, e := loadRuleCatalog()
		if e != nil {
			t.Fatal(e)
		}
		var idx *geoIndex
		n := 0
		if tc.mode != "" {
			idx, e = catalog.selectSets(policy{Mode: tc.mode, Builtin: true}, tc.groups)
			if e != nil {
				t.Fatal(tc.name, e)
			}
			n = len(idx.sets)
		}
		dur := time.Since(start)
		runtime.ReadMemStats(&b)
		runtime.GC()
		runtime.ReadMemStats(&c)
		if n != tc.n || catalog.info.Counts["cn"] < 50000 || catalog.info.Counts["proxy"] < 1000 {
			t.Fatal("incomplete snapshot", tc.name, n)
		}
		t.Logf("%s sets=%d load=%v retained=%d gross_alloc=%d after_load=%d", tc.name, n, dur, int64(c.HeapAlloc)-int64(a.HeapAlloc), b.TotalAlloc-a.TotalAlloc, int64(b.HeapAlloc)-int64(a.HeapAlloc))
		runtime.KeepAlive(catalog)
		runtime.KeepAlive(idx)
	}
}

func TestCommunityRouting(t *testing.T) {
	for _, tc := range []struct {
		mode, host string
		via        bool
		rule       string
	}{
		{"community", "github.com", true, "proxy.mrs"},
		{"community", "chatgpt.com", true, "proxy.mrs"},
		{"community", "www.baidu.com", false, "cn.mrs"},
		{"community", "video.douyinvod.com", false, "cn.mrs"},
		{"community", "qq.com", false, "cn.mrs"},
		{"community", "example.org", false, "未匹配"},
		{"outside", "example.org", true, "国内库未命中"},
		{"outside", "zteplus.org", false, "旧版直连补充"},
		{"global", "www.baidu.com", true, "全域名代理"},
		{"global", "nas.lan", false, "保留域名"},
		{"global", "192.168.1.1", false, "本地或非域名"},
		{"global", "router.asus.com", false, "private.mrs"},
	} {
		m, err := compile(policy{Mode: tc.mode, Builtin: true}, plan{})
		if err != nil {
			t.Fatal(err)
		}
		via, rule := m.rules.classify(tc.host)
		if via != tc.via || rule != tc.rule {
			t.Errorf("%s %s: got %v %q", tc.mode, tc.host, via, rule)
		}
	}
	for _, mode := range []string{"community", "outside", "global"} {
		m, err := compile(policy{Mode: mode, Builtin: true, More: "=entry.qq.com nas.lan router.asus.com", Except: "qq.com github.com"}, plan{})
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]bool{"entry.qq.com": true, "img.entry.qq.com": false, "www.github.com": false, "nas.lan": false, "router.asus.com": false} {
			if m.rules.match(name) != want {
				t.Errorf("%s override %s", mode, name)
			}
		}
	}
}

func TestCommunityGroupOverlap(t *testing.T) {
	groups := map[string]pick{}
	for _, g := range categories {
		groups[g.ID] = pick{"source", g.ID}
	}
	m, err := compile(policy{Mode: "community"}, plan{Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"store.steampowered.com": "games", "gemini.google.com": "ai", "www.youtube.com": "media", "api.telegram.org": "telegram", "github.com": "dev", "x.com": "social", "mail.google.com": "google"} {
		via, rule := m.rules.classify(name)
		if !via || m.group(name) != want || rule == "proxy.mrs" {
			t.Errorf("%s = %v %q, group %q", name, via, rule, m.group(name))
		}
	}
	m, err = compile(policy{Mode: "community"}, plan{})
	if err != nil || m.rules.match("github.com") {
		t.Fatal("disabled list still active", err)
	}
	m, err = compile(policy{Mode: "community", Except: "github.com"}, plan{Groups: groups})
	if err != nil || m.rules.match("github.com") || m.rules.match("qq.com") {
		t.Fatal("direct precedence", err)
	}
}

func TestCommunityRuleAPI(t *testing.T) {
	a := fixture(t)
	p := a.saved.Policy
	if p.Mode != "community" || p.Enabled || !p.Builtin {
		t.Fatal("fresh install defaults")
	}
	info := api(t, a, "/status", nil, 200)["Community"].(map[string]any)
	if len(info["Counts"].(map[string]any)) != 13 || len(info["Commit"].(string)) != 40 {
		t.Fatal("snapshot information")
	}
	p.Mode = "outside"
	res := api(t, a, "/check", request{Domain: " Video.DouyinVod.COM. ", Policy: p}, 200)
	if res["Proxy"] != false || res["Rule"] != "cn.mrs" || a.saved.Policy.Mode != "community" {
		t.Fatal(res)
	}
	api(t, a, "/save", request{Policy: p}, 200)
	restored := newApp("127.0.0.1:53", a.file)
	restored.load()
	preview := api(t, restored, "/check", request{Domain: "example.org", Policy: restored.saved.Policy}, 200)
	if restored.saved.Policy.Mode != "outside" || restored.current.Load().routes.geo != nil || preview["Proxy"] != true || preview["Rule"] != "国内库未命中" {
		t.Fatal("mode not restored")
	}
	p.Mode = ""
	api(t, restored, "/save", request{Policy: p}, 200)
	a.load()
	if a.saved.Policy.Mode != "" || a.current.Load().routes.geo != nil || a.current.Load().routes.match("store.steampowered.com") {
		t.Fatal("legacy policy changed")
	}
}

func TestCommunityIndexShared(t *testing.T) {
	catalog, err := loadRuleCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var indexes [32]*geoIndex
	for i := range indexes {
		wg.Go(func() {
			p := policy{Mode: []string{"community", "outside"}[i%2], Builtin: true}
			idx, err := catalog.selectSets(p, nil)
			if err != nil || !idx.sets["cn"].Has("qq.com") {
				t.Error("shared index mismatch")
				return
			}
			indexes[i] = idx
		})
	}
	wg.Wait()
	for i, idx := range indexes {
		if idx == nil || idx.sets["cn"] != indexes[0].sets["cn"] || idx.sets["private"] != indexes[0].sets["private"] || (idx.sets["proxy"] != nil) != (i%2 == 0) {
			t.Fatal("index not shared", i)
		}
	}
}

func TestLazyRuleLoads(t *testing.T) {
	catalog, err := loadRuleCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for key, load := range catalog.loaders {
		catalog.loaders[key] = func() (*trie.DomainSet, error) { seen = append(seen, key); return load() }
	}
	old := embeddedCatalog
	embeddedCatalog = func() (*ruleCatalog, error) { return catalog, nil }
	defer func() { embeddedCatalog = old }()
	a := fixture(t)
	for _, mode := range []string{"", "community", "global", "outside"} {
		p := policy{Mode: mode, Builtin: true}
		api(t, a, "/save", request{Policy: p}, 200)
		a.load()
		api(t, a, "/status", nil, 200)
	}
	if _, err := compile(policy{Builtin: true}, plan{}); err != nil || len(seen) != 0 {
		t.Fatal("status, paused or legacy decoded rules", seen, err)
	}
	for _, tc := range []struct {
		mode        string
		builtin     bool
		group, keys string
	}{
		{"global", true, "", "private"},
		{"outside", true, "", "cn private"},
		{"community", true, "", "cn private proxy"},
		{"community", false, "", "cn private"},
		{"community", true, "media", "cn games media private proxy youtube"},
		{"global", false, "ai", "ai copilot gemini private"},
	} {
		seen = nil
		groups := map[string]pick{}
		if tc.group != "" {
			groups[tc.group] = pick{"s", "n"}
		}
		_, err := compile(policy{Mode: tc.mode, Builtin: tc.builtin}, plan{Groups: groups})
		slices.Sort(seen)
		if err != nil || strings.Join(seen, " ") != tc.keys {
			t.Fatal(tc, seen, err)
		}
	}
	catalog.loaders["cn"] = func() (*trie.DomainSet, error) { return nil, errRuleData }
	if _, err := compile(policy{Mode: "outside"}, plan{}); err == nil {
		t.Fatal("missing CN must block outside")
	}
	if _, err := compile(policy{Mode: "global"}, plan{}); err != nil {
		t.Fatal("unrelated set blocked global", err)
	}
}

func TestRuleMetadataMatchesPayload(t *testing.T) {
	data, err := bundled.ReadFile("geosite/lock.json")
	var lock ruleLock
	if err != nil || json.Unmarshal(data, &lock) != nil {
		t.Fatal("lock")
	}
	for key, meta := range lock.Sets {
		if _, err := decodeSet(key, meta); err != nil {
			t.Fatal(key, err)
		}
	}
	for _, change := range []func(*ruleAsset){
		func(m *ruleAsset) { m.Count++ }, func(m *ruleAsset) { m.Size++ }, func(m *ruleAsset) { m.Decoded-- }, func(m *ruleAsset) { m.SHA256 = "wrong" },
	} {
		meta := lock.Sets["private"]
		change(&meta)
		if _, err := decodeSet("private", meta); err == nil {
			t.Fatal("accepted wrong metadata")
		}
	}
}

func TestMediaExcludesGameDownloads(t *testing.T) {
	games := strings.Fields("steampowered.com steamcontent.com steamserver.net epicgames.com xboxlive.com playstation.com nintendo.net battle.net ea.com ubisoft.com cdn.steamcontent.com store.steampowered.com")
	media := plan{Groups: map[string]pick{"media": {"s", "stream"}}}
	for _, mode := range []string{"community", "global", "outside"} {
		for _, builtin := range []bool{true, false} {
			p := policy{Mode: mode, Builtin: builtin}
			base, e := compile(p, plan{})
			if e != nil {
				t.Fatal(e)
			}
			m, e := compile(p, media)
			if e != nil {
				t.Fatal(e)
			}
			for _, host := range games {
				via, source := m.rules.classify(host)
				def, rule := base.rules.classify(host)
				if m.group(host) != "" || via != def || source != rule {
					t.Errorf("%s %v %s: %v %s %s", mode, builtin, host, via, source, m.group(host))
				}
			}
			for _, host := range []string{"www.youtube.com", "www.netflix.com"} {
				if m.group(host) != "media" || !m.rules.match(host) {
					t.Fatal("media regression", host)
				}
			}
		}
	}
	m, e := compile(policy{Mode: "community", Builtin: true, More: "steamcontent.com", Except: "steampowered.com"}, media)
	if e != nil || !m.rules.match("cdn.steamcontent.com") || m.group("cdn.steamcontent.com") != "" || m.rules.match("store.steampowered.com") {
		t.Fatal("custom rules overridden", e)
	}
	both := plan{Groups: map[string]pick{"media": {"s", "stream"}, "games": {"s", "gaming"}}}
	m, e = compile(policy{Mode: "community"}, both)
	if e != nil {
		t.Fatal(e)
	}
	for _, host := range games {
		if m.group(host) != "games" || !m.rules.match(host) {
			t.Fatal("explicit game selection lost", host)
		}
	}
}

func TestDirectGamesPolicy(t *testing.T) {
	for _, mode := range []string{"community", "global", "outside"} {
		p := policy{Mode: mode, Builtin: true, DirectGames: true, More: "=login.steampowered.com"}
		groups := map[string]pick{"games": {"s", "game"}, "media": {"s", "media"}}
		m, err := compile(p, plan{Groups: groups})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"store.steampowered.com", "cdn.steamcontent.com", "epicgames.com"} {
			if via, rule := m.rules.classify(name); via || rule != "category-games-!cn.mrs" {
				t.Fatal(mode, name, via, rule)
			}
		}
		if !m.rules.match("login.steampowered.com") || !m.rules.match("www.youtube.com") {
			t.Fatal("override or media regression")
		}
	}
	a := fixture(t)
	p := policy{Mode: "global", DirectGames: true}
	api(t, a, "/save", request{Policy: p}, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	res := api(t, b, "/check", request{Domain: "store.steampowered.com", Policy: b.saved.Policy}, 200)
	if !b.saved.Policy.DirectGames || res["Proxy"] != false || res["Rule"] != "category-games-!cn.mrs" {
		t.Fatal(res)
	}
}

func TestCommunityLegacyCoverage(t *testing.T) {
	p := policy{Mode: "community", Builtin: true}
	m, err := compile(p, plan{})
	if err != nil {
		t.Fatal(err)
	}
	var supplemented []string
	for _, host := range strings.Fields(preset) {
		via, rule := m.rules.classify(host)
		if !via || !m.rules.match("www."+host) {
			t.Error("lost legacy suffix", host, rule)
		}
		if rule == "旧版代理补充" {
			supplemented = append(supplemented, host)
		}
	}
	t.Log("supplemented", len(supplemented), supplemented)
	for _, host := range strings.Fields("cursor.com cursor.sh hf.co vercel.com gitlab.com stackoverflow.com notion.so pages.dev") {
		if !m.rules.match(host) {
			t.Error(host)
		}
	}
	if m.rules.match("pypi.org") {
		t.Fatal("PyPI unexpectedly included in default")
	}
	p.Except = "cursor.com notion.so"
	m, err = compile(p, plan{})
	if err != nil || m.rules.match("api.cursor.com") || m.rules.match("notion.so") {
		t.Fatal("custom direct lost")
	}
	p.Builtin = false
	m, err = compile(p, plan{Groups: map[string]pick{"dev": {"s", "dev"}}})
	if err != nil || m.rules.match("pages.dev") || !m.rules.match("pypi.org") || m.group("pypi.org") != "dev" {
		t.Fatal("builtin off or dev selection", err)
	}
}

func TestMRSBounds(t *testing.T) {
	data, err := bundled.ReadFile("geosite/copilot.mrs")
	if err != nil {
		t.Fatal(err)
	}
	d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	raw, err := d.DecodeAll(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = readDomainMRS(raw); err != nil {
		t.Fatal(err)
	}
	for i := range len(raw) {
		if _, _, err = readDomainMRS(raw[:i]); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
	bad := func(buf []byte) {
		t.Helper()
		if _, _, err := readDomainMRS(buf); err == nil {
			t.Fatal("invalid MRS accepted")
		}
	}
	bad(append(raw, 0))
	head := 21 + int(binary.BigEndian.Uint64(raw[13:]))
	for _, i := range []int{0, 3, 4, 5, 13, head} {
		buf := append([]byte(nil), raw...)
		buf[i] = 255
		bad(buf)
	}
	off := head + 1
	for _, width := range []int{8, 8, 1} {
		buf := append([]byte(nil), raw...)
		binary.BigEndian.PutUint64(buf[off:], ^uint64(0))
		bad(buf)
		off += 8 + int(binary.BigEndian.Uint64(raw[off:]))*width
	}
}

func BenchmarkCommunityMatch(b *testing.B) {
	for _, n := range []int{0, len(categories)} {
		groups := map[string]pick{}
		for _, g := range categories[:n] {
			groups[g.ID] = pick{"src", g.ID}
		}
		m, err := compile(policy{Mode: "community", Builtin: true}, plan{Groups: groups})
		if err != nil {
			b.Fatal(err)
		}
		for _, host := range []string{"video.douyinvod.com", "github.com", "example.org"} {
			b.Run([]string{"default", "groups"}[min(n, 1)]+"/"+host, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					m.rules.classify(host)
				}
			})
		}
	}
}
