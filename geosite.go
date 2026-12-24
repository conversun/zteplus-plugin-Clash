package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/component/trie"
)

// Only immutable build-time assets can reach the native binary reader.
//
//go:embed geosite/*.mrs geosite/lock.json
var bundled embed.FS

type ruleAsset struct {
	Path, SHA256         string
	Count, Size, Decoded int
}
type ruleLock struct {
	Commit, Date, Repo string
	Sets               map[string]ruleAsset
}
type ruleCatalog struct {
	info    ruleInfo
	details []category
	loaders map[string]func() (*trie.DomainSet, error)
}

// Each policy holds only the indexes it can use. Sets are immutable
// and shared, including between overlapping generations of live routes.
type geoIndex struct {
	sets map[string]*trie.DomainSet
	info *ruleInfo
}
type ruleInfo struct {
	Commit, Date string
	Bytes        int
	Counts       map[string]int
	Sources      map[string]string
}

// Only the 1.0.1 direct suffixes missing in this CN snapshot. Keep
// prior direct traffic direct; do not maintain another geographic list.
var compatibilityDirect = domainOverrides{
	"alicdn.net": false, "jdstatic.com": false, "douyinstc.com": false, "kscdn.com": false,
	"douyucdn.com": false, "sgtlb.com": false, "maoyan.net": false, "huawei.net": false,
	"zte.com": false, "zteplus.org": false, "360img.com": false,
}

var embeddedCatalog = sync.OnceValues(loadRuleCatalog)
var errRuleData = errors.New("内置社区规则校验失败，请重新安装完整插件包")

// MRS v1 domain header follows Mihomo rules/provider/mrs_reader.go.
// Bound all allocations before passing the native succinct index to Mihomo.
func readDomainMRS(raw []byte) (*trie.DomainSet, int, error) {
	if len(raw) < 22 || !bytes.Equal(raw[:5], []byte{'M', 'R', 'S', 1, 0}) {
		return nil, 0, errRuleData
	}
	n, extra := binary.BigEndian.Uint64(raw[5:]), binary.BigEndian.Uint64(raw[13:])
	if n == 0 || n > 500000 || extra > uint64(len(raw)-22) {
		return nil, 0, errRuleData
	}
	payload := raw[21+extra:]
	if payload[0] != 1 {
		return nil, 0, errRuleData
	}
	rest := payload[1:]
	for _, width := range []int{8, 8, 1} {
		if len(rest) < 8 {
			return nil, 0, errRuleData
		}
		length := binary.BigEndian.Uint64(rest)
		rest = rest[8:]
		if length == 0 || length > uint64(len(rest)/width) {
			return nil, 0, errRuleData
		}
		rest = rest[int(length)*width:]
	}
	if len(rest) != 0 {
		return nil, 0, errRuleData
	}
	set, err := trie.ReadDomainSetBin(bytes.NewReader(payload))
	if err != nil {
		return nil, 0, errRuleData
	}
	return set, int(n), nil
}

var groupSets = []struct {
	id   string
	keys []string
}{
	{"ai", []string{"ai", "copilot", "gemini"}},
	{"games", []string{"games"}},
	{"media", []string{"youtube", "media"}},
	{"social", []string{"social", "chat"}},
	{"dev", []string{"dev"}},
	{"google", []string{"google"}},
}

// Read only the small manifest for /status. Counts and sizes are
// generated during refresh and checked against all files by the build.
func loadRuleCatalog() (*ruleCatalog, error) {
	data, err := bundled.ReadFile("geosite/lock.json")
	var lock ruleLock
	if err != nil || json.Unmarshal(data, &lock) != nil || len(lock.Commit) != 40 || len(lock.Date) < 10 || lock.Repo != "MetaCubeX/meta-rules-dat" {
		return nil, errRuleData
	}
	keys := []string{"cn", "private", "proxy"}
	for _, g := range groupSets {
		keys = append(keys, g.keys...)
	}
	if len(keys) != len(lock.Sets) {
		return nil, errRuleData
	}
	c := &ruleCatalog{
		loaders: make(map[string]func() (*trie.DomainSet, error), len(keys)),
		info:    ruleInfo{Commit: lock.Commit, Date: lock.Date[:10], Counts: make(map[string]int), Sources: make(map[string]string)},
	}
	for _, key := range keys {
		meta, ok := lock.Sets[key]
		if !ok || meta.Size < 1 || meta.Size > 1<<20 || meta.Count < 1 || meta.Count > 500000 || meta.Decoded < 22 || meta.Decoded > 1536<<10 || len(meta.SHA256) != 64 || !strings.HasSuffix(meta.Path, ".mrs") {
			return nil, errRuleData
		}
		c.info.Bytes += meta.Size
		if c.info.Bytes > 1<<20 {
			return nil, errRuleData
		}
		c.info.Counts[key] = meta.Count
		c.info.Sources[key] = path.Base(meta.Path)
		c.loaders[key] = sync.OnceValues(func() (*trie.DomainSet, error) { return decodeSet(key, meta) })
	}
	c.details = c.groupDetails()
	return c, nil
}

func decodeSet(key string, meta ruleAsset) (out *trie.DomainSet, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			err = errRuleData
		}
	}()
	b, err := bundled.ReadFile("geosite/" + key + ".mrs")
	if err != nil || len(b) != meta.Size {
		return nil, errRuleData
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != meta.SHA256 {
		return nil, errRuleData
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxMemory(8<<20), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		return nil, errRuleData
	}
	defer dec.Close()
	raw, err := dec.DecodeAll(b, make([]byte, 0, meta.Decoded))
	if err != nil || len(raw) != meta.Decoded {
		return nil, errRuleData
	}
	set, count, err := readDomainMRS(raw)
	if err != nil || count != meta.Count {
		return nil, errRuleData
	}
	return set, nil
}

func (c *ruleCatalog) selectSets(p policy, groups map[string]pick) (*geoIndex, error) {
	keys := []string{"private"}
	if p.Mode != "global" {
		keys = append(keys, "cn")
	}
	if p.Mode == "community" && p.Builtin {
		keys = append(keys, "proxy")
	}
	if p.DirectGames {
		keys = append(keys, "games")
	}
	for _, g := range groupSets {
		if _, ok := groups[g.id]; !ok {
			continue
		}
		keys = append(keys, g.keys...)
		// Entertainment overlaps with gaming. Its exclusion is
		// required even when the games group has no independent node.
		if g.id == "media" {
			keys = append(keys, "games")
		}
	}
	idx := &geoIndex{info: &c.info, sets: make(map[string]*trie.DomainSet, len(keys))}
	for _, key := range keys {
		if idx.sets[key] != nil {
			continue
		}
		set, err := c.loaders[key]()
		if err != nil {
			return nil, err
		}
		idx.sets[key] = set
	}
	return idx, nil
}

func (index *ruleCatalog) groupDetails() []category {
	result := append([]category(nil), categories...)
	for i, c := range result {
		for _, g := range groupSets {
			if c.ID != g.id {
				continue
			}
			var sets []string
			for _, key := range g.keys {
				sets = append(sets, fmt.Sprintf("%s (%d)", index.info.Sources[key], index.info.Counts[key]))
			}
			sort.Strings(sets)
			result[i].Domains = strings.Join(sets, " · ")
			if c.ID == "media" {
				result[i].Domains += " · 排除 " + index.info.Sources["games"]
			}
		}
	}
	return result
}
