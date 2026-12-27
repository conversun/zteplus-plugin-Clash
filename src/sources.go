package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxSources = 8
const maxNodes = 512

type usage struct{ Upload, Download, Total, Expire int64 }

func readUsage(header string) (u usage) {
	for _, p := range strings.Split(header, ";") {
		k, v, _ := strings.Cut(p, "=")
		val, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			u.Upload = val
		case "download":
			u.Download = val
		case "total":
			u.Total = val
		case "expire":
			if val < 253402300800 {
				u.Expire = val
			}
		}
	}
	return
}

type source struct {
	Pins           map[string]certBinding `json:",omitempty"`
	AllowInsecure  bool                   `json:",omitempty"`
	ID, Title, URL string
	Options        downloadOptions
	Catalog        catalog
	Updated        int64
	Usage          usage
	Interval       int
}

// The active source stays at the top level to read 0.1.x without rewriting it.
type settings struct {
	Manual    manualConfig
	Plan      plan
	Favorites []pick
	Policy    policy
	source
	Others []source
}
type sourceView struct {
	Options       downloadOptions
	Notes         map[string]int
	ID, Title     string
	SingBox       bool `json:",omitempty"`
	AllowInsecure bool `json:",omitempty"`
	Remote        bool
	Updated       int64
	Usage         usage
	Interval      int
	Nodes         []label
	Skipped       int
	LastError     string
}

func (s source) view(issue string) sourceView {
	return sourceView{s.Options, s.Catalog.Notes, s.ID, s.Title, s.Catalog.SingBox, s.AllowInsecure, s.URL != "", s.Updated, s.Usage, s.Interval, s.labels(), s.Catalog.Skipped, issue}
}
func (s settings) all() []source {
	if len(s.Catalog.Items) == 0 {
		return nil
	}
	return append([]source{s.source}, s.Others...)
}
func (s settings) find(id string) (source, bool) {
	if id == "" {
		id = s.ID
	}
	for _, src := range s.all() {
		if src.ID == id {
			return src, true
		}
	}
	return source{}, false
}
func (s source) rawNode(name string) node {
	for _, n := range s.Catalog.Items {
		if n["name"] == name {
			return n
		}
	}
	return nil
}
func (s settings) views(issues map[string]string) []sourceView {
	list := []sourceView{}
	for _, src := range s.all() {
		list = append(list, src.view(issues[src.ID]))
	}
	return list
}
func (s settings) valid() error {
	count := 0
	list := s.all()
	if len(list) > maxSources {
		return errors.New("最多保存 8 个来源")
	}
	for _, src := range list {
		count += len(src.Catalog.Items)
		if err := src.validatePins(); err != nil {
			return err
		}
		if err := src.Options.validate(); err != nil {
			return err
		}
		if src.ID == "" || !validTitle(src.Title) {
			return errors.New("来源名称应为 1 至 40 个字符，请勿填写链接")
		}
		if src.Interval != 0 && (src.URL == "" || src.Interval != 12 && src.Interval != 24 && src.Interval != 72) {
			return errors.New("无效的订阅更新周期")
		}
	}
	if count > maxNodes {
		return errors.New("全部来源合计最多 512 个节点，请精简后再试")
	}
	return s.validatePlan()
}
func validTitle(t string) bool {
	return strings.TrimSpace(t) != "" && utf8.RuneCountInString(t) <= 40 && !strings.ContainsAny(t, "\n\r\x00") && !strings.Contains(t, "://")
}
func token() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func (s settings) put(src source) settings {
	if src.ID == s.ID || s.ID == "" {
		s.source = src
		return s
	}
	s.Others = slices.Clone(s.Others)
	for i := range s.Others {
		if s.Others[i].ID == src.ID {
			s.Others[i] = src
			return s
		}
	}
	s.Others = append(s.Others, src)
	return s
}
func (s settings) activate(id, name string) (settings, error) {
	if id == "" {
		id = s.ID
	}
	if id != s.ID {
		s.Others = slices.Clone(s.Others)
		for i := range s.Others {
			if s.Others[i].ID == id {
				s.source, s.Others[i] = s.Others[i], s.source
				break
			}
		}
	}
	if id != s.ID || s.get(name) == nil {
		return s, errors.New("节点已变更，请刷新节点列表")
	}
	s.Policy.Choice = name
	return s, nil
}

func (a *app) preview(ctx context.Context, in request, saved settings, version int64) (any, error) {
	var src source
	if in.Source != "" {
		var ok bool
		src, ok = saved.find(in.Source)
		if !ok {
			return nil, errors.New("来源已被删除")
		}
	} else if in.Refresh {
		src = saved.source
	} else {
		src.ID = token()
	}
	if t := strings.TrimSpace(in.Title); t != "" {
		src.Title = t
	}
	raw := []byte(in.YAML)
	if !in.Refresh {
		src.URL = strings.TrimSpace(in.URL)
		src.Options = downloadOptions{}
		if in.Options != nil {
			src.Options = *in.Options
		}
	}
	if in.Refresh && src.URL == "" {
		return nil, errors.New("本地文件请重新导入")
	}
	src.Usage = usage{}
	if src.URL != "" {
		var err error
		raw, err = a.download(ctx, src, &src.Usage, fetch)
		if err != nil {
			return nil, err
		}
	} else {
		src.Interval = 0
	}
	if src.Title == "" {
		kind := "本地配置"
		if src.URL != "" {
			kind = "在线订阅"
		}
		src.Title = fmt.Sprintf("%s %d", kind, len(saved.all())+1)
	}
	cat, err := parseCatalog(raw)
	if err != nil {
		return nil, err
	}
	src.Catalog = cat
	src.Updated = time.Now().Unix()
	candidate := saved.put(src)
	if err = candidate.valid(); err != nil {
		return nil, err
	}
	if data, e := json.Marshal(candidate); e != nil || len(data) > 512<<10 {
		return nil, errors.New("导入后保存配置将超过 512 KiB，请精简节点或移除不用的来源")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil || version != a.serial.Load() {
		return nil, errors.New("配置已变更或预览已取消，请重新解析")
	}
	a.draft = &src
	a.ticket = token()
	a.expires = time.Now().Add(10 * time.Minute)
	return map[string]any{"Ticket": a.ticket, "Nodes": src.labels(), "Skipped": cat.Skipped, "Preview": src.view("")}, nil
}

func (a *app) sourceAction(path string, in request) error {
	s := a.saved
	src, ok := s.find(in.Source)
	if !ok || in.Source == "" {
		return errors.New("未找到来源")
	}
	switch path {
	case "/select":
		var err error
		s, err = s.activate(src.ID, in.Policy.Choice)
		if err != nil {
			return err
		}
		return a.apply(s, true)
	case "/edit":
		previous, _ := s.find(src.ID)
		src.Title = strings.TrimSpace(in.Title)
		src.Interval = in.Interval
		if in.Options != nil {
			src.Options = *in.Options
		}
		if in.AllowInsecure != nil {
			src.AllowInsecure = *in.AllowInsecure
		}
		s = s.put(src)
		optionsChanged := src.Options != previous.Options
		intervalChanged := src.Interval != previous.Interval
		insecureChanged := src.AllowInsecure != previous.AllowInsecure
		if (src.Options.Family != previous.Options.Family || insecureChanged) && (s.ID == src.ID || s.Plan.references(src.ID) || s.poolUsesSource(s.Plan, src.ID)) {
			if err := a.apply(s, true); err != nil {
				return err
			}
			if optionsChanged || intervalChanged {
				delete(a.issues, src.ID)
				delete(a.retryAt, src.ID)
			}
			return nil
		}
		if err := a.storeOnly(s); err != nil {
			return err
		}
		if optionsChanged || intervalChanged {
			delete(a.issues, src.ID)
			delete(a.retryAt, src.ID)
		}
		return nil
	case "/remove":
		removingActiveExit := false
		if h := a.health(); h != nil && h.Selected.Source == src.ID {
			removingActiveExit = true
		}
		if src.ID == s.ID {
			if s.Policy.Enabled || s.Manual.Enabled {
				return errors.New("请先切换到其他来源或暂停所有代理")
			}
			s.source = source{}
			s.Policy.Choice = ""
			if len(s.Others) > 0 {
				s.source = s.Others[0]
				s.Others = s.Others[1:]
			}
		} else {
			s.Others = slices.DeleteFunc(slices.Clone(s.Others), func(v source) bool { return v.ID == src.ID })
		}
		if removingActiveExit && (s.Policy.Enabled || s.Manual.Enabled) {
			s.cleanStars()
			if err := a.apply(s, true); err != nil {
				return err
			}
			delete(a.issues, src.ID)
			delete(a.retryAt, src.ID)
			return nil
		}
	}
	if err := a.storeOnly(s); err != nil {
		return err
	}
	delete(a.issues, src.ID)
	delete(a.retryAt, src.ID)
	return nil
}

func (s *settings) cleanStars() {
	var keep []pick
	for _, p := range s.Favorites {
		if s.lookup(p) != nil {
			keep = append(keep, p)
		}
	}
	s.Favorites = keep
}

// Changes to inactive sources or metadata must not disturb active sessions.
func (a *app) storeOnly(s settings) error {
	s.cleanStars()
	if err := s.valid(); err != nil {
		return err
	}
	if err := persist(a.file, s); err != nil {
		return err
	}
	a.saved = s
	a.warning = ""
	a.serial.Add(1)
	a.draft = nil
	a.ticket = ""
	a.expires = time.Time{}
	a.syncPool(s)
	return nil
}
func (a *app) commitSource(src source, choice string) error {
	s := a.saved.put(src)
	if old, ok := a.saved.find(src.ID); ok && old.Options.Family == src.Options.Family && old.AllowInsecure == src.AllowInsecure && reflect.DeepEqual(old.Catalog.Items, src.Catalog.Items) &&
		(s.ID != src.ID || choice == "" || choice == s.Policy.Choice) {
		return a.storeOnly(s)
	}
	poolAffected := s.Plan.isPool() && (s.poolUsesSource(s.Plan, src.ID) || s.ID == src.ID)
	if poolAffected {
		if s.Plan.Pool.Mode == "picks" {
			kept := make([]pick, 0, len(s.Plan.Pool.Picks))
			for _, v := range s.Plan.Pool.Picks {
				if v.Source != src.ID || src.get(v.Name) != nil {
					kept = append(kept, v)
				}
			}
			poolCopy := *s.Plan.Pool
			poolCopy.Picks = kept
			s.Plan.Pool = &poolCopy
		}
		s.cleanStars()
		cands := s.poolCandidates(s.Plan)
		if len(cands) == 0 {
			return errors.New("更新后自动优选候选为空，已保留原配置")
		}
		if s.ID == src.ID && choice != "" && slices.Contains(cands, pick{src.ID, choice}) {
			s.Policy.Choice = choice
		} else if !slices.Contains(cands, s.primary()) {
			var err error
			s, err = s.activate(cands[0].Source, cands[0].Name)
			if err != nil {
				return err
			}
		}
		activeExit := pick{}
		if h := a.health(); h != nil {
			activeExit = h.Selected
		}
		if livePoolAdaptersUnchanged(a.saved, s, cands, activeExit) {
			return a.storeOnly(s)
		}
		return a.apply(s, true)
	}
	if s.ID != src.ID {
		if s.Plan.references(src.ID) {
			return a.apply(s, true)
		}
		return a.storeOnly(s)
	}
	if choice == "" {
		choice = s.Policy.Choice
	}
	if choice == "" && len(src.Catalog.Items) > 0 {
		choice, _ = src.Catalog.Items[0]["name"].(string)
	}
	if src.get(choice) == nil {
		return errors.New("更新后原节点已消失，请手动选定新节点。原配置已保留")
	}
	s.Policy.Choice = choice
	return a.apply(s, true)
}

func (a *app) background(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var tick int
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.meter.sample(now)
			a.reapIdle(now)
			a.sampleEvents(now, false)
			tick++
			if tick%30 == 0 {
				go a.scheduled(ctx, now, fetch)
			}
		}
	}
}

// Only opted-in sources are refreshed, one per minute at most. Do not hold the
// state lock during I/O, and discard responses if the user has edited meanwhile.
func (a *app) scheduled(ctx context.Context, now time.Time, download func(context.Context, string, serverDialer, *usage) ([]byte, error)) {
	a.mu.Lock()
	if now.After(a.expires) {
		a.draft = nil
		a.ticket = ""
		a.expires = time.Time{}
	}
	if a.draft != nil {
		a.mu.Unlock()
		return
	}
	var next source
	version := a.serial.Load()
	for _, src := range a.saved.all() {
		if src.Interval > 0 && src.URL != "" && now.Unix() >= src.Updated+int64(src.Interval)*3600 && !now.Before(a.retryAt[src.ID]) {
			next = src
			break
		}
	}
	a.mu.Unlock()
	if next.ID == "" {
		return
	}
	var u usage
	raw, err := a.download(ctx, next, &u, download)
	if err == nil {
		next.Catalog, err = parseCatalog(raw)
	}
	if ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if a.stopping || version != a.serial.Load() || a.draft != nil {
		return
	}
	if err == nil {
		next.Usage = u
		next.Updated = now.Unix()
		err = a.commitSource(next, "")
	}
	if err != nil {
		a.events.operation("定时更新", err)
		a.issues[next.ID] = "更新失败，保留原配置，1 小时后重试"
		if errors.Is(err, errBindingChanged) {
			a.issues[next.ID] = err.Error()
		}
		a.retryAt[next.ID] = now.Add(time.Hour)
		a.serial.Add(1)
		return
	}
	a.events.operation("定时更新", nil)
	delete(a.issues, next.ID)
	delete(a.retryAt, next.ID)
}
