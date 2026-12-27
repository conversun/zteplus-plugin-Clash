package main

import (
	"errors"
	"strings"
	"sync"
	"time"
)

const eventLimit = 500
const (
	infoEvent  = "信息"
	warnEvent  = "警告"
	errorEvent = "错误"
)

// Only fixed labels and counters enter this buffer. Never pass raw errors,
// configuration values or flow metadata to record.
type event struct {
	At                    int64
	Level, Stage, Message string
	Count                 int64
}

type diagnosticSample struct {
	serial                        int64
	backup                        bool
	At                            int64
	DNS, Exit                     string
	ConnectMS, TotalMS, IPVersion int64
}

type eventLog struct {
	mu         sync.Mutex
	ring       [eventLimit]event
	next, size int
	version    uint64
	epoch      uint64
	until      time.Time
	previous   [6]int64
	last       *diagnosticSample
}

func (l *eventLog) append(now time.Time, level, stage, msg string, count int64) {
	if level == infoEvent && !now.Before(l.until) {
		return
	}
	l.ring[l.next] = event{now.Unix(), level, stage, msg, count}
	l.next = (l.next + 1) % eventLimit
	if l.size < eventLimit {
		l.size++
	}
	l.version++
}

func (l *eventLog) record(level, stage, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.append(time.Now(), level, stage, msg, 1)
}

func (l *eventLog) detail(enable bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.until = time.Time{}
	if enable {
		l.until = now.Add(10 * time.Minute)
	}
	l.version++
}

// Run on the existing sampling ticker, never on the forwarding path.
func (a *app) sampleEvents(now time.Time, clearLog bool) {
	l := &a.events
	l.mu.Lock()
	defer l.mu.Unlock()
	a.pool.Lock()
	full := a.pool.full
	a.pool.Unlock()
	totals := [6]int64{a.refused.Load(), a.failed.Load(), a.dnsFailed.Load(), full, a.dnsRetried.Load(), a.idleClosed.Load()}
	// Refusal is counted just before failed. Keep the difference monotonic
	// if this sample lands between the two increments.
	totals[1] = max(l.previous[1], totals[1]-totals[0])
	prev := l.previous
	l.previous = totals
	if clearLog {
		clear(l.ring[:])
		l.next, l.size, l.last = 0, 0, nil
		l.epoch++
		l.version++
		return
	}
	labels := [...]struct{ level, stage, msg string }{
		{warnEvent, "接入", "连接槽已满，拒绝新增连接"},
		{errorEvent, "接入", "连接失败（不含满槽拒绝）"},
		{errorEvent, "DNS", "上游查询失败"},
		{errorEvent, "DNS", "Fake-IP 映射池已满"},
		{infoEvent, "DNS", "转 TCP 重试"},
		{infoEvent, "连接", "回收空闲连接"},
	}
	for i, v := range totals {
		if n := v - prev[i]; n > 0 {
			item := labels[i]
			l.append(now, item.level, item.stage, item.msg, n)
		}
	}
}

type eventPage struct {
	Version   uint64
	Remaining int64
	Total     int
	Events    []event
}

func (l *eventLog) read(now time.Time, since uint64) (eventPage, *diagnosticSample) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := eventPage{Version: l.version, Total: l.size, Remaining: max(0, int64(l.until.Sub(now).Round(time.Second)/time.Second))}
	if since == 0 || since != l.version {
		p.Events = make([]event, l.size)
		for i := range p.Events {
			p.Events[i] = l.ring[(l.next+eventLimit-1-i)%eventLimit]
		}
	}
	return p, l.last
}

// Match known categories, never return text supplied by an adapter.
func failureLabel(err error) string {
	if errors.Is(err, errBindingChanged) {
		return "绑定端点变化，已保留原配置"
	}
	s := err.Error()
	for _, pair := range [][2]string{
		{"指纹不匹配", "节点证书指纹不匹配"},
		{"证书链不受信任", "TLS 证书链不受信任"},
		{"证书与域名不匹配", "TLS 证书与域名不匹配"},
		{"证书不在有效期", "TLS 证书有效期异常"},
		{"证书校验失败", "TLS 证书校验失败"},
		{"TLS 握手失败", "TLS 握手失败"},
		{"域名解析失败", "DNS 解析失败"},
		{"没有可用的公网", "无可用公网地址"},
		{"连接超时", "连接超时"},
		{"TCP 连接失败", "TCP 连接失败"},
		{"未返回 204", "测试站未返回 204"},
		{"订阅返回 HTTP", "订阅 HTTP 状态异常"},
		{"未找到支持的节点", "无可用节点"},
		{"未保存", "配置写入失败"},
	} {
		if strings.Contains(s, pair[0]) {
			return pair[1]
		}
	}
	return "操作失败，请在面板核对配置与网络"
}

func failureStage(stage string, err error) string {
	switch {
	case strings.HasPrefix(err.Error(), "下载订阅"):
		return "订阅下载"
	case strings.HasPrefix(err.Error(), "连接节点"):
		return "连接节点"
	case strings.HasPrefix(err.Error(), "经节点访问"), strings.HasPrefix(err.Error(), "测试站点"):
		return "测速站"
	}
	return stage
}

func (l *eventLog) operation(stage string, err error) {
	if err != nil {
		l.record(errorEvent, failureStage(stage, err), failureLabel(err))
		return
	}
	l.record(infoEvent, stage, "操作成功")
}

func (l *eventLog) switched(old pick, h health, backup pick) {
	if h.Selected != old {
		message := "已切回主节点"
		if h.Selected == backup {
			message = "已切换至备用节点"
		}
		l.mu.Lock()
		l.last = nil
		l.epoch++
		l.append(time.Now(), "切换", "自动切换", message, 1)
		l.mu.Unlock()
	}
	if h.PrimaryMS < 0 && h.BackupMS < 0 {
		l.record(errorEvent, "自动检测", "主备检测均失败，保留上次出口")
	} else if h.PrimaryMS < 0 {
		l.record(warnEvent, "自动检测", "主节点检测失败")
	} else if h.BackupMS < 0 {
		l.record(warnEvent, "自动检测", "备用节点检测失败")
	} else {
		l.record(infoEvent, "自动检测", "主备检测通过")
	}
}

func (l *eventLog) poolSwitched(old, next pick, reason string) {
	if old == next {
		return
	}
	msg := "已切换默认出口"
	switch reason {
	case "原出口复测失败":
		msg = "原出口复测失败，已切换至可用候选"
	case "发现更低延迟节点":
		msg = "延迟优选已切换至更快候选"
	}
	l.mu.Lock()
	l.last = nil
	l.epoch++
	l.append(time.Now(), "切换", "自动切换", msg, 1)
	l.mu.Unlock()
}
