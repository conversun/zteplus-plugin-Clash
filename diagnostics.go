package main

import (
	"context"
	"time"
)

// Fixed destinations only. Never include subscription URLs or raw network errors.
type checkResult struct {
	Title, Detail string
	State         string
}

func (a *app) diagnose(ctx context.Context) any {
	var checks []checkResult
	add := func(title, state, detail string) { checks = append(checks, checkResult{title, detail, state}) }
	if a.saved.Policy.Enabled {
		add("分流开关", "ok", "分流已启用，实际设备范围由宿主决定")
	} else {
		add("分流开关", "info", "当前直连，仍可手动检测节点")
	}
	if a.warning != "" {
		add("配置加载", "warn", a.warning)
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ips, err := a.dial.resolver.LookupNetIP(dnsCtx, "ip4", "www.gstatic.com")
	cancel()
	ok := false
	for _, ip := range ips {
		if public(ip) {
			ok = true
		}
	}
	if err != nil || !ok {
		add("上游 DNS", "warn", "未取得可用的公网 IPv4，请检查宿主 DNS 或过滤设置")
	} else {
		add("上游 DNS", "ok", "www.gstatic.com 已解析到公网 IPv4")
	}
	var ms int64
	v := a.saved.primary()
	if h := a.health(); h != nil {
		v = h.Selected
	}
	if n := a.saved.lookup(v); n != nil {
		r, err := a.monitorProbe(ctx, n)
		if err != nil {
			add("默认出口", "warn", err.Error())
		} else {
			ms = r["Millis"]
			add("默认出口", "ok", "通过所选出口访问 HTTPS 测试站点，返回 204")
		}
	} else {
		add("默认出口", "info", "尚未选择节点")
	}
	if a.failed.Load() > 0 {
		add("历史拨号", "info", "曾出现拨号失败，请结合总览和当前检测结果判断")
	}
	return map[string]any{"Checks": checks, "Millis": ms}
}
