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

func (a *app) diagnose(ctx context.Context, enabled bool, warning string, n node) any {
	var checks []checkResult
	add := func(title, state, detail string) { checks = append(checks, checkResult{title, detail, state}) }
	if enabled {
		add("分流开关", "ok", "分流已启用，实际设备范围由宿主决定")
	} else {
		add("分流开关", "info", "当前直连，仍可手动检测节点")
	}
	if warning != "" {
		add("配置加载", "warn", warning)
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ips, err := a.dial.resolver.LookupNetIP(dnsCtx, "ip", "www.gstatic.com")
	cancel()
	v4, v6 := false, false
	for _, ip := range ips {
		if public(ip) {
			if ip.Unmap().Is4() {
				v4 = true
			} else {
				v6 = true
			}
		}
	}
	switch {
	case err != nil || (!v4 && !v6):
		add("上游 DNS", "warn", "未取得公网地址，请检查宿主 DNS")
	case v4 && v6:
		add("上游 DNS", "ok", "测试域名返回公网 IPv4 和 IPv6 地址")
	case v6:
		add("上游 DNS", "info", "测试域名仅返回公网 IPv6 地址")
	default:
		add("上游 DNS", "info", "测试域名仅返回公网 IPv4 地址")
	}
	var ms int64
	if n != nil {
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
		add("历史接入", "info", "曾出现接入失败或连接槽满，请结合总览和当前检测结果判断")
	}
	return map[string]any{"Checks": checks, "Millis": ms}
}
