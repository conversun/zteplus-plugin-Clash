package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

func deviceKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "-", ":"))
}

func normalizeDevices(p *plan) error {
	if len(p.Devices) == 0 {
		return nil
	}
	devices := make(map[string]pick, len(p.Devices))
	for key, v := range p.Devices {
		id := deviceKey(key)
		if _, exists := devices[id]; exists {
			return errors.New("设备规则地址重复")
		}
		devices[id] = v
	}
	p.Devices = devices
	return nil
}

func macKey(key string) bool {
	mac, err := net.ParseMAC(key)
	return err == nil && len(mac) == 6 && mac[0]&1 == 0 && mac.String() == key && key != "00:00:00:00:00:00"
}

type arpCache struct {
	sync.Mutex
	expires time.Time
	entries map[string]string
	bridge  string
}

func parseNeighbors(r io.Reader, bridge string) map[string]string {
	out := make(map[string]string)
	scan := bufio.NewScanner(io.LimitReader(r, 128<<10))
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 6 || (bridge != "" && fields[5] != bridge) {
			continue
		}
		ip, e := netip.ParseAddr(fields[0])
		flags, fe := strconv.ParseUint(fields[2], 0, 32)
		mac := strings.ToLower(fields[3])
		if e != nil || !ip.Is4() || !ip.IsPrivate() || fe != nil || flags&2 == 0 || !macKey(mac) {
			continue
		}
		if old, exists := out[fields[0]]; exists && old != mac {
			mac = ""
		}
		out[fields[0]] = mac
	}
	return out
}
func (c *arpCache) mac(ip string) string {
	c.Lock()
	defer c.Unlock()
	if time.Now().After(c.expires) {
		c.entries = nil
		if f, err := os.Open("/proc/net/arp"); err == nil {
			c.entries = parseNeighbors(f, c.bridge)
			f.Close()
		}
		c.expires = time.Now().Add(5 * time.Second)
	}
	return c.entries[ip]
}
func (a *app) deviceRoute(p plan, client, group string, fallback pick) (pick, string) {
	if client != "" && !macKey(client) {
		for id := range p.Devices {
			if strings.Contains(id, ":") {
				if mac := a.neighbors.mac(client); mac != "" {
					if dst, ok := p.Devices[mac]; ok {
						return dst, "设备规则"
					}
				}
				break
			}
		}
	}
	return p.route(client, group, fallback)
}

const fallbackSlots = 64

// Apply once at startup, before loading rules or accepting connections.
// The Go soft limit leaves room for mapped pages and non-Go memory.
func (a *app) applyResources(kib int) {
	capacity, limit := fallbackSlots, int64(19<<20)
	switch {
	case kib <= 0:
		a.profile = "保守"
	case kib < 360*1024:
		a.profile = "轻量"
	default:
		capacity, limit = 160, 28<<20
		a.profile = "标准"
		if kib >= 768*1024 {
			a.profile = "增强"
		}
	}
	debug.SetMemoryLimit(limit)
	a.slots = make(chan struct{}, capacity)
}

func (a *app) configureResources() {
	a.neighbors.bridge = os.Getenv("RPKG_LAN_BRIDGE")
	kib := 0
	if f, err := os.Open("/proc/meminfo"); err == nil {
		defer f.Close()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if len(fields) > 1 && fields[0] == "MemTotal:" {
				kib, _ = strconv.Atoi(fields[1])
				break
			}
		}
	}
	a.applyResources(kib)
}
