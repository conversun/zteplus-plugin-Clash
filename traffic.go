package main

import (
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Counts payload successfully forwarded by this plugin. No headers or history on disk.
type meter struct {
	up, down         atomic.Int64
	mu               sync.Mutex
	last             time.Time
	prevUp, prevDown int64
	history          []point
	connections      map[int64]*flow
}
type point struct{ Up, Down int64 }
type flow struct {
	id                      int64
	client, host, node, via string
	close                   func()
	port                    uint16
	start                   time.Time
	up, down                atomic.Int64
}
type streamRow struct {
	ID, Age, Up, Down       int64
	Client, Host, Node, Via string
	Port                    uint16
}
type measuredWriter struct {
	w              io.Writer
	counter, total *atomic.Int64
}

func (m measuredWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if n > 0 {
		m.counter.Add(int64(n))
		if m.total != nil {
			m.total.Add(int64(n))
		}
	}
	return n, err
}
func (m *meter) start(id int64, remote net.Addr, host string, port uint16, node, via string, closeFn func()) *flow {
	ip, _, _ := net.SplitHostPort(remote.String())
	f := &flow{id: id, client: ip, host: host, node: node, via: via, close: closeFn, port: port, start: time.Now()}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.connections == nil {
		m.connections = make(map[int64]*flow)
	}
	m.connections[id] = f
	return f
}
func (m *meter) disconnect(id int64) bool {
	m.mu.Lock()
	f := m.connections[id]
	m.mu.Unlock()
	if f == nil || f.close == nil {
		return false
	}
	f.close()
	return true
}
func (m *meter) finish(id int64) { m.mu.Lock(); defer m.mu.Unlock(); delete(m.connections, id) }
func (m *meter) sample(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	up, down := m.up.Load(), m.down.Load()
	if !m.last.IsZero() {
		secs := now.Sub(m.last).Seconds()
		if secs <= 0 {
			return
		}
		if len(m.history) >= 150 {
			copy(m.history, m.history[1:])
			m.history = m.history[:149]
		}
		m.history = append(m.history, point{int64(float64(up-m.prevUp) / secs), int64(float64(down-m.prevDown) / secs)})
	}
	m.prevUp, m.prevDown, m.last = up, down, now
}
func (a *app) metrics(details bool) any {
	m := &a.meter
	m.mu.Lock()
	defer m.mu.Unlock()
	var rows []streamRow
	if details {
		for _, f := range m.connections {
			rows = append(rows, streamRow{f.id, int64(time.Since(f.start).Seconds()), f.up.Load(), f.down.Load(), f.client, f.host, f.node, f.via, f.port})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID > rows[j].ID })
	}
	return map[string]any{"Health": a.health(), "History": append([]point{}, m.history...), "Up": m.up.Load(), "Down": m.down.Load(), "Connections": rows,
		"Hits": a.hits.Load(), "Bypass": a.bypass.Load(), "Active": a.active.Load(), "Opened": a.opened.Load(), "Failed": a.failed.Load(), "Uptime": int64(time.Since(a.started).Seconds()), "Serial": a.serial.Load()}
}
