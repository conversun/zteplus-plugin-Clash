package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestScheduleKeepsLastGoodAndRespectsEdits(t *testing.T) {
	a := fixture(t)
	id := addList(t, a, "main", sample)
	a.saved.URL = "https://example.org/sub"
	now := time.Now().Add(13 * time.Hour)
	ctx := context.Background()
	calls := 0
	next := sample
	download := func(_ context.Context, _ string, _ serverDialer, u *usage) ([]byte, error) {
		calls++
		if next == "" {
			return nil, errors.New("offline")
		}
		u.Total = 999
		return []byte(next), nil
	}
	a.scheduled(ctx, now, download)
	if calls != 0 {
		t.Fatal("contacted a subscription without opt-in")
	}
	api(t, a, "/edit", request{Source: id, Title: "main", Interval: 12}, 200)
	before := a.current.Load()
	next = ""
	a.scheduled(ctx, now, download)
	a.scheduled(ctx, now.Add(59*time.Minute), download)
	if calls != 1 || a.issues[id] == "" || before != a.current.Load() {
		t.Fatal("backoff")
	}
	next = strings.Replace(sample, "test-one", "unwanted", 1)
	a.scheduled(ctx, now.Add(time.Hour), download)
	if calls != 2 || a.saved.Policy.Choice != "test-one" || before != a.current.Load() {
		t.Fatal("silent node change")
	}
	next = sample
	a.scheduled(ctx, now.Add(2*time.Hour), download)
	if calls != 3 || a.saved.Usage.Total != 999 || a.issues[id] != "" || a.saved.Updated != now.Add(2*time.Hour).Unix() {
		t.Fatal("recovery")
	}
	a.scheduled(ctx, now.Add(15*time.Hour), func(_ context.Context, _ string, _ serverDialer, _ *usage) ([]byte, error) {
		api(t, a, "/edit", request{Source: id, Title: "edited", Interval: 0}, 200)
		return []byte(sample), nil
	})
	if a.saved.Title != "edited" || a.saved.Interval != 0 || a.saved.Usage.Total != 999 {
		t.Fatal("concurrent change lost")
	}
}

func addList(t *testing.T, a *app, title, raw string) string {
	t.Helper()
	r := api(t, a, "/preview", request{Title: title, YAML: raw}, 200)
	api(t, a, "/import", request{Ticket: r["Ticket"].(string)}, 200)
	return r["Preview"].(map[string]any)["ID"].(string)
}
func TestLegacyAndMultiSource(t *testing.T) {
	a := fixture(t)
	old := `{"Policy":{"Choice":"test-one","Builtin":true,"Enabled":true,"Except":"origin.example.org"},"Catalog":{"Items":[{"name":"test-one","type":"socks5","server":"node.example.org","port":443,"password":"do-not-leak"}]},"URL":"https://example.org/do-not-leak"}`
	if err := os.WriteFile(a.file, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	a.load()
	if a.saved.ID != "original" || !a.saved.Policy.Enabled || a.saved.URL == "" {
		t.Fatal("migration")
	}
	raw, _ := os.ReadFile(a.file)
	if string(raw) != old {
		t.Fatal("load wrote to flash")
	}
	live := a.current.Load()
	two := addList(t, a, "备用", sample)
	if a.current.Load() != live || len(a.saved.all()) != 2 {
		t.Fatal("active connection affected")
	}
	bad := a.saved.source
	bad.Catalog = catalog{Items: []node{{"name": "changed"}}}
	if a.commitSource(bad, "") == nil || a.current.Load() != live {
		t.Fatal("removed active node")
	}
	api(t, a, "/edit", request{Source: "original", Title: "原订阅", Interval: 24}, 200)
	api(t, a, "/remove", request{Source: "original"}, 400)
	api(t, a, "/select", request{Source: two, Policy: policy{Choice: "test-one"}}, 200)
	api(t, a, "/status", nil, 200)
	b := newApp(a.upstream, a.file)
	b.load()
	if b.saved.ID != two || b.saved.Others[0].Interval != 24 || b.saved.Policy.Except != "origin.example.org" || !b.saved.Policy.Enabled {
		t.Fatal("restore")
	}
	api(t, b, "/remove", request{Source: "original"}, 200)
	api(t, b, "/pause", request{}, 200)
	api(t, b, "/remove", request{Source: two}, 200)
	if len(b.saved.all()) != 0 || b.saved.Policy.Enabled {
		t.Fatal("still active")
	}
}
func TestSubscriptionMetadataAndLimits(t *testing.T) {
	a := fixture(t)
	u := readUsage("upload=123; download=456; total=999; expire=1893456000; secret=never")
	if u.Upload != 123 || u.Download != 456 || u.Total != 999 || u.Expire != 1893456000 {
		t.Fatal("quota")
	}
	id := addList(t, a, "A", sample)
	api(t, a, "/edit", request{Source: id, Title: "local", Interval: 12}, 400)
	api(t, a, "/edit", request{Source: id, Title: "https://do-not-leak.invalid"}, 400)
	api(t, a, "/edit", request{Source: id, Title: "x", Serial: 999}, 400)
	if a.saved.Title != "A" || a.saved.Policy.Enabled {
		t.Fatal("validation changed state")
	}
	for i := 1; i < maxSources; i++ {
		addList(t, a, "B", sample)
	}
	api(t, a, "/preview", request{Title: "overflow", YAML: sample}, 400)
	if len(a.saved.all()) != maxSources {
		t.Fatal("limit")
	}
}
func TestRatesAndConnectionPrivacy(t *testing.T) {
	a := fixture(t)
	for n := 1; n < 176; n++ {
		a.meter.down.Add(4000)
		a.meter.up.Add(1000)
		a.meter.sample(a.started.Add(time.Duration(n) * 2 * time.Second))
	}
	h := a.meter.history
	if len(h) != 150 || h[0].Up != 500 || h[149].Down != 2000 {
		t.Fatal(h)
	}
	a.meter.start(42, exampleAddr("192.0.2.3:80"), "demo.example.org", 443, "demo", "默认出口", nil)
	for _, details := range []bool{false, true} {
		raw, _ := json.Marshal(a.metrics(details))
		if strings.Contains(string(raw), "demo.example.org") != details {
			t.Fatal("unexpected connection visibility")
		}
	}
	a.meter.finish(42)
	if len(a.meter.connections) != 0 {
		t.Fatal("not released")
	}
}

type exampleAddr string

func (a exampleAddr) Network() string { return "tcp" }
func (a exampleAddr) String() string  { return string(a) }

func TestRenamePreservesScheduleIssueAndRetry(t *testing.T) {
	a := fixture(t)
	id := addList(t, a, "main", sample)
	a.saved.URL = "https://example.org/sub"
	api(t, a, "/edit", request{Source: id, Title: "main", Interval: 12}, 200)

	now := time.Now().Add(13 * time.Hour)
	calls := 0
	download := func(_ context.Context, _ string, _ serverDialer, _ *usage) ([]byte, error) {
		calls++
		return nil, errors.New("offline")
	}

	a.scheduled(context.Background(), now, download)
	if calls != 1 || a.issues[id] == "" || !a.retryAt[id].Equal(now.Add(time.Hour)) {
		t.Fatalf("expected initial failure backoff: calls=%d issue=%q retry=%v", calls, a.issues[id], a.retryAt[id])
	}

	// Renaming title only must preserve both issue and retry schedule.
	api(t, a, "/edit", request{Source: id, Title: "renamed", Interval: 12, Options: &downloadOptions{}}, 200)
	if a.issues[id] == "" || !a.retryAt[id].Equal(now.Add(time.Hour)) {
		t.Fatalf("rename cleared issue or retryAt: issue=%q retry=%v", a.issues[id], a.retryAt[id])
	}
	st := api(t, a, "/status", nil, 200)
	srcView := st["Sources"].([]any)[0].(map[string]any)
	if srcView["Title"] != "renamed" || srcView["LastError"] == "" {
		t.Fatalf("status source view lost LastError after rename: %v", srcView)
	}
	report := a.support()
	sourcesSection := report["来源"].(section)
	if !sourcesSection["来源 1"].(section)["更新失败"].(bool) {
		t.Fatalf("support report lost failure state after rename: %v", sourcesSection)
	}

	// Next-minute scheduler tick must still respect the 1-hour backoff.
	a.scheduled(context.Background(), now.Add(time.Minute), download)
	if calls != 1 {
		t.Fatalf("rename triggered premature retry: calls=%d", calls)
	}
	// After 1 hour, retry fires as scheduled.
	a.scheduled(context.Background(), now.Add(time.Hour), download)
	if calls != 2 {
		t.Fatalf("expected retry after 1 hour, calls=%d", calls)
	}

	// Changing download options or interval resets issue and retryAt.
	api(t, a, "/edit", request{Source: id, Title: "renamed", Interval: 12, Options: &downloadOptions{Family: "4"}}, 200)
	if a.issues[id] != "" || !a.retryAt[id].IsZero() {
		t.Fatalf("expected option change to clear issue and retryAt: issue=%q retry=%v", a.issues[id], a.retryAt[id])
	}
}

func TestCancelPreviewReleasesDraftAndRespectsConcurrentTicket(t *testing.T) {
	a := fixture(t)
	id := addList(t, a, "main", sample)
	a.saved.URL = "https://example.org/sub"
	api(t, a, "/edit", request{Source: id, Title: "main", Interval: 12}, 200)

	now := time.Now()
	a.saved.Updated = now.Add(-13 * time.Hour).Unix()
	calls := 0
	download := func(_ context.Context, _ string, _ serverDialer, u *usage) ([]byte, error) {
		calls++
		u.Total = int64(calls * 100)
		return []byte(sample), nil
	}

	// Open preview A, then concurrent preview B from another tab.
	pA := api(t, a, "/preview", request{Title: "draft-a", YAML: sample}, 200)
	ticketA := pA["Ticket"].(string)
	pB := api(t, a, "/preview", request{Title: "draft-b", YAML: sample}, 200)
	ticketB := pB["Ticket"].(string)

	// Cancelling stale ticketA must NOT clear draft B.
	api(t, a, "/cancel", request{Ticket: ticketA}, 200)
	if a.draft == nil || a.ticket != ticketB {
		t.Fatalf("stale cancel cleared newer draft: draft=%v ticket=%q", a.draft, a.ticket)
	}
	a.scheduled(context.Background(), now, download)
	if calls != 0 {
		t.Fatalf("scheduler ran while active draft B remained open: calls=%d", calls)
	}

	// Cancelling active ticketB releases draft immediately so due updates run without waiting 10 minutes.
	api(t, a, "/cancel", request{Ticket: ticketB}, 200)
	if a.draft != nil || a.ticket != "" {
		t.Fatalf("active cancel did not clear draft: draft=%v ticket=%q", a.draft, a.ticket)
	}
	a.scheduled(context.Background(), now.Add(time.Minute), download)
	if calls != 1 {
		t.Fatalf("scheduler did not run after draft cancel: calls=%d", calls)
	}

	// Uncancelled preview still expires after 10 minutes as fallback.
	a.saved.Updated = now.Add(-13 * time.Hour).Unix()
	api(t, a, "/preview", request{Title: "draft-c", YAML: sample}, 200)
	a.scheduled(context.Background(), now.Add(9*time.Minute), download)
	if calls != 1 {
		t.Fatalf("uncancelled draft expired too early: calls=%d", calls)
	}
	a.scheduled(context.Background(), now.Add(11*time.Minute), download)
	if calls != 2 {
		t.Fatalf("expired draft did not release fallback: calls=%d", calls)
	}
}
