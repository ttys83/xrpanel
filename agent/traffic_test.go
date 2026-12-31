package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

const userA = "10000000-0000-4000-8000-000000000001"
const nodeA = "20000000-0000-4000-8000-000000000001"

func pair(u, d int64) counterPair { return counterPair{Up: &u, Down: &d} }
func TestTrafficDurableReplayAndEpoch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "traffic.json")
	q, e := openTraffic(p, nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	t0 := time.Date(2026, 1, 1, 12, 0, 1, 0, time.UTC).UnixMilli()
	active := map[string]bool{userA: true}
	if e = q.record(t0, "a", map[string]counterPair{userA: pair(100, 300)}, active, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+60000, "a", map[string]counterPair{userA: pair(120, 350)}, active, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(t0+60000, true); e != nil {
		t.Fatal(e)
	}
	packet := q.first()
	if packet == nil {
		t.Fatal("no packet")
	}
	var batch trafficBatch
	if json.Unmarshal([]byte(packet.Payload), &batch) != nil {
		t.Fatal("bad batch")
	}
	if batch.Samples[0].Upload != 20 || batch.Samples[0].Download != 50 || batch.Samples[0].Complete {
		t.Fatalf("wrong first bucket: %+v", batch.Samples[0])
	}
	q, e = openTraffic(p, nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	if got := q.first(); got == nil || *got != *packet {
		t.Fatal("lost immutable packet")
	}
	wrong := *packet
	wrong.Digest = "bad"
	if q.ack(wrong) == nil {
		t.Fatal("accepted wrong ack")
	}
	if e = q.ack(*packet); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+120000, "b", map[string]counterPair{userA: pair(500, 700)}, active, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(t0+120000, true); e != nil {
		t.Fatal(e)
	}
	packet = q.first()
	_ = json.Unmarshal([]byte(packet.Payload), &batch)
	if packet.Seq != 2 || batch.Samples[0].Upload != 500 || batch.Samples[0].Download != 700 || batch.Samples[0].Complete {
		t.Fatalf("epoch loss not marked: %+v", batch)
	}
}
func TestTrafficFailurePreservesBaselineAndCoverage(t *testing.T) {
	q, e := openTraffic(filepath.Join(t.TempDir(), "traffic.json"), nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	active := map[string]bool{userA: true}
	t0 := int64(1767268801000)
	if e = q.record(t0, "a", map[string]counterPair{userA: pair(7, 19)}, active, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+60000, "", nil, active, "stats_unavailable"); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+120000, "a", map[string]counterPair{userA: pair(17, 21)}, active, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(t0+120000, true); e != nil {
		t.Fatal(e)
	}
	var batch trafficBatch
	_ = json.Unmarshal([]byte(q.first().Payload), &batch)
	s := batch.Samples[0]
	if s.Upload != 10 || s.Download != 2 || s.Complete {
		t.Fatalf("gap incorrectly accounted %+v", s)
	}
	// The quota cannot advance baseline and silently drop a delta.
	old := q.data.Last[userA]
	q.limit = 4
	if !errors.Is(q.record(t0+180000, "a", map[string]counterPair{userA: pair(100, 100)}, active, ""), errTrafficQuota) {
		t.Fatal("expected quota failure")
	}
	if q.data.Last[userA] != old {
		t.Fatal("baseline advanced on failure")
	}
}
func TestTrafficACKLost(t *testing.T) {
	q, e := openTraffic(filepath.Join(t.TempDir(), "traffic.json"), nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UnixMilli()
	if e = q.record(now, "a", map[string]counterPair{userA: pair(0, 0)}, map[string]bool{userA: true}, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(now, true); e != nil {
		t.Fatal(e)
	}
	p := *q.first()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var got trafficPacket
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got != p {
			t.Errorf("replay changed: %+v", got)
		}
		if calls == 1 {
			http.Error(w, "lost", 503)
			return
		}
		_ = json.NewEncoder(w).Encode(got)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	a := agent{base: u, http: srv.Client()}
	if a.sendTraffic(context.Background(), q) == nil {
		t.Fatal("expected failure")
	}
	if q.first() == nil {
		t.Fatal("lost packet")
	}
	if e = a.sendTraffic(context.Background(), q); e != nil {
		t.Fatal(e)
	}
	if q.first() != nil {
		t.Fatal("acked packet retained")
	}
}
func TestTrafficStatsParsing(t *testing.T) {
	v, e := parseCounterResponse([]byte(`{"stat":[{"name":"user>>>aironet.` + userA + `@managed.invalid>>>traffic>>>uplink","value":"123"},{"name":"user>>>aironet.` + userA + `@managed.invalid>>>traffic>>>downlink","value":456},{"name":"user>>>unmanaged@example.com>>>traffic>>>uplink","value":"999"}]}`))
	if e != nil {
		t.Fatal(e)
	}
	if len(v) != 1 || *v[userA].Up != 123 || *v[userA].Down != 456 {
		t.Fatalf("invalid parsed result: %+v", v)
	}
	if _, e = parseCounterResponse([]byte(`{"stat":[{"name":"user>>>aironet.` + userA + `@managed.invalid>>>traffic>>>uplink","value":"-1"}]}`)); e == nil {
		t.Fatal("negative counter accepted")
	}
}

func TestNoDuplicateCredentialReadyOrRemoved(t *testing.T) {
	a := entry{UserID: userA, UUID: "30000000-0000-4000-8000-000000000001", Active: true, Version: 1}
	users := map[string]account{a.email(): {Type: "xray.proxy.vless.Account", ID: a.UUID}, "unmanaged@local": {Type: "xray.proxy.vless.Account", ID: a.UUID}}
	if verifiedStatus(users, a, "", time.Now()) != "error" {
		t.Fatal("duplicate credential reported ready")
	}
	delete(users, a.email())
	a.Active = false
	if verifiedStatus(users, a, "", time.Now()) != "error" {
		t.Fatal("duplicate credential reported removed")
	}
	delete(users, "unmanaged@local")
	if verifiedStatus(users, a, "", time.Now()) != "removed" {
		t.Fatal("missing account not reported removed")
	}
}

func TestLazyCountersAndMeasuredZero(t *testing.T) {
	q, e := openTraffic(filepath.Join(t.TempDir(), "traffic.json"), nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	t0 := int64(1767268801000)
	users := map[string]bool{userA: true}
	// Xray creates counters when the first client actually connects. A successful
	// empty query establishes their absence, not measured zero traffic.
	if e = q.record(t0, "a", map[string]counterPair{}, users, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+60000, "a", map[string]counterPair{userA: pair(100, 200)}, users, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(t0+60000, true); e != nil {
		t.Fatal(e)
	}
	p := *q.first()
	var b trafficBatch
	_ = json.Unmarshal([]byte(p.Payload), &b)
	if b.Samples[0].Upload != 100 || b.Samples[0].Download != 200 || b.Samples[0].Complete {
		t.Fatalf("first traffic lost/missing coverage: %+v", b)
	}
	if e = q.ack(p); e != nil {
		t.Fatal(e)
	}
	if e = q.record(t0+120000, "a", map[string]counterPair{userA: pair(100, 200)}, users, ""); e != nil {
		t.Fatal(e)
	}
	if e = q.seal(t0+120000, true); e != nil {
		t.Fatal(e)
	}
	_ = json.Unmarshal([]byte(q.first().Payload), &b)
	if b.Samples[0].Upload != 0 || b.Samples[0].Download != 0 || !b.Samples[0].Complete {
		t.Fatalf("measured zero reported as missing: %+v", b)
	}
}
func TestLongGapAndFinalRevocationSample(t *testing.T) {
	q, e := openTraffic(filepath.Join(t.TempDir(), "traffic.json"), nodeA, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	t0 := int64(1767268801000)
	users := map[string]bool{userA: true}
	if e = q.record(t0, "a", map[string]counterPair{userA: pair(10, 20)}, users, ""); e != nil {
		t.Fatal(e)
	}
	at := t0 + 100*24*trafficHour
	users[userA] = false
	if e = q.record(at, "a", map[string]counterPair{userA: pair(110, 220)}, users, ""); e != nil {
		t.Fatal(e)
	}
	if len(q.data.Pending) > 2 {
		t.Fatal("long gap expanded to excessive fake measurements")
	}
	if e = q.seal(at, true); e != nil {
		t.Fatal(e)
	}
	var b trafficBatch
	_ = json.Unmarshal([]byte(q.first().Payload), &b)
	var up, down int64
	for _, s := range b.Samples {
		up += s.Upload
		down += s.Download
		if s.Complete {
			t.Fatal("long unobserved span reported complete")
		}
	}
	if up != 100 || down != 200 {
		t.Fatalf("final available sample not retained: %+v", b)
	}
	if e = q.record(at+60000, "a", map[string]counterPair{userA: pair(120, 250)}, users, ""); e != nil {
		t.Fatal(e)
	}
	if len(q.data.Pending) != 0 {
		t.Fatal("retired user still sampled")
	}
}
