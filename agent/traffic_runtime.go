package main

import (
	"context"
	"log"
	"net/http"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sync"
	"time"
)

type trafficRuntime struct {
	mu      sync.Mutex
	desired state
	status  health
	wake    chan struct{}
}

func (t *trafficRuntime) update(s state) {
	t.mu.Lock()
	changed := t.desired.Generation != s.Generation || t.desired.Lifecycle != s.Lifecycle || t.desired.NodeID != s.NodeID || !reflect.DeepEqual(t.desired.NodeModel, s.NodeModel)
	s.Entries = append([]entry(nil), s.Entries...)
	t.desired = s
	t.mu.Unlock()
	if changed {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}
func (t *trafficRuntime) snapshot() state    { t.mu.Lock(); defer t.mu.Unlock(); return t.desired }
func (t *trafficRuntime) setStatus(s health) { t.mu.Lock(); defer t.mu.Unlock(); t.status = s }
func (t *trafficRuntime) decorate(h *health) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.status
	h.StatsOK = s.StatsOK
	h.StatsIssue = s.StatsIssue
	h.StatsCheckedAt = s.StatsCheckedAt
	h.TrafficQueue = s.TrafficQueue
	h.TrafficGap = s.TrafficGap
	h.StreamID = s.StreamID
	h.TrafficLastSeq = s.TrafficLastSeq
	h.XrayVersion = s.XrayVersion
	h.NginxVersion = s.NginxVersion
	h.TLSOK = s.TLSOK
	h.DNSOK = s.DNSOK
	h.CertExpiresAt = s.CertExpiresAt
	h.LocalTransportOK = s.LocalTransportOK
	h.ProfileMatch = s.ProfileMatch
}
func activeUsers(s state, now time.Time) map[string]bool {
	m := map[string]bool{}
	for _, e := range s.Entries {
		m[e.UserID] = e.active(now)
	}
	return m
}
func (a *agent) registerDrain(ctx context.Context, q *trafficQueue) error {
	if q.data.DrainRegistered {
		return nil
	}
	if q.data.DrainToken == "" {
		n := cloneTraffic(q.data)
		s, e := token()
		if e != nil {
			return e
		}
		n.DrainToken = s
		n.DrainSeq = n.Seq
		if e = q.commit(n); e != nil {
			return e
		}
	}
	var ack struct {
		StreamID string `json:"stream_id"`
		Seq      int64  `json:"seq"`
	}
	body := struct {
		StreamID  string `json:"stream_id"`
		Seq       int64  `json:"seq"`
		TokenHash string `json:"token_hash"`
	}{q.data.StreamID, q.data.DrainSeq, tokenHash(q.data.DrainToken)}
	if e := a.request(ctx, http.MethodPost, "traffic/drain", body, &ack); e != nil {
		return e
	}
	if ack.StreamID != body.StreamID || ack.Seq != body.Seq {
		return errTrafficAck
	}
	n := cloneTraffic(q.data)
	n.DrainRegistered = true
	return q.commit(n)
}
func (a *agent) deliverTraffic(ctx context.Context, q *trafficQueue) error {
	if q.data.DrainRegistered {
		copy := agent{base: a.base, key: q.data.DrainToken, http: a.http}
		return copy.sendTraffic(ctx, q)
	}
	return a.sendTraffic(ctx, q)
}
func (a *agent) runTraffic(ctx context.Context) {
	t := a.traffic
	var q *trafficQueue
	var lastSample, lastDiag time.Time
	var stats health
	timer := time.NewTicker(15 * time.Second)
	defer timer.Stop()
	for ctx.Err() == nil {
		now := time.Now()
		desired := t.snapshot()
		if lastDiag.IsZero() || now.Sub(lastDiag) >= time.Minute {
			dc, cancel := context.WithTimeout(ctx, 6*time.Second)
			stats.XrayVersion = xrayVersion(dc, a.xray.binary)
			stats.NginxVersion = nginxVersion(dc)
			cancel()
			stats.TLSOK = nil
			stats.DNSOK = nil
			stats.CertExpiresAt = 0
			stats.LocalTransportOK = nil
			stats.ProfileMatch = nil
			if m := desired.NodeModel; m != nil && m.Version == 1 && m.Transport == "xhttp" {
				dc, cancel := context.WithTimeout(ctx, 7*time.Second)
				dns, tls, expiry := tlsDNS(dc, *m, true)
				cancel()
				stats.TLSOK = &tls
				stats.DNSOK = &dns
				stats.CertExpiresAt = expiry
				// The runtime service must not read root-only Nginx configs or
				// certificates. Local inbound proof is independent of public path
				// proof; a rewrittten path is never used to guess the endpoint.
				dc, cancel = context.WithTimeout(ctx, 5*time.Second)
				raw, e := a.xray.call(dc, "lsi", nil)
				cancel()
				if e == nil {
					_, _, _, _, _, ok := localXHTTP(raw, a.xray.inbound, true)
					stats.LocalTransportOK = &ok
				}
			}
			lastDiag = time.Now()
			t.setStatus(stats)
		}
		if q == nil {
			var e error
			q, e = openTraffic(filepath.Join(filepath.Dir(a.file), "traffic.json"), a.nodeID, trafficQuota)
			if e != nil {
				bad := false
				stats.StatsOK = &bad
				stats.StatsIssue = "journal_unavailable"
				stats.StatsCheckedAt = now.UnixMilli()
				t.setStatus(stats)
			}
		}
		if q != nil {
			retiring := desired.Lifecycle == "retiring" || desired.Lifecycle == "retired" || q.data.DrainToken != ""
			if desired.NodeID == a.nodeID && q.data.DrainToken == "" && (lastSample.IsZero() || now.Sub(lastSample) >= time.Minute || retiring) {
				sc, cancel := context.WithTimeout(ctx, 7*time.Second)
				epoch, pairs, e := a.xray.stats(sc)
				cancel()
				stamp := time.Now()
				issue := ""
				if e != nil {
					issue = "stats_unavailable"
				}
				active := activeUsers(desired, stamp)
				if e == nil {
					for id, on := range active {
						if on {
							p := pairs[id]
							if p.Up == nil || p.Down == nil {
								issue = "counter_missing"
								break
							}
						}
					}
				}
				// Missing per-user counters are handled individually. Only a source failure
				// invalidates the entire local response.
				recordIssue := ""
				if e != nil {
					recordIssue = "stats_unavailable"
				}
				if e = q.record(stamp.UnixMilli(), epoch, pairs, active, recordIssue); e != nil {
					issue = "journal_unavailable"
					log.Print("stats: local journal unavailable (access sync continues)")
				}
				ok := issue == ""
				stats.StatsOK = &ok
				stats.StatsIssue = issue
				stats.StatsCheckedAt = stamp.UnixMilli()
				lastSample = stamp
			}
			if q.data.DrainToken == "" {
				if e := q.seal(now.UnixMilli(), retiring); e != nil {
					bad := false
					stats.StatsOK = &bad
					stats.StatsIssue = "journal_unavailable"
				} else if retiring && q.data.Seq > 0 {
					dc, cancel := context.WithTimeout(ctx, 5*time.Second)
					_ = a.registerDrain(dc, q)
					cancel()
				}
			}
			if retiring && q.data.DrainToken != "" && !q.data.DrainRegistered {
				dc, cancel := context.WithTimeout(ctx, 5*time.Second)
				_ = a.registerDrain(dc, q)
				cancel()
			}
			for i := 0; i < 4 && q.first() != nil; i++ {
				dc, cancel := context.WithTimeout(ctx, 5*time.Second)
				e := a.deliverTraffic(dc, q)
				cancel()
				if e != nil {
					stats.StatsIssue = "delivery_pending"
					break
				}
			}
			// Pending hourly samples are not accepted yet, so queue includes both sealed
			// packets and unsent sample groups. Unknown coverage is separate from zero.
			queued := len(q.data.Packets) + len(q.data.Pending)
			gap := stats.StatsIssue != ""
			last := q.data.Seq
			stats.TrafficQueue = &queued
			stats.TrafficGap = &gap
			stats.StreamID = q.data.StreamID
			stats.TrafficLastSeq = &last
			t.setStatus(stats)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-t.wake: // allow sampling immediately before/after assignment changes
			lastSample = time.Time{}
			lastDiag = time.Time{}
		}
	}
}

var nginxSemver = regexp.MustCompile(`nginx/([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:\s|$)`)

func nginxVersion(ctx context.Context) string {
	p, e := exec.LookPath("nginx")
	if e != nil {
		return ""
	}
	out, e := commandOutput(ctx, p, []string{"-v"}, nil, 2048, func(cmd *exec.Cmd) { cmd.Stderr = cmd.Stdout })
	if e != nil {
		return ""
	}
	m := nginxSemver.FindSubmatch(out)
	if len(m) != 2 {
		return ""
	}
	return string(m[1])
}
