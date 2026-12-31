package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const trafficQuota = 16 << 20 // journal; one additional journal-sized temp file is required
const trafficHour int64 = 3600000
const safeBytes int64 = 1<<53 - 1

var errTrafficQuota = errors.New("traffic journal quota reached")

type counterPair struct{ Up, Down *int64 }
type counterBase struct {
	Up, Down, At, Seen            int64
	HaveUp, HaveDown, Active, Gap bool
	Epoch                         string
}
type trafficSample struct {
	UserID   string  `json:"user_id"`
	From     int64   `json:"from"`
	To       int64   `json:"to"`
	Upload   int64   `json:"upload"`
	Download int64   `json:"download"`
	Complete bool    `json:"complete"`
	Reason   *string `json:"reason"`
}
type trafficBatch struct {
	Samples []trafficSample `json:"samples"`
}
type trafficPacket struct {
	StreamID string `json:"stream_id"`
	Seq      int64  `json:"seq"`
	Digest   string `json:"digest"`
	Payload  string `json:"payload,omitempty"`
}
type trafficJournal struct {
	NodeID, StreamID string
	Seq              int64
	Last             map[string]counterBase
	Pending          map[string]trafficSample
	Packets          []trafficPacket
	DrainToken       string
	DrainSeq         int64
	DrainRegistered  bool
}
type trafficQueue struct {
	path      string
	limit     int
	data      trafficJournal
	uncertain bool
}

func streamUUID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func openTraffic(path, node string, limit int) (*trafficQueue, error) {
	q := &trafficQueue{path: path, limit: limit}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		id, e := streamUUID()
		if e != nil {
			return nil, e
		}
		q.data = trafficJournal{NodeID: node, StreamID: id, Last: map[string]counterBase{}, Pending: map[string]trafficSample{}}
		if e = q.commit(q.data); e != nil {
			return nil, e
		}
		return q, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > int64(limit) {
		return nil, errors.New("invalid traffic journal")
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || json.Unmarshal(raw, &q.data) != nil || q.data.NodeID != node || !uuidPattern.MatchString(q.data.StreamID) || q.data.Seq < 0 || q.data.Seq > safeBytes || q.data.Last == nil || q.data.Pending == nil {
		return nil, errors.New("invalid traffic journal")
	}
	var last int64
	for _, p := range q.data.Packets {
		if p.StreamID != q.data.StreamID || p.Seq <= last || p.Seq > q.data.Seq || p.Digest != payloadDigest(p.Payload) {
			return nil, errors.New("damaged traffic queue")
		}
		last = p.Seq
	}
	return q, nil
}
func cloneTraffic(d trafficJournal) trafficJournal {
	n := d
	n.Last = make(map[string]counterBase, len(d.Last))
	for k, v := range d.Last {
		n.Last[k] = v
	}
	n.Pending = make(map[string]trafficSample, len(d.Pending))
	for k, v := range d.Pending {
		n.Pending[k] = v
	}
	n.Packets = append([]trafficPacket(nil), d.Packets...)
	return n
}
func (q *trafficQueue) commit(next trafficJournal) error {
	raw, e := json.Marshal(next)
	if e != nil {
		return e
	}
	if len(raw) > q.limit {
		return errTrafficQuota
	}
	f, e := os.CreateTemp(filepath.Dir(q.path), ".traffic-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), q.path); e != nil {
		return e
	}
	q.data = next
	q.uncertain = true // after rename the new image is authoritative, but do not send until the directory is durable
	d, e := os.Open(filepath.Dir(q.path))
	if e != nil {
		return e
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return e
	}
	q.uncertain = false
	return nil
}
func payloadDigest(payload string) string {
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:])
}
func reasonPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
func hourOf(end int64) int64 { return (end - 1) / trafficHour }
func (d *trafficJournal) merge(s trafficSample) error {
	if s.To <= s.From || s.From < 0 || s.Upload < 0 || s.Download < 0 || s.Upload > safeBytes || s.Download > safeBytes {
		return errors.New("invalid traffic measurement")
	}
	k := strconv.FormatInt(hourOf(s.To), 10) + ":" + s.UserID
	p, ok := d.Pending[k]
	if !ok {
		d.Pending[k] = s
		return nil
	}
	if p.Upload > safeBytes-s.Upload || p.Download > safeBytes-s.Download {
		return errors.New("traffic quantity exceeds protocol range")
	}
	if p.To < s.From || s.To < p.From {
		p.Complete = false
		p.Reason = reasonPtr("coverage_gap")
	}
	p.From = min(p.From, s.From)
	p.To = max(p.To, s.To)
	p.Upload += s.Upload
	p.Download += s.Download
	if !s.Complete {
		p.Complete = false
		if p.Reason == nil {
			p.Reason = s.Reason
		}
	}
	d.Pending[k] = p
	return nil
}

// Do not distribute unknown bytes among hours. Each uncovered hour is a marked gap;
// the entire observed delta is attributed to the final sample's hour, also incomplete.
func (d *trafficJournal) measurement(s trafficSample) error {
	if hourOf(s.To) == s.From/trafficHour {
		return d.merge(s)
	}
	s.Complete = false
	s.Reason = reasonPtr("hour_boundary")
	// Only the first bucket needs a marker (it may already have a valid
	// partial sample). Entirely unobserved intervening buckets remain absent,
	// i.e. no data; never allocate thousands of zero rows because of an outage.
	firstEnd := (s.From/trafficHour + 1) * trafficHour
	if firstEnd < s.To {
		g := trafficSample{UserID: s.UserID, From: s.From, To: firstEnd, Complete: false, Reason: reasonPtr("hour_boundary")}
		if e := d.merge(g); e != nil {
			return e
		}
	}
	return d.merge(s)
}
func delta(now *int64, last int64, have, epochChanged bool) (int64, bool) {
	if now == nil {
		return 0, false
	}
	if epochChanged {
		return *now, false
	}
	if !have {
		// A successful earlier query in the same process proved that this
		// counter did not exist. Its first observed value is real post-baseline
		// traffic, though coverage of the interval remains incomplete.
		return *now, false
	}
	if *now < last {
		return *now, false
	}
	return *now - last, true
}

// active also contains revoked users for one best-effort last sample. A baseline is retained
// for a reactivated user; bytes cannot be counted twice simply by removing/re-adding a user.
func (q *trafficQueue) record(now int64, epoch string, counters map[string]counterPair, active map[string]bool, issue string) error {
	n := cloneTraffic(q.data)
	// A process epoch change is determined independently of values: even a larger post-reset
	// counter must not subtract bytes belonging to the former process.
	for id, isActive := range active {
		if !uuidPattern.MatchString(id) {
			continue
		}
		b, known := n.Last[id]
		if !isActive && (!known || !b.Active) {
			continue
		}
		if now <= 0 || known && now <= b.Seen {
			continue
		}
		p := counters[id]
		from := now - 1
		if known {
			from = b.Seen
		}
		complete := false
		reason := "baseline"
		var up, down int64
		if issue != "" || epoch == "" {
			reason = "stats_unavailable"
			b.Gap = true
		} else {
			changed := known && b.Epoch != "" && b.Epoch != epoch
			if known && b.Epoch != "" {
				var uok, dok bool
				up, uok = delta(p.Up, b.Up, b.HaveUp, changed)
				down, dok = delta(p.Down, b.Down, b.HaveDown, changed)
				complete = uok && dok && !b.Gap && b.Active && !changed && now-b.Seen <= 2*60*1000
				reason = "coverage_gap"
				if changed || p.Up != nil && b.HaveUp && *p.Up < b.Up || p.Down != nil && b.HaveDown && *p.Down < b.Down {
					reason = "counter_reset"
					complete = false
				}
				// Previous failed/missing samples already emitted explicit gap
				// markers. Do not generate the same historical gap every minute.
				if b.At > 0 && b.At < from {
					complete = false
				}
			}
			if changed {
				b.HaveUp = false
				b.HaveDown = false
			}
			if p.Up != nil {
				b.Up = *p.Up
				b.HaveUp = true
			}
			if p.Down != nil {
				b.Down = *p.Down
				b.HaveDown = true
			}
			if p.Up == nil || p.Down == nil {
				reason = "counter_missing"
				complete = false
			}
			// If a direction is absent, its prior counter must remain authoritative; mark
			// a gap until it can be read again (the combined interval includes that gap).
			if p.Up != nil && p.Down != nil {
				b.At = now
				b.Gap = false
			} else {
				b.Gap = true
				if b.At == 0 {
					b.At = now
				}
			}
			b.Epoch = epoch
		}
		if complete {
			reason = ""
		}
		if e := n.measurement(trafficSample{id, from, now, up, down, complete, reasonPtr(reason)}); e != nil {
			return e
		}
		b.Seen = now
		b.Active = isActive
		n.Last[id] = b
	}
	// Reserve room for sealing escaped JSON and for the independent access
	// snapshot. A full statistics journal must not exhaust the control store.
	raw, e := json.Marshal(n)
	if e != nil {
		return e
	}
	if len(raw) > q.limit*3/4 {
		return errTrafficQuota
	}
	var fs syscall.Statfs_t
	if e = syscall.Statfs(filepath.Dir(q.path), &fs); e == nil && uint64(fs.Bavail)*uint64(fs.Bsize) < uint64(len(raw)+(32<<20)) {
		return errTrafficQuota
	}
	return q.commit(n)
}
func (q *trafficQueue) seal(now int64, force bool) error {
	n := cloneTraffic(q.data)
	keys := make([]string, 0, len(n.Pending))
	for k, s := range n.Pending {
		if force || hourOf(s.To) < now/trafficHour {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		if q.uncertain {
			return q.commit(n)
		}
		return nil
	}
	sort.Strings(keys)
	for len(keys) > 0 {
		size := min(25, len(keys))
		batch := trafficBatch{Samples: make([]trafficSample, 0, size)}
		for _, k := range keys[:size] {
			batch.Samples = append(batch.Samples, n.Pending[k])
			delete(n.Pending, k)
		}
		raw, e := json.Marshal(batch)
		if e != nil {
			return e
		}
		if n.Seq >= safeBytes {
			return errors.New("traffic sequence exhausted")
		}
		n.Seq++
		payload := string(raw)
		n.Packets = append(n.Packets, trafficPacket{n.StreamID, n.Seq, payloadDigest(payload), payload})
		keys = keys[size:]
	}
	return q.commit(n)
}
func (q *trafficQueue) first() *trafficPacket {
	if q.uncertain || len(q.data.Packets) == 0 {
		return nil
	}
	p := q.data.Packets[0]
	return &p
}
func (q *trafficQueue) ack(p trafficPacket) error {
	first := q.first()
	if first == nil || p.StreamID != first.StreamID || p.Seq != first.Seq || p.Digest != first.Digest {
		return errors.New("invalid traffic acknowledgement")
	}
	n := cloneTraffic(q.data)
	n.Packets = n.Packets[1:]
	return q.commit(n)
}
func (a *agent) sendTraffic(ctx context.Context, q *trafficQueue) error {
	p := q.first()
	if p == nil {
		return nil
	}
	var ack trafficPacket
	if err := a.request(ctx, http.MethodPost, "traffic", p, &ack); err != nil {
		return err
	}
	return q.ack(ack)
}

// Protobuf JSON int64 may be emitted either as a quoted decimal or as a JSON number.
func parseCounterResponse(raw []byte) (map[string]counterPair, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return nil, errors.New("invalid stats response")
	}
	out := map[string]counterPair{}
	if len(top) == 0 {
		return out, nil
	}
	var rows []struct {
		Name  string          `json:"name"`
		Value json.RawMessage `json:"value"`
	}
	if len(top) != 1 || len(top["stat"]) == 0 || json.Unmarshal(top["stat"], &rows) != nil || rows == nil {
		return nil, errors.New("invalid stats response")
	}
	for _, r := range rows {
		const prefix = "user>>>aironet."
		const split = "@managed.invalid>>>traffic>>>"
		if !strings.HasPrefix(r.Name, prefix) {
			continue
		}
		id, dir, ok := strings.Cut(strings.TrimPrefix(r.Name, prefix), split)
		if !ok || !uuidPattern.MatchString(id) || dir != "uplink" && dir != "downlink" {
			continue
		}
		value := int64(0)
		if len(r.Value) > 0 {
			s := string(r.Value)
			if s[0] == '"' {
				if json.Unmarshal(r.Value, &s) != nil {
					return nil, errors.New("invalid counter")
				}
			}
			v, e := strconv.ParseInt(s, 10, 64)
			if e != nil || v < 0 || v > safeBytes {
				return nil, errors.New("invalid counter")
			}
			value = v
		}
		p := out[id]
		if dir == "uplink" {
			if p.Up != nil {
				return nil, errors.New("duplicate counter")
			}
			p.Up = &value
		} else {
			if p.Down != nil {
				return nil, errors.New("duplicate counter")
			}
			p.Down = &value
		}
		out[id] = p
	}
	return out, nil
}

// The listening inode changes when the Xray API listener is replaced. Combining
// it with the boot ID disambiguates machine restarts, including PID reuse.
func apiEpoch(addr string) (string, error) {
	if !addrLoop(addr) {
		return "", errors.New("invalid API address")
	}
	h, p, e := net.SplitHostPort(addr)
	if e != nil {
		return "", e
	}
	h = net.ParseIP(h).String()
	port, e := strconv.Atoi(p)
	if e != nil {
		return "", e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return "", e
	}
	bootID := strings.TrimSpace(string(boot))
	if !uuidPattern.MatchString(bootID) {
		return "", errors.New("invalid boot ID")
	}
	inode := ""
	for _, proto := range []string{"tcp", "tcp6"} {
		raw, e := os.ReadFile("/proc/self/net/" + proto)
		if e != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			a, b, _ := strings.Cut(f[1], ":")
			n, e := strconv.ParseInt(b, 16, 32)
			if e != nil || int(n) != port {
				continue
			}
			ip := procIP(a)
			if ip == nil || !ip.IsLoopback() {
				return "", errors.New("API is not loopback-only")
			}
			if ip.String() != h {
				continue
			}
			if inode != "" || f[9] == "0" {
				return "", errors.New("ambiguous API listener")
			}
			inode = f[9]
		}
	}
	if inode == "" {
		return "", errors.New("API listener unavailable")
	}
	return bootID + ":" + inode, nil
}
func (x xray) stats(ctx context.Context) (string, map[string]counterPair, error) {
	epoch, e := apiEpoch(x.address)
	if e != nil {
		return "", nil, e
	}
	out, e := x.call(ctx, "statsquery", nil, "-pattern=user>>>aironet.", "-reset=false")
	if e != nil {
		return "", nil, e
	}
	end, e := apiEpoch(x.address)
	if e != nil || end != epoch {
		return "", nil, errors.New("Xray restarted during sample")
	}
	pairs, e := parseCounterResponse(out)
	return epoch, pairs, e
}
