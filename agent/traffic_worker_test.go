package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Test against the actual integrated Worker bundle and migrated Miniflare D1.
// Local counter observations are synthetic; Xray readback is covered separately
// by TestRealXrayStats/NGINX. The first HTTP response is intentionally discarded.
type lostResponse struct {
	base  http.RoundTripper
	first bool
}

func (l *lostResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, e := l.base.RoundTrip(r)
	if e == nil && l.first {
		l.first = false
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil, errors.New("fixture drops the HTTP acknowledgement after commit")
	}
	return resp, e
}

type testNode struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

func TestTrafficAgainstRealWorker(t *testing.T) {
	root := os.Getenv("XRPANEL_TEST_WORKER_ROOT")
	if root == "" {
		t.Skip("requires integrated Worker checkout")
	}
	root, _ = filepath.Abs(root)
	if _, err := os.Stat(filepath.Join(root, "migrations", "0004_lifecycle_traffic.sql")); err != nil {
		t.Skip("requires 1.3.0 migrated Worker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	n := exec.CommandContext(ctx, "node", "-e", `(async()=>{let {fixture}=await import('./tests/onboarding-fixture.mjs');let f=await fixture();let model={version:1,transport:'xhttp',address:'vpn.fixture.test',port:443,sni:'vpn.fixture.test',path:'/synthetic'};let nodes=[];for(let i=0;i<2;i++){let r=await f.admin('nodes','POST',{label:'go-statistics-'+i,inbound:'inside',model});if(r.status!==201)throw Error('node');nodes.push(r.data);}let u=await f.admin('users','POST',{name:'go-statistics-user',enabled:true,expires_at:null,nodes:nodes.map(n=>n.id)});if(u.status!==201)throw Error('user');console.log('READY '+JSON.stringify({origin:f.origin,nodes,user:u.data.id}));for await(let _ of process.stdin){}await f.mf.dispose();})().catch(e=>{console.error(e.message);process.exit(1)})`)
	n.Dir = root
	stdout, e := n.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	stdin, e := n.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = n.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { stdin.Close(); _ = n.Wait() }()
	var f struct {
		Origin string     `json:"origin"`
		Nodes  []testNode `json:"nodes"`
		User   string     `json:"user"`
	}
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if s, ok := strings.CutPrefix(sc.Text(), "READY "); ok {
			if json.Unmarshal([]byte(s), &f) != nil {
				t.Fatal("bad local fixture")
			}
			break
		}
	}
	origin, e := url.Parse(f.Origin)
	if e != nil || origin.Hostname() != "127.0.0.1" || len(f.Nodes) != 2 || !uuidPattern.MatchString(f.User) {
		t.Fatal("local Worker fixture not available")
	}
	for _, node := range f.Nodes {
		if !uuidPattern.MatchString(node.ID) || !keyPattern.MatchString(node.Key) {
			t.Fatal("missing fixture node identity")
		}
	}
	a := agent{base: origin, key: f.Nodes[0].Key, nodeID: f.Nodes[0].ID, http: &http.Client{Timeout: 8 * time.Second, Transport: &lostResponse{base: http.DefaultTransport, first: true}}}
	b := agent{base: origin, key: f.Nodes[1].Key, nodeID: f.Nodes[1].ID, http: clientHTTP()}
	now := time.Now().UnixMilli()
	start := now - 10000
	end := now - 1000
	users := map[string]bool{f.User: true}
	dir := t.TempDir()
	qa, e := openTraffic(filepath.Join(dir, "a.json"), a.nodeID, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	qb, e := openTraffic(filepath.Join(dir, "b.json"), b.nodeID, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		q        *trafficQueue
		up, down int64
	}{{qa, 100, 200}, {qb, 300, 400}} {
		if e = v.q.record(start, "epoch", map[string]counterPair{f.User: pair(0, 0)}, users, ""); e != nil {
			t.Fatal(e)
		}
		if e = v.q.record(end, "epoch", map[string]counterPair{f.User: pair(v.up, v.down)}, users, ""); e != nil {
			t.Fatal(e)
		}
		if e = v.q.seal(end, true); e != nil {
			t.Fatal(e)
		}
	}
	if e = a.sendTraffic(ctx, qa); e == nil {
		t.Fatal("expected artificial response loss")
	}
	qa, e = openTraffic(filepath.Join(dir, "a.json"), a.nodeID, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.sendTraffic(ctx, qa); e != nil || qa.first() != nil {
		t.Fatal("D1 duplicate receipt/recovery failed", e)
	}
	if e = b.sendTraffic(ctx, qb); e != nil {
		t.Fatal(e)
	}
	admin := func(method, path string, input any, dest any) {
		t.Helper()
		var body io.Reader
		if input != nil {
			j, e := json.Marshal(input)
			if e != nil {
				t.Fatal(e)
			}
			body = bytes.NewReader(j)
		}
		r, e := http.NewRequestWithContext(ctx, method, f.Origin+"/api/v1/admin/"+path, body)
		if e != nil {
			t.Fatal(e)
		}
		r.SetBasicAuth("admin", "local-test")
		r.Header.Set("Origin", f.Origin)
		if input != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		resp, e := clientHTTP().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			t.Fatalf("admin %s HTTP %d", method, resp.StatusCode)
		}
		if dest != nil && json.NewDecoder(resp.Body).Decode(dest) != nil {
			t.Fatal("invalid admin response")
		}
	}
	type totals struct {
		Total struct{ Upload, Download int64 } `json:"total"`
	}
	query := fmt.Sprintf("users/%s/traffic?from=%d&to=%d&granularity=hour", f.User, start-1, now)
	var got totals
	admin(http.MethodGet, query, nil, &got)
	if got.Total.Upload != 400 || got.Total.Download != 600 {
		t.Fatalf("two-node totals/replay incorrect: %+v", got)
	}
	// Post a second durable packet only after the control key is revoked. This
	// demonstrates that drain authority is separate from grants/agent state.
	if e = qa.record(now, "epoch", map[string]counterPair{f.User: pair(150, 260)}, users, ""); e != nil {
		t.Fatal(e)
	}
	if e = qa.seal(now, true); e != nil {
		t.Fatal(e)
	}
	var s state
	if e = a.request(ctx, http.MethodGet, "state", nil, &s); e != nil {
		t.Fatal(e)
	}
	if len(s.Entries) != 1 {
		t.Fatal("missing grant")
	}
	item := s.Entries[0]
	var ack any
	if e = a.request(ctx, http.MethodPost, "report", map[string]any{"entries": []result{{item.UserID, item.Version, "ready"}}, "health": health{APIOK: true, Inbound: s.Inbound, AgentVersion: "1.3.0", XrayVersion: "26.12.22", StreamID: qa.data.StreamID}}, &ack); e != nil {
		t.Fatal(e)
	}
	admin(http.MethodPost, "nodes/"+a.nodeID+"/retire", map[string]any{"revision": 1}, nil)
	if e = a.request(ctx, http.MethodGet, "state", nil, &s); e != nil || s.Lifecycle != "retiring" {
		t.Fatal("retirement not held", e)
	}
	if e = a.registerDrain(ctx, qa); e != nil {
		t.Fatal("drain registration", e)
	}
	if e = a.request(ctx, http.MethodPost, "report", map[string]any{"entries": []result{{s.Entries[0].UserID, s.Entries[0].Version, "removed"}}}, &ack); e != nil {
		t.Fatal("revoke report", e)
	}
	if e = a.request(ctx, http.MethodGet, "state", nil, &s); e == nil {
		t.Fatal("retired key still authorized")
	}
	if e = a.deliverTraffic(ctx, qa); e != nil || qa.first() != nil {
		t.Fatal("late durable drain failed", e)
	}
	admin(http.MethodGet, query, nil, &got)
	if got.Total.Upload != 450 || got.Total.Download != 660 {
		t.Fatalf("drain not applied to historical totals: %+v", got)
	}
}
