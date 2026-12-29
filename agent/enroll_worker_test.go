package main

// Optional cross-language integration with the project's real Miniflare/D1 Worker and Xray.
// Only PID discovery is supplied by the test. No production host, key or Xray user is used.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentAgainstRealWorkerAndXray(t *testing.T) {
	b := os.Getenv("XRPANEL_TEST_XRAY")
	ab := os.Getenv("XRPANEL_TEST_AGENT")
	root := os.Getenv("XRPANEL_TEST_WORKER_ROOT")
	if root == "" {
		root = ".."
	}
	root, _ = filepath.Abs(root)
	if b == "" || ab == "" {
		t.Skip("requires XRPANEL_TEST_XRAY and XRPANEL_TEST_AGENT")
	}
	if _, e := os.Stat(filepath.Join(root, "tests", "onboarding-fixture.mjs")); e != nil {
		t.Skip("requires full Worker checkout with npm ci")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	n := exec.CommandContext(ctx, "node", "-e", `(async()=>{const {fixture}=await import('./tests/onboarding-fixture.mjs');const f=await fixture(); await f.migrate('0003_onboarding.sql');console.log('READY '+f.origin);for await (const _ of process.stdin){} await f.mf.dispose();})().catch(()=>process.exit(1));`)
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
	origin := ""
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if s, ok := strings.CutPrefix(sc.Text(), "READY "); ok {
			origin = s
			break
		}
	}
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || origin == "" {
		t.Fatal("isolated Worker did not start on IPv4 loopback")
	}
	request := func(method, path string, data any) (int, []byte) {
		t.Helper()
		var buf io.Reader
		if data != nil {
			j, e := json.Marshal(data)
			if e != nil {
				t.Fatal(e)
			}
			buf = bytes.NewReader(j)
		}
		r, e := http.NewRequestWithContext(ctx, method, origin+path, buf)
		if e != nil {
			t.Fatal(e)
		}
		if strings.HasPrefix(path, "/api/v1/admin/") {
			r.SetBasicAuth("admin", "local-test")
			r.Header.Set("Origin", origin)
		}
		if data != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		resp, e := clientHTTP().Do(r)
		if e != nil {
			t.Fatal("local Worker unreachable")
		}
		defer resp.Body.Close()
		s, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return resp.StatusCode, s
	}
	admin := func(method, path string, data any) mapj {
		t.Helper()
		status, s := request(method, "/api/v1/admin/"+path, data)
		var v mapj
		if json.Unmarshal(s, &v) != nil || status < 200 || status > 299 {
			t.Fatalf("local Worker %s admin endpoint returned %d (%s)", method, status, str(v["error"]))
		}
		return v
	}
	tmp := t.TempDir()
	_ = os.Chmod(tmp, 0700)
	confdir := filepath.Join(tmp, "config")
	_ = os.Mkdir(confdir, 0700)
	a := freeSocket(t)
	addr := "127.0.0.1:" + strconv.Itoa(a)
	tag := "private-http"
	j, _ := json.Marshal(mapj{"api": mapj{"services": []string{"HandlerService"}, "tag": "api", "listen": addr}, "inbounds": []any{mapj{"tag": tag, "listen": "127.0.0.1", "port": freeSocket(t), "protocol": "vless", "settings": mapj{"decryption": "none", "clients": []any{}}, "streamSettings": mapj{"network": "xhttp", "xhttpSettings": mapj{"path": "/internal-secret-not-public"}}}}, "outbounds": []any{mapj{"protocol": "freedom"}}})
	if e = os.WriteFile(filepath.Join(confdir, "00-main.json"), j, 0600); e != nil {
		t.Fatal(e)
	}
	core := exec.CommandContext(ctx, b, "run", "-confdir", confdir)
	if e = core.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if core.Process != nil {
			_ = core.Process.Kill()
		}
		_ = core.Wait()
	}()
	probeOptions := serviceInfo{Binary: b, Cwd: tmp, PID: core.Process.Pid, Args: []string{b, "run", "-confdir", confdir}}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, e := (xray{b, addr, tag}).users(ctx); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	draft := admin("POST", "enrollments", mapj{"mode": "auto", "label": "local-e2e"})
	eid := str(draft["id"])
	code := str(draft["secret"])
	if !keyPattern.MatchString(code) || !uuidPattern.MatchString(eid) {
		t.Fatal("missing invitation")
	}
	cf := filepath.Join(tmp, "invitation")
	if e = os.WriteFile(cf, []byte(code), 0600); e != nil {
		t.Fatal(e)
	}
	env := filepath.Join(tmp, "agent.env")
	result := make(chan error, 1)
	go func() {
		result <- runEnrollment(ctx, setupOpts{Panel: origin, EnvFile: env, CodeFile: cf}, func(c context.Context, o setupOpts) (descriptor, localSetup) {
			return inspectService(c, probeOptions, o)
		}, 80*time.Millisecond)
	}()
	route := "enrollments/" + eid
	seen := false
	for i := 0; i < 80; i++ {
		d := admin("GET", route, nil)
		if d["status"] == "needs_input" {
			seen = true
			if str(d["tag"]) != tag || strings.Contains(str(asMap(d["client"])["path"]), "internal") {
				t.Fatal("incorrect detected tag or local path leaked into client")
			}
			draft = d
			break
		}
		select {
		case e := <-result:
			t.Fatalf("registration stopped before approval: %v", e)
		default:
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seen {
		t.Fatal("Worker never accepted the real discovery descriptor")
	}
	solution := mapj{"transport": "xhttp", "address": "vpn.example", "sni": "edge.example", "port": 443, "path": "/external", "flow": ""}
	draft = admin("PATCH", route, mapj{"revision": draft["revision"], "client": solution, "source": "manual"})
	if draft["status"] != "ready" {
		t.Fatalf("Worker not ready: %s", str(draft["problem"]))
	}
	draft = admin("POST", route+"/approve", mapj{"revision": draft["revision"]})
	if e = <-result; e != nil {
		t.Fatal(e)
	}
	node := str(draft["node_id"])
	settings, e := readEnv(env)
	if e != nil || node != settings["XRPANEL_NODE_ID"] {
		t.Fatal("Go credentials do not match created Worker node")
	}
	user := admin("POST", "users", mapj{"name": "synthetic", "enabled": true, "expires_at": nil, "nodes": []string{node}})
	uid := str(user["id"])
	token := str(user["token"])
	if !uuidPattern.MatchString(uid) || !keyPattern.MatchString(token) {
		t.Fatal("missing synthetic user")
	}
	sub := "/sub/" + token + "?format="
	if st, _ := request("GET", sub+"onexray", nil); st != 503 {
		t.Fatal("subscription leaked before ready")
	}
	stateDir := filepath.Join(tmp, "state")
	invocation := strings.Repeat("c", 32)
	effective := filepath.Join(tmp, "effective.env")
	if e := writePrivate(effective, []byte("XRPANEL_STATE_DIR="+strconv.Quote(stateDir)+"\n"), false); e != nil {
		t.Fatal(e)
	}
	spawn := func() *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(ctx, ab)
		cmd.Env = os.Environ()
		for k, v := range settings {
			if k != "XRPANEL_STATE_DIR" {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
		cmd.Env = append(cmd.Env, "XRPANEL_STATE_DIR="+stateDir, "INVOCATION_ID="+invocation)
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		return cmd
	}
	running := spawn()
	defer func() {
		if running != nil {
			_ = running.Process.Kill()
			_ = running.Wait()
		}
	}()
	ready := false
	for i := 0; i < 80; i++ {
		if st, _ := request("GET", sub+"onexray", nil); st == 200 {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("actual agent/Xray never made subscription ready")
	}
	receiptOK := false
	for i := 0; i < 20; i++ {
		if exec.CommandContext(ctx, ab, "doctor", "--env-file", effective, "--service-invocation", invocation).Run() == nil {
			receiptOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !receiptOK {
		t.Fatal("actual service produced no invocation receipt after synced healthy report")
	}
	if exec.CommandContext(ctx, ab, "doctor", "--env-file", effective, "--service-invocation", strings.Repeat("b", 32)).Run() == nil {
		t.Fatal("another invocation accepted the current receipt")
	}
	for _, format := range []string{"onexray", "happ&happ_inbound=socks", "happ-native"} {
		st, v := request("GET", sub+format, nil)
		if st != 200 || strings.Contains(string(v), "{{UUID}}") {
			t.Fatal("ready profile failed", format)
		}
		if format == "happ-native" && !strings.Contains(string(v), "vless://") {
			t.Fatal("no real native URL")
		}
	}
	links := admin("GET", "users/"+uid+"/link", nil)
	if len(arr(links["vless"])) != 1 {
		t.Fatal("no ready direct VLESS URL")
	}
	if d := admin("GET", route, nil); d["status"] != "connected" {
		t.Fatal("no authenticated agent receipt")
	}
	_ = running.Process.Signal(os.Interrupt)
	_ = running.Wait()
	running = nil
	admin("PATCH", "users/"+uid, mapj{"name": "synthetic", "enabled": false, "expires_at": nil, "nodes": []string{node}, "version": 1})
	running = spawn()
	cleared := false
	for i := 0; i < 80; i++ {
		users, e := (xray{b, addr, tag}).users(ctx)
		if e == nil && len(users) == 0 {
			cleared = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !cleared {
		t.Fatal("disabled synthetic user's Xray account not removed")
	}
	if st, _ := request("GET", sub+"onexray", nil); st == 200 {
		t.Fatal("disabled user's subscription still ready")
	}
}
