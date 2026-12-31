package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ephemeralPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}
func waitListen(t *testing.T, addr string) {
	t.Helper()
	for i := 0; i < 80; i++ {
		c, e := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if e == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("listener unavailable")
}
func runCore(t *testing.T, binary, config string) func() {
	t.Helper()
	cmd := exec.Command(binary, "run", "-config", config)
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	return func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
}
func TestRealXrayStats(t *testing.T)    { realXrayStats(t, false) }
func TestRealXrayNginxTLS(t *testing.T) { realXrayStats(t, true) }
func realXrayStats(t *testing.T, useNginx bool) {
	binary := os.Getenv("XRAY_TEST_BIN")
	if binary == "" {
		t.Skip("set XRAY_TEST_BIN to a real supported Xray core")
	}
	binary, _ = filepath.Abs(binary)
	pAPI, pIn, pClient := ephemeralPort(t), ephemeralPort(t), ephemeralPort(t)
	id := "30000000-0000-4000-8000-000000000001"
	d := t.TempDir()
	serverCfg := filepath.Join(d, "server.json")
	clientCfg := filepath.Join(d, "client.json")
	server := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"tag":"vless","protocol":"vless","settings":{"decryption":"none","clients":[]},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/testing/","mode":"packet-up"}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1/32"]}],"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}],"stats":{},"api":{"tag":"api","listen":"127.0.0.1:%d","services":["HandlerService","StatsService"]},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}}}`, pIn, pAPI)
	client := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"http"}],"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":"%s","encryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/testing/","mode":"packet-up"}}}]}`, pClient, pIn, id)
	if useNginx {
		ng := os.Getenv("XRAY_TEST_NGINX")
		if ng == "" {
			t.Skip("set XRAY_TEST_NGINX for a real Nginx reverse proxy")
		}
		ng, _ = filepath.Abs(ng)
		publicPort := ephemeralPort(t)
		httpPort := ephemeralPort(t)
		stage := filepath.Join(d, "rendered")
		os.Mkdir(stage, 0700)
		secret := filepath.Join(d, "secret")
		pathString := "abcdef0123456789abcdef0123456789abcdef0123456789"
		os.WriteFile(secret, []byte(pathString+"\n"), 0600)
		if o, e := exec.Command("sh", "../deploy/install-vps.sh", "render", "vpn.example.test", stage, secret).CombinedOutput(); e != nil {
			t.Fatalf("render: %s", o)
		}
		cert, key := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
		if o, e := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=vpn.example.test", "-addext", "subjectAltName=DNS:vpn.example.test", "-keyout", key, "-out", cert).CombinedOutput(); e != nil {
			t.Fatalf("test certificate: %s", o)
		}
		t.Setenv("SSL_CERT_FILE", cert)
		raw, e := os.ReadFile(filepath.Join(stage, "nginx-tls.conf"))
		if e != nil {
			t.Fatal(e)
		}
		vhost := strings.NewReplacer("listen 80;", fmt.Sprintf("listen 127.0.0.1:%d;", httpPort), "listen [::]:80;", "", "listen 443 ssl;", fmt.Sprintf("listen 127.0.0.1:%d ssl;", publicPort), "listen [::]:443 ssl;", "", "127.0.0.1:20000", fmt.Sprintf("127.0.0.1:%d", pIn), "/etc/letsencrypt/live/vpn.example.test/fullchain.pem", cert, "/etc/letsencrypt/live/vpn.example.test/privkey.pem", key).Replace(string(raw))
		ngConf := filepath.Join(d, "nginx.conf")
		ngConfig := fmt.Sprintf("pid %s; error_log stderr; events {} http { client_body_temp_path %s; proxy_temp_path %s; fastcgi_temp_path %s; uwsgi_temp_path %s; scgi_temp_path %s; %s }", filepath.Join(d, "nginx.pid"), filepath.Join(d, "body"), filepath.Join(d, "proxy"), filepath.Join(d, "fastcgi"), filepath.Join(d, "uwsgi"), filepath.Join(d, "scgi"), vhost)
		os.WriteFile(ngConf, []byte(ngConfig), 0600)
		if o, e := exec.Command(ng, "-t", "-p", d, "-c", ngConf).CombinedOutput(); e != nil {
			t.Fatalf("real nginx config invalid: %s", o)
		}
		cmd := exec.Command(ng, "-p", d, "-c", ngConf, "-g", "daemon off;")
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() }()
		waitListen(t, fmt.Sprintf("127.0.0.1:%d", publicPort))
		server = strings.ReplaceAll(server, "/testing/", "/"+pathString+"/")
		client = strings.ReplaceAll(client, "/testing/", "/"+pathString+"/")
		client = strings.Replace(client, fmt.Sprintf(`"port":%d,"id"`, pIn), fmt.Sprintf(`"port":%d,"id"`, publicPort), 1)
		client = strings.Replace(client, `"network":"xhttp",`, `"network":"xhttp","security":"tls","tlsSettings":{"serverName":"vpn.example.test","alpn":["h2"],"useSystemCA":true},`, 1)
	}
	for p, s := range map[string]string{serverCfg: server, clientCfg: client} {
		if e := os.WriteFile(p, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	stop := runCore(t, binary, serverCfg)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	api := fmt.Sprintf("127.0.0.1:%d", pAPI)
	waitListen(t, api)
	x := xray{binary, api, "vless"}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	live, e := x.call(ctx, "lsi", nil)
	if e != nil {
		t.Fatal(e)
	}
	listen, port, path, _, _, ok := localXHTTP(live, "vless", true)
	if !ok || listen != "127.0.0.1" || port != pIn || (!useNginx && path != "/testing/") {
		t.Fatal("live XHTTP inbound not discovered")
	}
	x.add(ctx, entry{UUID: id, UserID: userA, Version: 1, Active: true}, "")
	if u, e := x.users(ctx); e != nil || len(u) != 1 {
		t.Fatal("dynamic user add failed")
	}
	epoch, initial, e := x.stats(ctx)
	if e != nil || len(initial) != 0 {
		t.Fatalf("initial StatsService: %v, %d", e, len(initial))
	}
	clientStop := runCore(t, binary, clientCfg)
	defer clientStop()
	clientAddr := fmt.Sprintf("127.0.0.1:%d", pClient)
	waitListen(t, clientAddr)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if len(data) != 4096 {
			t.Errorf("wrong upstream body %d", len(data))
		}
		_, _ = w.Write([]byte(strings.Repeat("d", 8192)))
	}))
	defer target.Close()
	proxy, _ := url.Parse("http://" + clientAddr)
	httpClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 4 * time.Second}
	response, e := httpClient.Post(target.URL, "application/octet-stream", strings.NewReader(strings.Repeat("u", 4096)))
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || len(data) != 8192 {
		t.Fatalf("connection returned %d bytes: %v", len(data), e)
	}
	_, measured, e := x.stats(ctx)
	if e != nil {
		t.Fatal(e)
	}
	p := measured[userA]
	if p.Up == nil || p.Down == nil || *p.Up < 4096 || *p.Down < 8192 {
		t.Fatalf("missing counters %v", p)
	}
	sameEpoch, again, e := x.stats(ctx)
	if e != nil || sameEpoch != epoch || *again[userA].Up != *p.Up || *again[userA].Down != *p.Down {
		t.Fatal("stats reset or epoch changed during ordinary read")
	}
	// Verified revocation uses real HandlerService readback.
	r, h := x.reconcileHealth(ctx, state{Entries: []entry{{UserID: userA, UUID: id, Version: 2, Active: false}}})
	if !h.APIOK || len(r) != 1 || r[0].Status != "removed" {
		t.Fatalf("revocation not verified: %+v %+v", r, h)
	}
	httpClient.Timeout = 800 * time.Millisecond
	denied, e := httpClient.Post(target.URL, "application/octet-stream", strings.NewReader(strings.Repeat("u", 4096)))
	if e == nil {
		body, _ := io.ReadAll(denied.Body)
		denied.Body.Close()
		if denied.StatusCode == 200 && len(body) == 8192 {
			t.Fatal("revoked UUID established a new client connection")
		}
	}
	stop()
	stop = nil
	stop = runCore(t, binary, serverCfg)
	waitListen(t, api)
	restart, after, e := x.stats(ctx)
	if e != nil || restart == epoch || len(after) != 0 {
		t.Fatalf("restart not distinguished: %v", e)
	}
}

func TestStaticCredentialCannotBeConfirmedRevoked(t *testing.T) {
	binary := os.Getenv("XRAY_TEST_BIN")
	if binary == "" {
		t.Skip("requires real Xray")
	}
	binary, _ = filepath.Abs(binary)
	apiPort, inPort := ephemeralPort(t), ephemeralPort(t)
	id := "30000000-0000-4000-8000-000000000001"
	f := filepath.Join(t.TempDir(), "static.json")
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"tag":"vless","protocol":"vless","settings":{"decryption":"none","clients":[{"id":"%s","email":"aironet.%s@managed.invalid"}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/fixture/"}}}],"outbounds":[{"protocol":"freedom"}],"api":{"tag":"api","listen":"127.0.0.1:%d","services":["HandlerService"]}}`, inPort, id, userA, apiPort)
	if e := os.WriteFile(f, []byte(cfg), 0600); e != nil {
		t.Fatal(e)
	}
	stop := runCore(t, binary, f)
	defer stop()
	api := fmt.Sprintf("127.0.0.1:%d", apiPort)
	waitListen(t, api)
	x := xray{binary, api, "vless"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, h := x.reconcileHealth(ctx, state{Entries: []entry{{UserID: userA, UUID: id, Version: 2, Active: false}}})
	if !h.APIOK || len(r) != 1 || r[0].Status != "error" {
		t.Fatal("static credential incorrectly confirmed removed")
	}
	u, e := x.users(ctx)
	if e != nil || len(u) != 0 {
		t.Fatal("runtime user was not removed")
	}
}
