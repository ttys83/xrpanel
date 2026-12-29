package main

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestConfigurationScopeAndArguments(t *testing.T) {
	f := map[string]string{"XRAY_LOCATION_CONFDIR": "/custom/env"}
	args, err := configArgs(serviceInfo{Args: []string{"xray", "run", "-c", "first.json", "--config=last.json", "-confdir", "dir"}, Cwd: "/my", Env: f}, setupOpts{})
	if err != nil || strings.Join(args, "|") != "-c|/my/first.json|-c|/my/last.json|-confdir|/my/dir" {
		t.Fatalf("config args: %q, %v", args, err)
	}
	for _, s := range []string{"stdin:", "https://untrusted.invalid/c.json"} {
		if _, e := configArgs(serviceInfo{Args: []string{"xray", "run", "-c", s}, Cwd: "/safe"}, setupOpts{}); e == nil {
			t.Errorf("accepted nonlocal source")
		}
	}
}
func TestHealthProbesWithoutAssignments(t *testing.T) {
	x := xray{binary: "/nonexistent", address: "127.0.0.1:8080", inbound: "vless"}
	_, h := x.reconcileHealth(context.Background(), state{})
	if h.APIOK || h.Issue == "" || h.Inbound != "vless" {
		t.Fatal("empty report was treated as proof")
	}
}
func freeSocket(t *testing.T) int {
	t.Helper()
	s, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := s.Addr().(*net.TCPAddr).Port
	s.Close()
	return p
}
func TestActualXRAYDiscovery(t *testing.T) {
	b := os.Getenv("XRPANEL_TEST_XRAY")
	if b == "" {
		t.Skip("set XRPANEL_TEST_XRAY to run the real integration")
	}
	tmp := t.TempDir()
	a := freeSocket(t)
	cert := make([]byte, 32)
	for i := range cert {
		cert[i] = byte(i + 1)
	}
	key := base64.RawURLEncoding.EncodeToString(cert)
	id := "10000000-0000-4000-8000-000000000001"
	config := map[string]any{"api": map[string]any{"services": []string{"HandlerService"}, "tag": "api", "listen": "127.0.0.1:" + strconv.Itoa(a)}, "inbounds": []any{
		map[string]any{"tag": "reverse", "listen": "127.0.0.1", "port": freeSocket(t), "protocol": "vless", "settings": map[string]any{"decryption": "none", "clients": []any{}}, "streamSettings": map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"path": "/private-inner"}}},
		map[string]any{"tag": "reality", "listen": "127.0.0.1", "port": freeSocket(t), "protocol": "vless", "settings": map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": id, "email": "secret-user@local.invalid", "flow": "xtls-rprx-vision"}}}, "streamSettings": map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{"target": "decoy.invalid:443", "serverNames": []string{"cdn.example"}, "privateKey": key, "shortIds": []string{"ab", ""}}}}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}}}
	raw, _ := json.Marshal(config)
	if e := os.WriteFile(filepath.Join(tmp, "service.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, b, "run", "-confdir", tmp)
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	x := xray{b, "127.0.0.1:" + strconv.Itoa(a), "reverse"}
	for i := 0; i < 30; i++ {
		if _, e := x.users(ctx); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	info := serviceInfo{Binary: b, Args: []string{b, "run", "-confdir", tmp}, Cwd: tmp, PID: cmd.Process.Pid}
	desc, local := inspectService(ctx, info, setupOpts{})
	if !desc.ServiceOK || !desc.APIOK || len(desc.Candidates) != 2 || local.API != x.address {
		t.Fatalf("unexpected probe: issue=%s n=%d", desc.Issue, len(desc.Candidates))
	}
	pub, _ := ecdh.X25519().NewPrivateKey(cert)
	for _, c := range desc.Candidates {
		if !c.APIOK {
			t.Error("per-tag GetInboundUsers failed")
		}
		if c.Tag == "reverse" && (c.Endpoint != "" || c.ExternalPort != 0 || c.Path != "" || c.Transport != "xhttp") {
			t.Errorf("promoted loopback/Nginx internal profile")
		}
		if c.Tag == "reality" && (c.PublicKey != base64.RawURLEncoding.EncodeToString(pub.PublicKey().Bytes()) || len(c.Flows) != 1 || c.Flows[0] != "xtls-rprx-vision") {
			t.Error("wrong REALITY public key/flow")
		}
	}
	out, _ := json.Marshal(desc)
	for _, secret := range []string{key, id, "secret-user", "decoy.invalid", "private-inner", "clients", "privateKey", tmp} {
		if strings.Contains(string(out), secret) {
			t.Errorf("descriptor leaked forbidden data")
		}
	}
	_, h := x.reconcileHealth(ctx, state{})
	if !h.APIOK || h.Inbound != "reverse" {
		t.Fatal("healthy empty inbound not verified")
	}
}
func TestPublicAPIInvalidEvenIfDialUsesLoopback(t *testing.T) {
	raw := []byte(`{"api":{"listen":"0.0.0.0:10085","services":["HandlerService"]}}`)
	if _, issue := configAPI(raw, "127.0.0.1:10085"); issue != "api_public" {
		t.Fatal("did not reject wildcard API", issue)
	}
}
func TestUnknownUserOutputDoesNotProveHealth(t *testing.T) {
	for _, s := range []string{"null", "[]", "false", "{\"bogus\":[]}", "{\"users\":null}"} {
		if goodUserShape([]byte(s)) {
			t.Errorf("accepted unexpected response %s", s)
		}
	}
	if !goodUserShape([]byte("{}")) {
		t.Error("empty users are valid")
	}
}
func TestBoundedCommandAndSecretLikeHints(t *testing.T) {
	b, e := commandOutput(context.Background(), "/usr/bin/printf", []string{"1234567"}, nil, 6, nil)
	if e == nil || len(b) != 0 {
		t.Fatal("overlong output retained")
	}
	for _, s := range []string{"node/invalid", "public-10000000-0000-4000-8000-000000000001", "foo\u202ebar"} {
		if safeTag(s) {
			t.Error("unsafe tag was transferable")
		}
	}
}
func TestDoctorListenerMustBeExplicitLoopback(t *testing.T) {
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "tcp"), []byte(" 0: 00000000:2745 00000000:0000 0A 0 0 0 0 0 42\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if s := listenerProof(dir, "127.0.0.1:10053", nil); s != "api_public" {
		t.Fatal("did not reject publicly bound API", s)
	}
	if e := os.WriteFile(filepath.Join(dir, "tcp"), []byte(" 0: 0100007F:2745 00000000:0000 0A 0 0 0 0 0 42\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if s := listenerProof(dir, "127.0.0.1:10053", map[string]bool{"42": true}); s != "" {
		t.Fatal("rejected real matching ownership", s)
	}
	if s := listenerProof(dir, "127.0.0.1:10053", map[string]bool{"24": true}); s != "api_unavailable" {
		t.Fatal("accepted wrong Xray service", s)
	}
}
func TestLegacyXrayCLIReportsMissingCapabilities(t *testing.T) {
	if canManageUsers(context.Background(), "/usr/bin/true") {
		t.Fatal("accepted CLI without actual API subcommands")
	}
	if b := os.Getenv("XRPANEL_TEST_XRAY"); b != "" && !canManageUsers(context.Background(), b) {
		t.Fatal("standard Xray unsupported")
	}
}
