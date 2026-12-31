package main

import "testing"

func TestNginxEndpointEvidenceIsUnambiguous(t *testing.T) {
	cfg := []byte(`http { server { listen 443 ssl; server_name vpn.example.test; location /private/ { proxy_pass http://127.0.0.1:20000; proxy_set_header Host $host; } } }`)
	v, ok := nginxEndpoint(cfg, "127.0.0.1", 20000, "/private/")
	if !ok || v.Address != "vpn.example.test" || v.Port != 443 || v.Path != "/private/" {
		t.Fatal("verified nginx mapping missing")
	}
	for _, bad := range []string{
		`server { listen 443 ssl; server_name vpn.example.test; location /unrelated/ { proxy_pass http://127.0.0.1:20000; } }`,
		`server { listen 443 ssl; server_name vpn.example.test; location /private/ { proxy_pass http://127.0.0.1:20001; } }`,
		`server { listen 443 ssl; server_name vpn.example.test other.example.test; location /private/ { proxy_pass http://127.0.0.1:20000; } }`,
		`server { listen 443 ssl; server_name vpn.example.test; location /private/ { proxy_pass http://127.0.0.1:20000; rewrite ^ /another; } }`,
		`server { listen 443 ssl; server_name vpn.example.test; location /private/ { proxy_pass http://127.0.0.1:20000/other/; } }`,
		`server { listen 443; server_name vpn.example.test; location /private/ { proxy_pass http://127.0.0.1:20000; } }`,
	} {
		if _, ok := nginxEndpoint([]byte(bad), "127.0.0.1", 20000, "/private/"); ok {
			t.Fatal("unsafe mapping accepted")
		}
	}
}
func TestStatsPolicyRequiresBothDirections(t *testing.T) {
	if !statsPolicy([]byte(`{"stats":{},"api":{"services":["HandlerService","StatsService"]},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}}}`)) {
		t.Fatal("complete policy rejected")
	}
	for _, bad := range []string{`{"stats":{},"api":{"services":["StatsService"]},"policy":{"levels":{"0":{"statsUserUplink":true}}}}`, `{"api":{"services":["StatsService"]},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}}}`} {
		if statsPolicy([]byte(bad)) {
			t.Fatal("incomplete policy accepted")
		}
	}
}
