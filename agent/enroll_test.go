package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretsDurableAcrossUncertainClaim(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	fn := filepath.Join(d, "pending")
	s, e := newAttempt("https://panel.example", strings.Repeat("x", 43))
	if e != nil {
		t.Fatal(e)
	}
	if s.Key == s.Secret || len(s.Key) != 43 || len(s.Secret) != 43 {
		t.Fatal("weak or reused keys")
	}
	if e = savePrivate(fn, s); e != nil {
		t.Fatal(e)
	}
	var got attempt
	if e = readPrivateJSON(fn, &got); e != nil || got != s {
		t.Fatal("pending registration not recoverable")
	}
	st, _ := os.Stat(fn)
	if st.Mode().Perm() != 0600 {
		t.Fatal("wrong mode")
	}
}
func TestEnrollmentHTTPNeverRedirectsOrLeaksPermanentKey(t *testing.T) {
	k := strings.Repeat("k", 43)
	invite := strings.Repeat("i", 43)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("redirect followed") }))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+invite {
			t.Error("auth location")
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), k) {
			t.Error("raw key sent during claim")
		}
		if r.URL.Path != "/api/v1/enroll/claim" {
			t.Error("wrong path")
		}
		http.Redirect(w, r, target.URL, 307)
	}))
	defer origin.Close()
	ss, e := newAttempt(origin.URL, invite)
	if e != nil {
		t.Fatal(e)
	}
	ss.Key = k
	_, err := claimAttempt(context.Background(), ss, descriptor{})
	if err == nil {
		t.Error("followed redirect or accepted 307")
	}
}
func TestFinalizeRejectsUnprovenTagAndPreservesEnv(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(dir, "agent.env")
	ss, _ := newAttempt("https://panel.example", strings.Repeat("z", 43))
	res := enrollReply{Status: "approved", NodeID: "10000000-0000-4000-8000-000000000001", Inbound: "not-confirmed"}
	local := localSetup{Binary: "/usr/bin/xray", API: "127.0.0.1:8080"}
	desc := descriptor{ServiceOK: true, APIOK: true, Candidates: []candidate{{Tag: "verified", Transport: "xhttp", APIOK: true, Flows: []string{""}}}}
	if e := installEnv(f, ss, res, desc, local); e == nil {
		t.Fatal("installed unproven inbound")
	}
	if _, e := os.Stat(f); !os.IsNotExist(e) {
		t.Fatal("wrote env on failure")
	}
	res.Inbound = "verified"
	if e := installEnv(f, ss, res, desc, local); e != nil {
		t.Fatal(e)
	}
	vars, e := readEnv(f)
	if e != nil || vars["XRPANEL_AGENT_KEY"] != ss.Key || vars["XRAY_INBOUND"] != "verified" {
		t.Fatal("wrong env")
	}
	orig, _ := os.ReadFile(f)
	ss.Key = strings.Repeat("v", 43)
	if e := installEnv(f, ss, res, desc, local); e == nil {
		t.Fatal("overwrote configured agent")
	}
	after, _ := os.ReadFile(f)
	if string(after) != string(orig) {
		t.Fatal("existing env changed")
	}
}
func TestEmptyInstalledStateRecoveryUsesPermanentKeyOnly(t *testing.T) {
	key := strings.Repeat("k", 43)
	id := "10000000-0000-4000-8000-000000000001"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/state" || r.Header.Get("Authorization") != "Bearer "+key || r.URL.RawQuery != "" {
			t.Error("wrong recovery authorization")
		}
		json.NewEncoder(w).Encode(map[string]any{"node_id": id, "inbound": "core", "flow": "", "entries": []any{}})
	}))
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, e := recoverIdentity(ctx, s.URL, key)
	if e != nil || got.NodeID != id || got.Inbound != "core" {
		t.Fatal("could not restore after approval reply loss")
	}
}
func TestNonPanel401IsNotAConfirmedRejection(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401); io.WriteString(w, "access gateway") }))
	defer s.Close()
	_, e := recoverIdentity(context.Background(), s.URL, strings.Repeat("x", 43))
	if e == nil || failedAuth(e) {
		t.Fatal("gateway can make setup erase pending credentials")
	}
}
func TestSetupFlowResumesWithoutPastingCodeOrCreatingSecondAgent(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	o := setupOpts{EnvFile: filepath.Join(dir, "agent.env"), CodeFile: filepath.Join(dir, "invite")}
	invite := strings.Repeat("x", 43)
	_ = os.WriteFile(o.CodeFile, []byte(invite+"\n"), 0600)
	id := "10000000-0000-4000-8000-000000000001"
	eid := "20000000-0000-4000-8000-000000000001"
	var kh, ah string
	claims := 0
	unavailable := true
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.URL.Path {
		case "/api/v1/enroll/claim":
			claims++
			if key != invite {
				t.Error("wrong invitation")
			}
			var req struct {
				Key        string     `json:"key_hash"`
				Attempt    string     `json:"attempt_hash"`
				Descriptor descriptor `json:"descriptor"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Key) != 43 || len(req.Attempt) != 43 || !req.Descriptor.APIOK {
				t.Error("wrong enrollment payload")
			}
			kh = req.Key
			ah = req.Attempt
			json.NewEncoder(w).Encode(enrollReply{ID: eid, Status: "needs_input"})
		case "/api/v1/enroll/status":
			if tokenHash(key) != ah {
				t.Error("attempt bearer not independently verified")
			}
			if unavailable {
				w.WriteHeader(400)
				io.WriteString(w, "{}")
				return
			}
			json.NewEncoder(w).Encode(enrollReply{ID: eid, Status: "approved", NodeID: id, Inbound: "correct", Flow: ""})
		case "/api/v1/agent/state":
			if tokenHash(key) != kh || unavailable {
				w.WriteHeader(401)
				io.WriteString(w, `{"error":"agent_unauthorized"}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"node_id": id, "inbound": "correct", "flow": "", "entries": []any{}})
		default:
			t.Error("unknown route")
			w.WriteHeader(404)
		}
	}))
	defer panel.Close()
	o.Panel = panel.URL
	probe := func(ctx context.Context, o setupOpts) (descriptor, localSetup) {
		return descriptor{Hostname: "staging", AgentVersion: version, XrayVersion: "26.11.9", APIOK: true, ServiceOK: true, Candidates: []candidate{{Tag: "correct", Transport: "xhttp", APIOK: true, Flows: []string{""}}}}, localSetup{Binary: "/usr/bin/xray", API: "127.0.0.1:8080"}
	}
	if e := runEnrollment(context.Background(), o, probe, time.Millisecond); e == nil {
		t.Fatal("should surface failed approval poll")
	}
	if _, e := os.Stat(o.EnvFile); !os.IsNotExist(e) {
		t.Fatal("env written without approval")
	}
	_ = os.Remove(o.CodeFile)
	unavailable = false
	if e := runEnrollment(context.Background(), o, probe, time.Millisecond); e != nil {
		t.Fatal(e)
	}
	v, e := readEnv(o.EnvFile)
	if e != nil || tokenHash(v["XRPANEL_AGENT_KEY"]) != kh || v["XRPANEL_NODE_ID"] != id || claims != 1 {
		t.Fatal("lost-response recovery rotated identity or created duplicate claim")
	}
	if _, e := os.Stat(filepath.Join(dir, "enrollment.pending")); !os.IsNotExist(e) {
		t.Fatal("attempt secrets remain after durable env")
	}
}
func TestFreshInvocationReceiptOnlyAfterHealthyAuthorizedReport(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	id := strings.Repeat("a", 32)
	other := strings.Repeat("b", 32)
	now := time.Now()
	path := filepath.Join(dir, "service-receipt.json")
	r := serviceProbeReceipt{invocation: id, path: path}
	if e := r.observe(false, now); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("receipt created for failed probe")
	}
	if e := r.observe(true, now); e != nil {
		t.Fatal(e)
	}
	if e := verifyReceipt(path, id, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if e := verifyReceipt(path, other, now); e == nil {
		t.Fatal("previous service invocation looks ready")
	}
	if e := verifyReceipt(path, id, now.Add(10*time.Minute)); e == nil {
		t.Fatal("stale receipt accepted")
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "node_id") || strings.Contains(string(data), "key") {
		t.Fatal("unnecessary credential in non-secret receipt")
	}
	if e := r.observe(false, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if e := verifyReceipt(path, id, now.Add(2*time.Second)); e == nil {
		t.Fatal("failed report did not cancel local success")
	}
}

func TestReconnectOnlySameBoundIdentity(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	path := filepath.Join(dir, "agent.env")
	key := strings.Repeat("a", 43)
	nextKey := strings.Repeat("b", 43)
	node := nodeA
	claimNode := userA
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/state" || r.Header.Get("Authorization") != "Bearer "+nextKey {
			t.Error("unexpected auth route")
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"node_id": claimNode, "inbound": "managed", "generation": 2, "flow": "", "lifecycle": "reconnecting", "entries": []any{}})
	}))
	defer srv.Close()
	env := []byte("XRPANEL_PANEL=" + srv.URL + "\nXRPANEL_NODE_ID=" + node + "\nXRAY_INBOUND=managed\nXRAY_BIN=/usr/bin/xray\nXRAY_API=127.0.0.1:8080\nXRPANEL_AGENT_KEY=" + key + "\nXRPANEL_STATE_DIR=" + dir + "\n")
	if e := os.WriteFile(path, env, 0600); e != nil {
		t.Fatal(e)
	}
	traffic := filepath.Join(dir, "traffic.json")
	if e := os.WriteFile(traffic, []byte("do not modify"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := replaceBoundKey(context.Background(), path, srv.URL, nextKey); e == nil {
		t.Fatal("wrong node key accepted")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(env) {
		t.Fatal("old env modified on mismatch")
	}
	claimNode = node
	if e := replaceBoundKey(context.Background(), path, srv.URL, nextKey); e != nil {
		t.Fatal(e)
	}
	v, e := readEnv(path)
	if e != nil || v["XRPANEL_AGENT_KEY"] != nextKey || v["XRPANEL_NODE_ID"] != node {
		t.Fatal("replacement not committed")
	}
	b, _ := os.ReadFile(traffic)
	if string(b) != "do not modify" {
		t.Fatal("traffic journal changed")
	}
}
