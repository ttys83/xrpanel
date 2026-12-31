package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxStateBytes = 4 << 20

var (
	uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	keyPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

type entry struct {
	UserID    string `json:"user_id"`
	Version   int64  `json:"version"`
	Active    bool   `json:"active"`
	ExpiresAt *int64 `json:"expires_at"`
	UUID      string `json:"uuid"`
	Reported  string `json:"reported"`
}

// Keep the Xray account identifier stable across upgrades so revocation finds existing users.
func (e entry) email() string { return "aironet." + e.UserID + "@managed.invalid" }

func (e entry) active(now time.Time) bool {
	return e.Active && (e.ExpiresAt == nil || *e.ExpiresAt > now.UnixMilli())
}

type state struct {
	NodeID     string     `json:"node_id"`
	Inbound    string     `json:"inbound"`
	Flow       string     `json:"flow"`
	Generation int64      `json:"generation"`
	Lifecycle  string     `json:"lifecycle,omitempty"`
	NodeModel  *nodeModel `json:"node_model,omitempty"`
	Entries    []entry    `json:"entries"`
}

type result struct {
	UserID  string `json:"user_id"`
	Version int64  `json:"version"`
	Status  string `json:"status"`
}

type account struct {
	Type string `json:"_TypedMessage_"`
	ID   string `json:"id"`
	Flow string `json:"flow"`
}

type xray struct {
	binary  string
	address string
	inbound string
}

func (x xray) call(ctx context.Context, action string, input []byte, args ...string) ([]byte, error) {
	flags := append([]string{"api", action, "-s=" + x.address, "-t=4"}, args...)
	return commandOutput(ctx, x.binary, flags, input, maxStateBytes, nil)
}

func (x xray) users(ctx context.Context) (map[string]account, error) {
	output, err := x.call(ctx, "inbounduser", nil, "-tag="+x.inbound)
	if err != nil {
		return nil, err
	}
	var response struct {
		Users []struct {
			Email   string  `json:"email"`
			Account account `json:"account"`
		} `json:"users"`
	}
	if !goodUserShape(output) || len(output) > maxStateBytes || json.Unmarshal(output, &response) != nil {
		return nil, errors.New("invalid Xray API response")
	}
	users := make(map[string]account, len(response.Users))
	for _, user := range response.Users {
		k := strings.ToLower(user.Email)
		if k == "" {
			k = fmt.Sprintf("#unnamed:%d", len(users))
		}
		if _, exists := users[k]; exists {
			return nil, errors.New("duplicate Xray user email")
		}
		users[k] = user.Account
	}
	return users, nil
}

func (x xray) add(ctx context.Context, item entry, flow string) {
	config := map[string]any{"inbounds": []any{map[string]any{
		"tag": x.inbound, "protocol": "vless", "listen": "127.0.0.1", "port": 1,
		"settings": map[string]any{
			"decryption": "none",
			"clients":    []any{map[string]string{"id": item.UUID, "email": item.email(), "flow": flow}},
		},
	}}}
	body, err := json.Marshal(config)
	if err == nil {
		_, _ = x.call(ctx, "adu", body, "stdin:")
	}
}

func (x xray) remove(ctx context.Context, email string) {
	_, _ = x.call(ctx, "rmu", nil, "-tag="+x.inbound, email)
}

func credentialIdentity(id string) string {
	id = strings.ToLower(id)
	// Current VLESS validation ignores UUID's third group. Compare that same
	// effective identity when checking collisions, conservatively on older cores.
	if uuidPattern.MatchString(id) {
		return id[:14] + id[18:]
	}
	return id
}
func credentialUsed(users map[string]account, id string) bool {
	for _, u := range users {
		if credentialIdentity(u.ID) == credentialIdentity(id) {
			return true
		}
	}
	return false
}
func verifiedStatus(users map[string]account, item entry, flow string, now time.Time) string {
	for email, user := range users {
		if email != item.email() && credentialIdentity(user.ID) == credentialIdentity(item.UUID) {
			return "error"
		}
	}
	existing, exists := users[item.email()]
	if item.active(now) {
		if exists && existing.ID == item.UUID && existing.Type == "xray.proxy.vless.Account" && existing.Flow == flow {
			return "ready"
		}
	} else if !exists {
		return "removed"
	}
	return "error"
}

// lsi exposes the configured (static) users, unlike inbounduser, which
// exposes the mutable runtime validator. Removing a static user via rmu does
// not prevent resurrection at the next Xray restart; fail closed for ACKs.
func (x xray) staticCredentials(ctx context.Context) (map[string]bool, error) {
	raw, e := x.call(ctx, "lsi", nil)
	if e != nil {
		return nil, e
	}
	var root struct {
		Inbounds []struct {
			Tag   string `json:"tag"`
			Proxy struct {
				Type  string `json:"_TypedMessage_"`
				Users []struct {
					Account account `json:"account"`
				} `json:"users"`
			} `json:"proxySettings"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &root) != nil || root.Inbounds == nil {
		return nil, errors.New("invalid static inbound response")
	}
	found := false
	ids := map[string]bool{}
	for _, in := range root.Inbounds {
		if in.Proxy.Type != "xray.proxy.vless.inbound.Config" {
			continue
		}
		if in.Tag == x.inbound {
			found = true
		}
		for _, u := range in.Proxy.Users {
			if u.Account.Type != "xray.proxy.vless.Account" || u.Account.ID == "" {
				return nil, errors.New("unknown static VLESS account format")
			}
			ids[credentialIdentity(u.Account.ID)] = true
		}
	}
	if !found {
		return nil, errors.New("configured inbound missing")
	}
	return ids, nil
}
func (x xray) reconcile(ctx context.Context, desired state) []result {
	if len(desired.Entries) == 0 {
		return nil
	}
	reports, _ := x.reconcileHealth(ctx, desired)
	return reports
}
func (x xray) reconcileHealth(ctx context.Context, desired state) ([]result, health) {
	h := health{Inbound: x.inbound, AgentVersion: version}
	before, err := x.users(ctx)
	changed := false
	if err == nil {
		// Remove expired and revoked accounts before additions.
		for _, item := range desired.Entries {
			existing := before[item.email()]
			if !item.active(time.Now()) && existing.ID == item.UUID && existing.Type == "xray.proxy.vless.Account" {
				x.remove(ctx, item.email())
				changed = true
			}
		}
		for _, item := range desired.Entries {
			if _, exists := before[item.email()]; !exists && item.active(time.Now()) && !credentialUsed(before, item.UUID) {
				x.add(ctx, item, desired.Flow)
				changed = true
			}
		}
	}

	after := before
	if changed {
		after, err = x.users(ctx)
	}
	var static map[string]bool
	var staticErr error
	needRevokeProof := false
	for _, item := range desired.Entries {
		if !item.active(time.Now()) {
			needRevokeProof = true
			break
		}
	}
	if needRevokeProof {
		static, staticErr = x.staticCredentials(ctx)
	}
	reports := make([]result, 0, len(desired.Entries))
	for _, item := range desired.Entries {
		status := "error"
		if err == nil {
			status = verifiedStatus(after, item, desired.Flow, time.Now())
		}
		if status == "removed" && (staticErr != nil || static[credentialIdentity(item.UUID)]) {
			status = "error"
		}
		if item.Reported != status {
			reports = append(reports, result{UserID: item.UserID, Version: item.Version, Status: status})
		}
	}
	h.APIOK = err == nil
	h.CheckedAt = time.Now().UnixMilli()
	if err != nil {
		h.Issue = "probe_failed"
	}
	return reports, h
}

type agent struct {
	base    *url.URL
	key     string
	nodeID  string
	file    string
	xray    xray
	http    *http.Client
	desired *state
	traffic *trafficRuntime
}

func (a *agent) request(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	endpoint := a.base.ResolveReference(&url.URL{Path: "/api/v1/agent/" + path})
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := a.http.Do(req)
	if err != nil {
		return errors.New("panel unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("panel status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxStateBytes+1))
	if err != nil || len(data) > maxStateBytes || json.Unmarshal(data, output) != nil {
		return errors.New("invalid panel response")
	}
	return nil
}

func (a *agent) validate(next state) error {
	if next.NodeID != a.nodeID || next.Inbound != a.xray.inbound || next.Entries == nil || next.Generation < 0 ||
		(next.Lifecycle != "" && next.Lifecycle != "active" && next.Lifecycle != "reconnecting" && next.Lifecycle != "retiring" && next.Lifecycle != "retired") ||
		(next.Flow != "" && next.Flow != "xtls-rprx-vision") {
		return errors.New("unexpected node state")
	}
	entries := make(map[string]entry, len(next.Entries))
	for _, item := range next.Entries {
		if !uuidPattern.MatchString(item.UserID) || !uuidPattern.MatchString(item.UUID) || item.Version < 1 {
			return errors.New("invalid assignment")
		}
		if _, exists := entries[item.UserID]; exists {
			return errors.New("duplicate assignment")
		}
		entries[item.UserID] = item
	}
	if a.desired == nil {
		return nil
	}
	if next.Generation < a.desired.Generation || next.Flow != a.desired.Flow {
		return errors.New("stale or conflicting node state")
	}
	for _, old := range a.desired.Entries {
		current, exists := entries[old.UserID]
		if !exists || current.Version < old.Version || current.UUID != old.UUID {
			return errors.New("stale or conflicting assignment")
		}
		if current.Version == old.Version && (current.Active != old.Active ||
			(current.Active && !sameDeadline(current.ExpiresAt, old.ExpiresAt))) {
			return errors.New("assignment changed without a new version")
		}
	}
	return nil
}

func sameDeadline(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (a *agent) refresh(ctx context.Context) error {
	var next state
	if err := a.request(ctx, http.MethodGet, "state", nil, &next); err != nil {
		return err
	}
	if err := a.validate(next); err != nil {
		return err
	}
	if a.desired == nil || next.Generation != a.desired.Generation || next.Lifecycle != a.desired.Lifecycle {
		if err := store(a.file, next); err != nil {
			return errors.New("could not save node state")
		}
	}
	a.desired = &next
	return nil
}

func store(path string, value state) error { return storeJSON(path, value) }
func storeJSON(path string, value any) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(value)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *agent) sendReports(ctx context.Context, reports []result, probe health) error {
	for {
		size := min(len(reports), 25)
		chunk := reports[:size]
		if chunk == nil {
			chunk = []result{}
		}
		var response struct {
			Applied []bool `json:"applied"`
		}
		err := a.request(ctx, http.MethodPost, "report", struct {
			Entries []result `json:"entries"`
			Health  health   `json:"health"`
		}{chunk, probe}, &response)
		if err != nil {
			return err
		}
		if len(response.Applied) != size {
			return errors.New("invalid acknowledgement")
		}
		for i, applied := range response.Applied {
			if applied {
				for j := range a.desired.Entries {
					if a.desired.Entries[j].UserID == chunk[i].UserID {
						a.desired.Entries[j].Reported = chunk[i].Status
						break
					}
				}
			}
		}
		reports = reports[size:]
		if len(reports) == 0 {
			return nil
		}
	}
}

func (a *agent) waitDuration() time.Duration {
	now := time.Now()
	delay := 30 * time.Second
	if a.desired != nil {
		for _, item := range a.desired.Entries {
			if item.active(now) && item.ExpiresAt != nil {
				delay = min(delay, time.UnixMilli(*item.ExpiresAt).Sub(now))
			}
		}
	}
	return delay
}

func (a *agent) run(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(a.file), 0700); err != nil {
		return errors.New("state directory unavailable")
	}
	lock, err := os.OpenFile(a.file+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errors.New("state lock unavailable")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another agent is using this state directory")
	}
	cached, err := os.ReadFile(a.file)
	if err == nil {
		var previous state
		if len(cached) > maxStateBytes || json.Unmarshal(cached, &previous) != nil || a.validate(previous) != nil {
			return errors.New("invalid local state")
		}
		a.desired = &previous
	} else if !os.IsNotExist(err) {
		return errors.New("state unavailable")
	}
	// Stats own independent timeouts, journal, and retry loop. No StatsService or HTTP
	// statistics failure can stall assignment synchronization / expiry enforcement.
	a.traffic = &trafficRuntime{wake: make(chan struct{}, 1)}
	if a.desired != nil {
		a.traffic.update(*a.desired)
	}
	statsCtx, cancelStats := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); a.runTraffic(statsCtx) }()
	defer func() { cancelStats(); wg.Wait() }()
	receipt := serviceProbeReceipt{invocation: os.Getenv("INVOCATION_ID"), path: filepath.Join(filepath.Dir(a.file), "service-receipt.json")}
	for ctx.Err() == nil {
		// Process elapsed deadlines before a network request can delay removal.
		if a.desired != nil {
			expired := state{Flow: a.desired.Flow}
			for _, item := range a.desired.Entries {
				if item.Active && !item.active(time.Now()) {
					expired.Entries = append(expired.Entries, item)
				}
			}
			_ = a.xray.reconcile(ctx, expired)
		}
		ackAndHealthy := false
		if err := a.refresh(ctx); err != nil {
			log.Print("sync: ", err)
			if a.desired != nil {
				_ = a.xray.reconcile(ctx, *a.desired)
			}
		} else {
			a.traffic.update(*a.desired)
			results, probe := a.xray.reconcileHealth(ctx, *a.desired)
			if issue := listenerProof("/proc/self/net", a.xray.address, nil); issue != "" {
				probe.APIOK = false
				probe.Issue = issue
				// A public/ambiguous control listener is not ready. Preserve
				// successful removed evidence, never present it as a new grant.
				changed := map[string]bool{}
				for i := range results {
					if results[i].Status == "ready" {
						results[i].Status = "error"
					}
					changed[results[i].UserID] = true
				}
				for _, e := range a.desired.Entries {
					if e.active(time.Now()) && e.Reported == "ready" && !changed[e.UserID] {
						results = append(results, result{UserID: e.UserID, Version: e.Version, Status: "error"})
					}
				}
			}
			a.traffic.decorate(&probe)
			if probe.XrayVersion == "" {
				probe.XrayVersion = xrayVersion(ctx, a.xray.binary)
			}
			if err := a.sendReports(ctx, results, probe); err != nil {
				log.Print("report: ", err)
			} else {
				ackAndHealthy = probe.APIOK
			}
		}
		if err := receipt.observe(ackAndHealthy, time.Now()); err != nil {
			log.Print("не удалось обновить локальное подтверждение службы")
		}
		timer := time.NewTimer(a.waitDuration())
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return nil
}

func agentSetting(name string) string {
	if value, ok := os.LookupEnv("XRPANEL_" + name); ok {
		return value
	}
	return os.Getenv("AIRONET_" + name)
}

func main() {
	if len(os.Args) > 1 {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if e := setupCommand(ctx, os.Args[1:]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	base, err := url.Parse(agentSetting("PANEL"))
	if err != nil || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") || base.Hostname() == "" {
		log.Fatal("invalid XRPANEL_PANEL origin")
	}
	ip := net.ParseIP(base.Hostname())
	if base.Scheme != "https" && !(base.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		log.Fatal("XRPANEL_PANEL requires HTTPS")
	}
	addr := os.Getenv("XRAY_API")
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("XRAY_API must be a loopback address and port")
	}
	a := agent{
		base: base, key: agentSetting("AGENT_KEY"), nodeID: agentSetting("NODE_ID"),
		file: filepath.Join(agentSetting("STATE_DIR"), "state.json"),
		xray: xray{binary: os.Getenv("XRAY_BIN"), address: addr, inbound: os.Getenv("XRAY_INBOUND")},
		http: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	if !keyPattern.MatchString(a.key) || !uuidPattern.MatchString(a.nodeID) || a.xray.inbound == "" ||
		!filepath.IsAbs(a.xray.binary) || !filepath.IsAbs(a.file) {
		log.Fatal("missing or invalid agent settings")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.run(ctx); err != nil {
		log.Fatal(err)
	}
}
