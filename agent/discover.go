package main

// Setup-only discovery. Raw Xray configuration and user lists never leave this process.
import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var semVersion = regexp.MustCompile(`^Xray ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:[ \r\n]|$)`)

type candidate struct {
	Tag          string            `json:"tag"`
	Transport    string            `json:"transport"`
	Listen       string            `json:"listen"`
	Port         int               `json:"port"`
	APIOK        bool              `json:"api_ok"`
	Flows        []string          `json:"flows"`
	SNames       []string          `json:"snames"`
	ShortIDs     []string          `json:"short_ids"`
	PublicKey    string            `json:"public_key,omitempty"`
	Endpoint     string            `json:"endpoint,omitempty"`
	ExternalPort int               `json:"external_port,omitempty"`
	Path         string            `json:"path,omitempty"`
	Host         string            `json:"host,omitempty"`
	Mode         string            `json:"mode,omitempty"`
	ALPN         []string          `json:"alpn,omitempty"`
	Source       string            `json:"source,omitempty"`
	Standard     *standardEvidence `json:"standard,omitempty"`
}
type descriptor struct {
	Hostname       string      `json:"hostname"`
	AgentVersion   string      `json:"agent_version"`
	XrayVersion    string      `json:"xray_version"`
	ServiceOK      bool        `json:"service_ok"`
	APIOK          bool        `json:"api_ok"`
	Issue          string      `json:"issue"`
	Candidates     []candidate `json:"candidates"`
	NginxVersion   string      `json:"nginx_version,omitempty"`
	CheckedAt      int64       `json:"checked_at,omitempty"`
	StatsOK        *bool       `json:"stats_ok,omitempty"`
	StatsIssue     string      `json:"stats_issue,omitempty"`
	StatsCheckedAt int64       `json:"stats_checked_at,omitempty"`
}
type health struct {
	APIOK            bool   `json:"api_ok"`
	Inbound          string `json:"inbound"`
	AgentVersion     string `json:"agent_version"`
	XrayVersion      string `json:"xray_version"`
	Issue            string `json:"issue"`
	CheckedAt        int64  `json:"checked_at,omitempty"`
	NginxVersion     string `json:"nginx_version,omitempty"`
	StatsOK          *bool  `json:"stats_ok,omitempty"`
	StatsIssue       string `json:"stats_issue,omitempty"`
	StatsCheckedAt   int64  `json:"stats_checked_at,omitempty"`
	TrafficQueue     *int   `json:"traffic_queue,omitempty"`
	TrafficGap       *bool  `json:"traffic_gap,omitempty"`
	StreamID         string `json:"stream_id,omitempty"`
	TrafficLastSeq   *int64 `json:"traffic_last_seq,omitempty"`
	TLSOK            *bool  `json:"tls_ok,omitempty"`
	DNSOK            *bool  `json:"dns_ok,omitempty"`
	CertExpiresAt    int64  `json:"cert_expires_at,omitempty"`
	LocalTransportOK *bool  `json:"local_transport_ok,omitempty"`
	ProfileMatch     *bool  `json:"profile_match,omitempty"`
}
type localSetup struct{ Binary, API string }
type setupOpts struct {
	Invocation                                                   string
	Unit, Binary, Config, Confdir, API, EnvFile, Panel, CodeFile string
	CodeStdin                                                    bool
	Reconnect                                                    bool
}
type mapj = map[string]any

func asMap(a any) mapj { v, _ := a.(map[string]any); return v }
func str(a any) string { s, _ := a.(string); return s }
func arr(a any) []any  { v, _ := a.([]any); return v }
func num(a any) int {
	switch n := a.(type) {
	case float64:
		if n == float64(int(n)) {
			return int(n)
		}
	case string:
		i, e := strconv.Atoi(n)
		if e == nil {
			return i
		}
	}
	return 0
}

var secretUUID = regexp.MustCompile(`(?i)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}`)
var allowedTag = regexp.MustCompile(`^[\p{L}\p{N}_.:@ -]+$`)

func goodUserShape(raw []byte) bool {
	var m map[string]json.RawMessage
	v := bytes.TrimSpace(raw)
	if len(v) == 0 || v[0] != '{' || json.Unmarshal(v, &m) != nil {
		return false
	}
	if len(m) == 0 {
		return true
	}
	u := bytes.TrimSpace(m["users"])
	return len(m) == 1 && len(u) > 0 && u[0] == '['
}
func clean(s string, n int) bool {
	return len(s) > 0 && len(s) <= n && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	}) < 0 && !secretUUID.MatchString(s) && !strings.Contains(strings.ToLower(s), "vless://")
}
func domain(s string) bool {
	if !clean(s, 253) || strings.ContainsAny(s, "/@?#:%\\* ") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func sampleHost() string {
	s, _ := os.Hostname()
	if !domain(s) || len(s) > 253 {
		return ""
	}
	return s
}
func initialDesc() descriptor {
	return descriptor{Hostname: sampleHost(), AgentVersion: version, Candidates: []candidate{}}
}
func safeTag(s string) bool { return clean(s, 100) && allowedTag.MatchString(s) }
func addUnique(v []string, s string) []string {
	for _, x := range v {
		if x == s {
			return v
		}
	}
	if len(v) < 32 {
		return append(v, s)
	}
	return v
}

type cappedBuffer struct {
	buf      bytes.Buffer
	overflow bool
	limit    int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	left := b.limit - b.buf.Len()
	if len(p) > left {
		b.overflow = true
		p = p[:left]
	}
	_, _ = b.buf.Write(p)
	return n, nil
}
func commandOutput(ctx context.Context, binary string, args []string, input []byte, limit int, configure func(*exec.Cmd)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.WaitDelay = time.Second
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var buf cappedBuffer
	buf.limit = limit
	cmd.Stdout = &buf
	if configure != nil {
		configure(cmd)
	}
	if e := cmd.Run(); e != nil || buf.overflow {
		return nil, errors.New("local command unavailable or output too large")
	}
	return buf.buf.Bytes(), nil
}
func xrayVersion(ctx context.Context, b string) string {
	out, e := commandOutput(ctx, b, []string{"version"}, nil, 2048, nil)
	if e != nil {
		return ""
	}
	m := semVersion.FindSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}
func newCandidate(tag, typ, listen string, p int) candidate {
	if net.ParseIP(listen) == nil {
		listen = ""
	}
	if p < 1 || p > 65535 {
		p = 0
	}
	return candidate{Tag: tag, Transport: typ, Listen: listen, Port: p, SNames: []string{}, Flows: []string{}, ShortIDs: []string{}}
}
func publicBind(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 0 || ip4[0] >= 224 || ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 || ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			return false
		}
	}
	return true
}
func bytesValue(a any) []byte {
	if s, ok := a.(string); ok {
		for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
			if b, e := enc.DecodeString(s); e == nil {
				return b
			}
		}
	} else if v, ok := a.([]any); ok && len(v) <= 64 {
		b := make([]byte, len(v))
		for i, y := range v {
			n, ok := y.(float64)
			if !ok || n < 0 || n > 255 || float64(byte(n)) != n {
				return nil
			}
			b[i] = byte(n)
		}
		return b
	}
	return nil
}
func reality(c *candidate, s mapj, compiled bool) {
	for _, n := range arr(s["serverNames"]) {
		if domain(str(n)) {
			c.SNames = addUnique(c.SNames, str(n))
		}
	}
	if k, e := ecdh.X25519().NewPrivateKey(bytesValue(s["privateKey"])); e == nil {
		c.PublicKey = base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	for _, a := range arr(s["shortIds"]) {
		if compiled {
			if v := bytesValue(a); len(v) == 8 {
				c.ShortIDs = addUnique(c.ShortIDs, hex.EncodeToString(v))
			}
		} else if ss, ok := a.(string); ok && len(ss) <= 16 {
			if _, e := hex.DecodeString(ss); e == nil {
				c.ShortIDs = addUnique(c.ShortIDs, strings.ToLower(ss))
			}
		}
	}
}
func connectionHints(c *candidate, settings, tls mapj, directTLS bool) {
	// A wildcard or a local XHTTP listener says nothing about the public endpoint or proxy path.
	if !publicBind(net.ParseIP(c.Listen)) || c.Port == 0 || c.Transport == "xhttp" && !directTLS {
		return
	}
	c.Endpoint = c.Listen
	c.ExternalPort = c.Port
	if c.Transport == "xhttp" {
		if p := str(settings["path"]); strings.HasPrefix(p, "/") && clean(p, 1024) && !strings.ContainsAny(p, "?#\\") {
			c.Path = p
		}
		if h := str(settings["host"]); domain(h) {
			c.Host = h
		}
		switch m := str(settings["mode"]); m {
		case "auto", "packet-up", "stream-up", "stream-one":
			c.Mode = m
		}
		if s := str(tls["serverName"]); domain(s) {
			c.SNames = addUnique(c.SNames, s)
		}
		alpn := arr(tls["alpn"])
		if len(alpn) == 0 {
			alpn = arr(tls["nextProtocol"])
		}
		for _, a := range alpn {
			switch s := str(a); s {
			case "h2", "http/1.1", "h3":
				c.ALPN = addUnique(c.ALPN, s)
			}
		}
	}
}
func parsedCandidate(in mapj, compiled bool) (candidate, bool) {
	tag := str(in["tag"])
	if !safeTag(tag) {
		return candidate{}, false
	}
	var network, security, listen string
	var port int
	var r, x, tls mapj
	if compiled {
		proxy, rec := asMap(in["proxySettings"]), asMap(in["receiverSettings"])
		if str(proxy["_TypedMessage_"]) != "xray.proxy.vless.inbound.Config" || str(proxy["decryption"]) != "none" {
			return candidate{}, false
		}
		st := asMap(rec["streamSettings"])
		network = str(st["protocolName"])
		security = str(st["securityType"])
		listen = str(rec["listen"])
		port = num(rec["portList"])
		for _, o := range arr(st["securitySettings"]) {
			s := asMap(o)
			switch str(s["_TypedMessage_"]) {
			case "xray.transport.internet.reality.Config":
				r = s
			case "xray.transport.internet.tls.Config":
				tls = s
			}
		}
		for _, o := range arr(st["transportSettings"]) {
			t := asMap(o)
			if str(t["protocolName"]) == "splithttp" {
				x = asMap(t["settings"])
			}
		}
	} else {
		if str(in["protocol"]) != "vless" || str(asMap(in["settings"])["decryption"]) != "none" {
			return candidate{}, false
		}
		st := asMap(in["streamSettings"])
		network = str(st["network"])
		security = str(st["security"])
		listen = str(in["listen"])
		port = num(in["port"])
		r = asMap(st["realitySettings"])
		x = asMap(st["xhttpSettings"])
		if x == nil {
			x = asMap(st["splithttpSettings"])
		}
		tls = asMap(st["tlsSettings"])
	}
	typ := ""
	switch {
	case (network == "raw" || network == "tcp" || network == "") && (security == "reality" || security == "xray.transport.internet.reality.Config") && r != nil:
		// A newer REALITY deployment may require settings that this enrollment schema cannot carry.
		if len(bytesValue(r["mldsa65Seed"])) != 0 || str(r["mldsa65Seed"]) != "" {
			return candidate{}, false
		}
		typ = "reality"
	case (network == "xhttp" || network == "splithttp") && (security == "" || security == "none" || security == "tls" || security == "xray.transport.internet.tls.Config"):
		typ = "xhttp"
	default:
		return candidate{}, false
	}
	c := newCandidate(tag, typ, listen, port)
	if typ == "reality" {
		reality(&c, r, compiled)
	} else {
		c.Flows = []string{""}
	}
	connectionHints(&c, x, tls, security == "tls" || security == "xray.transport.internet.tls.Config")
	return c, true
}
func collectCandidates(raw []byte, compiled bool) ([]candidate, bool) {
	var v mapj
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil, false
	}
	vv, ok := v["inbounds"].([]any)
	if !ok {
		return nil, false
	}
	out := []candidate{}
	seen := map[string]bool{}
	recognized := false
	for _, o := range vv {
		m := asMap(o)
		if !compiled || str(asMap(m["receiverSettings"])["_TypedMessage_"]) == "xray.app.proxyman.ReceiverConfig" {
			recognized = true
		}
		if c, ok := parsedCandidate(m, compiled); ok {
			if seen[c.Tag] || len(out) >= 32 {
				return nil, false
			}
			seen[c.Tag] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out, recognized
}
func linkedShortIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if len(s) > 16 || !set[s+strings.Repeat("0", 16-len(s))] {
			return false
		}
	}
	return true
}
func (x xray) probeFlows(ctx context.Context) ([]string, error) {
	out, e := x.call(ctx, "inbounduser", nil, "-tag="+x.inbound)
	if e != nil {
		return nil, e
	}
	var res struct {
		Users []struct {
			Account struct {
				Type string `json:"_TypedMessage_"`
				Flow string `json:"flow"`
			} `json:"account"`
		} `json:"users"`
	}
	if !goodUserShape(out) || json.Unmarshal(out, &res) != nil {
		return nil, errors.New("invalid local response")
	}
	flows := []string{}
	for _, u := range res.Users {
		if u.Account.Type != "xray.proxy.vless.Account" {
			return nil, errors.New("unexpected account type")
		}
		switch u.Account.Flow {
		case "", "xtls-rprx-vision":
			flows = addUnique(flows, u.Account.Flow)
		default:
			return nil, errors.New("unsupported local flow")
		}
	}
	sort.Strings(flows)
	return flows, nil
}
