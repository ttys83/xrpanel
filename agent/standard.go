package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var errTrafficAck = errors.New("invalid traffic acknowledgement")

type standardEvidence struct {
	LocalLoopback bool  `json:"local_loopback"`
	NginxProxy    bool  `json:"nginx_proxy"`
	TLSOK         bool  `json:"tls_ok"`
	DNSOK         bool  `json:"dns_ok"`
	CertExpiresAt int64 `json:"cert_expires_at"`
	CheckedAt     int64 `json:"checked_at"`
}
type nodeModel struct {
	Version   int      `json:"version"`
	Transport string   `json:"transport"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	SNI       string   `json:"sni"`
	Path      string   `json:"path"`
	Host      string   `json:"host,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
}

// nginx -T contains secret paths and private configuration. Parse in memory and
// emit only a verified mapping in authenticated enrollment. Never log the input.
type nginxDirective struct {
	Words    []string
	Children []nginxDirective
}

func nginxTokens(raw []byte) ([]string, bool) {
	if len(raw) > maxStateBytes {
		return nil, false
	}
	out := []string{}
	var word strings.Builder
	var quote rune
	escaped := false
	comment := false
	flush := func() {
		if word.Len() > 0 {
			out = append(out, word.String())
			word.Reset()
		}
	}
	for _, r := range string(raw) {
		if comment {
			if r == '\n' {
				comment = false
			}
			continue
		}
		if escaped {
			word.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
			continue
		}
		switch {
		case r == '\'' || r == '"':
			quote = r
		case r == '#':
			flush()
			comment = true
		case r == ';' || r == '{' || r == '}':
			flush()
			out = append(out, string(r))
		case unicode.IsSpace(r):
			flush()
		default:
			word.WriteRune(r)
		}
		if len(out) > 200000 {
			return nil, false
		}
	}
	flush()
	return out, quote == 0 && !escaped
}
func parseNginx(tokens []string, i *int, depth int, inner bool) ([]nginxDirective, bool) {
	if depth > 40 {
		return nil, false
	}
	list := []nginxDirective{}
	var words []string
	for *i < len(tokens) {
		tok := tokens[*i]
		*i++
		switch tok {
		case ";":
			if len(words) == 0 {
				return nil, false
			}
			list = append(list, nginxDirective{Words: words})
			words = nil
		case "{":
			if len(words) == 0 {
				return nil, false
			}
			children, ok := parseNginx(tokens, i, depth+1, true)
			if !ok {
				return nil, false
			}
			list = append(list, nginxDirective{Words: words, Children: children})
			words = nil
		case "}":
			return list, inner && len(words) == 0
		default:
			words = append(words, tok)
		}
	}
	return list, !inner && len(words) == 0
}
func nginxEndpoint(raw []byte, listen string, localPort int, path string) (nodeModel, bool) {
	result := nodeModel{}
	if net.ParseIP(listen) == nil || !net.ParseIP(listen).IsLoopback() || localPort < 1 || path == "/" || !validModelPath(path) {
		return result, false
	}
	tokens, ok := nginxTokens(raw)
	if !ok {
		return result, false
	}
	idx := 0
	roots, ok := parseNginx(tokens, &idx, 0, false)
	if !ok {
		return result, false
	}
	var found []nodeModel
	var inspect func([]nginxDirective)
	inspect = func(ds []nginxDirective) {
		for _, d := range ds {
			if d.Words[0] != "server" {
				if d.Words[0] == "http" {
					inspect(d.Children)
				}
				continue
			}
			name := ""
			port := 0
			h2 := false
			unsafe := false
			for _, p := range d.Children {
				w := p.Words
				switch w[0] {
				case "server_name":
					if len(w) != 2 || !domain(w[1]) || !strings.Contains(w[1], ".") || net.ParseIP(w[1]) != nil || strings.HasPrefix(strings.ToLower(w[1]), "localhost.") || name != "" {
						unsafe = true
					} else {
						name = w[1]
					}
				case "http2":
					if len(w) == 2 && w[1] == "on" {
						h2 = true
					}
				case "listen":
					if len(w) < 2 {
						unsafe = true
						continue
					}
					ssl := false
					for _, f := range w[2:] {
						if f == "ssl" {
							ssl = true
						}
						if f == "http2" {
							h2 = true
						}
					}
					if ssl {
						val := w[1]
						if _, suffix, has := strings.Cut(val, ":"); has {
							if strings.HasPrefix(val, "[") {
								_, suffix, _ = strings.Cut(val, "]:")
							}
							val = suffix
						}
						n, e := strconv.Atoi(val)
						if e != nil || n < 1 || n > 65535 || port != 0 && port != n {
							unsafe = true
						} else {
							port = n
						}
					}
				case "include", "rewrite", "return", "if":
					unsafe = true
				}
			}
			if unsafe || name == "" || port == 0 {
				continue
			}
			for _, p := range d.Children {
				w := p.Words
				if w[0] != "location" {
					continue
				}
				prefix := ""
				if len(w) == 2 {
					prefix = w[1]
				} else if len(w) == 3 && w[1] == "^~" {
					prefix = w[2]
				}
				if prefix != path {
					continue
				}
				// A regex or a more specific nested path may shadow this
				// location for XHTTP session suffixes. Refuse ambiguous hints.
				shadowed := false
				for _, other := range d.Children {
					ow := other.Words
					if ow[0] != "location" || len(ow) < 2 {
						continue
					}
					if ow[1] == "~" || ow[1] == "~*" {
						if len(w) != 3 || w[1] != "^~" {
							shadowed = true
						}
					}
					otherPath := ow[len(ow)-1]
					if otherPath != path && strings.HasPrefix(otherPath, path) {
						shadowed = true
					}
				}
				if shadowed {
					continue
				}
				proxy := false
				bad := false
				for _, r := range p.Children {
					rw := r.Words
					switch rw[0] {
					case "proxy_pass", "grpc_pass":
						if len(rw) != 2 || proxy {
							bad = true
							continue
						}
						backend := net.JoinHostPort(listen, strconv.Itoa(localPort))
						proxy = rw[1] == "http://"+backend || rw[1] == "grpc://"+backend
						if !proxy {
							bad = true
						}
					case "rewrite", "return", "include", "if", "location", "try_files":
						bad = true
					}
				}
				if proxy && !bad {
					m := nodeModel{Version: 1, Transport: "xhttp", Address: name, Port: port, SNI: name, Path: path}
					if h2 {
						m.ALPN = []string{"h2", "http/1.1"}
					}
					found = append(found, m)
				}
			}
		}
	}
	inspect(roots)
	if len(found) == 1 {
		return found[0], true
	}
	return result, false
}
func validModelPath(path string) bool {
	return len(path) > 1 && len(path) <= 1024 && strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "?#\\\x00\r\n\t ")
}
func localXHTTP(raw []byte, tag string, compiled bool) (listen string, port int, path, mode, host string, ok bool) {
	var root mapj
	if json.Unmarshal(raw, &root) != nil {
		return
	}
	for _, o := range arr(root["inbounds"]) {
		in := asMap(o)
		if str(in["tag"]) != tag {
			continue
		}
		var stream, settings mapj
		if compiled {
			p := asMap(in["proxySettings"])
			if str(p["_TypedMessage_"]) != "xray.proxy.vless.inbound.Config" || str(p["decryption"]) != "none" {
				return
			}
			r := asMap(in["receiverSettings"])
			listen = str(r["listen"])
			port = num(r["portList"])
			stream = asMap(r["streamSettings"])
			if str(stream["protocolName"]) != "splithttp" && str(stream["protocolName"]) != "xhttp" {
				return
			}
			if sec := str(stream["securityType"]); sec != "" && sec != "none" {
				return
			}
			for _, v := range arr(stream["transportSettings"]) {
				t := asMap(v)
				if str(t["protocolName"]) == "splithttp" || str(t["protocolName"]) == "xhttp" {
					settings = asMap(t["settings"])
				}
			}
		} else {
			if str(in["protocol"]) != "vless" || str(asMap(in["settings"])["decryption"]) != "none" {
				return
			}
			listen = str(in["listen"])
			port = num(in["port"])
			stream = asMap(in["streamSettings"])
			if network := str(stream["network"]); network != "xhttp" && network != "splithttp" {
				return
			}
			if sec := str(stream["security"]); sec != "" && sec != "none" {
				return
			}
			settings = asMap(stream["xhttpSettings"])
			if settings == nil {
				settings = asMap(stream["splithttpSettings"])
			}
		}
		path = str(settings["path"])
		mode = str(settings["mode"])
		host = str(settings["host"])
		if ip := net.ParseIP(listen); ip != nil && ip.IsLoopback() && port > 0 && port <= 65535 && validModelPath(path) {
			ok = true
		}
		return
	}
	return
}
func tlsDNS(ctx context.Context, m nodeModel, local bool) (dnsOK, tlsOK bool, expiry int64) {
	if m.Version != 1 || m.Transport != "xhttp" || m.Port < 1 || m.Port > 65535 || !domain(m.SNI) || m.Address == "" {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, e := net.DefaultResolver.LookupIPAddr(rctx, m.Address)
	cancel()
	dnsOK = e == nil && len(ips) > 0
	host := m.Address
	if local {
		host = "127.0.0.1"
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{ServerName: m.SNI, MinVersion: tls.VersionTLS12,
		// Collect the peer certificate even if expired/untrusted, but verify
		// it explicitly below before returning tls_ok. No user request uses
		// this diagnostic-only TLS session.
		InsecureSkipVerify: true}}
	sc, end := context.WithTimeout(ctx, 4*time.Second)
	defer end()
	conn, e := d.DialContext(sc, "tcp", net.JoinHostPort(host, strconv.Itoa(m.Port)))
	if e != nil {
		return
	}
	defer conn.Close()
	c, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	p := c.ConnectionState().PeerCertificates
	if len(p) == 0 {
		return
	}
	expiry = p[0].NotAfter.UnixMilli()
	chain := x509.NewCertPool()
	for _, c := range p[1:] {
		chain.AddCert(c)
	}
	_, e = p[0].Verify(x509.VerifyOptions{DNSName: m.SNI, Intermediates: chain})
	tlsOK = e == nil
	return
}
func addStandardEvidence(ctx context.Context, d *descriptor, raw []byte) {
	if os.Geteuid() != 0 || len(raw) == 0 {
		return
	}
	nginx := ""
	for _, p := range []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx"} {
		if trustedBin(p) {
			nginx = p
			break
		}
	}
	if nginx == "" {
		return
	}
	out, e := commandOutput(ctx, nginx, []string{"-T"}, nil, maxStateBytes, nil)
	if e != nil {
		return
	}
	for i := range d.Candidates {
		c := &d.Candidates[i]
		if c.Transport != "xhttp" || !c.APIOK {
			continue
		}
		listen, port, path, mode, host, ok := localXHTTP(raw, c.Tag, false)
		if !ok {
			continue
		}
		m, ok := nginxEndpoint(out, listen, port, path)
		if !ok {
			continue
		}
		switch mode {
		case "", "auto", "packet-up", "stream-up", "stream-one":
		default:
			continue
		}
		if host != "" && host != m.Address {
			continue
		}
		m.Mode = mode
		m.Host = host
		dns, tls, expiry := tlsDNS(ctx, m, true)
		c.Source = "nginx"
		if marker, e := os.ReadFile("/etc/xrpanel-vps/owner"); e == nil && strings.TrimSpace(string(marker)) == "xrpanel-vps:"+m.Address && c.Tag == "xrpanel-vless" {
			c.Source = "installer"
		}
		c.Endpoint = m.Address
		c.ExternalPort = m.Port
		c.SNames = []string{m.SNI}
		c.Path = m.Path
		c.Host = m.Host
		c.Mode = m.Mode
		c.ALPN = m.ALPN
		c.Standard = &standardEvidence{true, true, tls, dns, expiry, time.Now().UnixMilli()}
	}
}

// Configuration evidence for root setup only. A successful empty StatsService
// query alone cannot prove that the managed level has collection enabled.
func statsPolicy(raw []byte) bool {
	var root mapj
	if json.Unmarshal(raw, &root) != nil || asMap(root["stats"]) == nil {
		return false
	}
	found := false
	for _, v := range arr(asMap(root["api"])["services"]) {
		if str(v) == "StatsService" {
			found = true
		}
	}
	level := asMap(asMap(asMap(root["policy"])["levels"])["0"])
	up, _ := level["statsUserUplink"].(bool)
	down, _ := level["statsUserDownlink"].(bool)
	return found && up && down
}
