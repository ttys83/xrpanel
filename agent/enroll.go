package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type enrollReply struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	ExpiresAt int64  `json:"expires_at"`
	NodeID    string `json:"node_id"`
	Inbound   string `json:"inbound"`
	Flow      string `json:"flow"`
}

func panelOrigin(value string) (string, error) {
	u, e := url.Parse(value)
	if e != nil || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.RawPath != "" {
		return "", errors.New("invalid panel origin")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return "", errors.New("panel must use HTTPS")
	}
	if ip == nil && !domain(u.Hostname()) {
		return "", errors.New("invalid panel hostname")
	}
	return u.Scheme + "://" + u.Host, nil
}

type panelError struct {
	status    int
	confirmed bool
}

func (e panelError) Error() string { return fmt.Sprintf("panel returned HTTP %d", e.status) }
func failedAuth(e error) bool      { var p panelError; return errors.As(e, &p) && p.confirmed }
func clientHTTP() *http.Client {
	return &http.Client{Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func apiJSON(ctx context.Context, panel, path, key string, body, dest any) error {
	origin, e := panelOrigin(panel)
	if e != nil {
		return e
	}
	if !keyPattern.MatchString(key) {
		return errors.New("invalid credential format")
	}
	method := http.MethodGet
	var data io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		data = bytes.NewReader(b)
		method = http.MethodPost
	}
	req, e := http.NewRequestWithContext(ctx, method, origin+path, data)
	if e != nil {
		return errors.New("invalid panel address")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := clientHTTP().Do(req)
	if e != nil {
		var de *net.DNSError
		var cert *url.Error
		if errors.As(e, &de) {
			return errors.New("panel DNS lookup failed")
		}
		if errors.As(e, &cert) && strings.Contains(cert.Err.Error(), "certificate") {
			return errors.New("panel TLS certificate verification failed")
		}
		return errors.New("panel HTTPS connection unavailable or timed out")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var failure struct {
			Error string `json:"error"`
		}
		payload, _ := io.ReadAll(io.LimitReader(res.Body, 257))
		_ = json.Unmarshal(payload, &failure)
		expected := "enrollment_unauthorized"
		if path == "/api/v1/agent/state" {
			expected = "agent_unauthorized"
		}
		return panelError{res.StatusCode, res.StatusCode == 401 && failure.Error == expected}
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, maxStateBytes+1))
	if e != nil || len(b) > maxStateBytes || json.Unmarshal(b, dest) != nil {
		return errors.New("invalid panel response")
	}
	return nil
}
func claimAttempt(ctx context.Context, a attempt, d descriptor) (enrollReply, error) {
	var r enrollReply
	e := apiJSON(ctx, a.Panel, "/api/v1/enroll/claim", a.Invite, struct {
		AttemptHash string     `json:"attempt_hash"`
		KeyHash     string     `json:"key_hash"`
		Descriptor  descriptor `json:"descriptor"`
	}{tokenHash(a.Secret), tokenHash(a.Key), d}, &r)
	return r, e
}
func attemptStatus(ctx context.Context, a attempt, d *descriptor) (enrollReply, error) {
	var r enrollReply
	e := apiJSON(ctx, a.Panel, "/api/v1/enroll/status", a.Secret, struct {
		ID         string      `json:"id"`
		Descriptor *descriptor `json:"descriptor,omitempty"`
	}{a.ID, d}, &r)
	return r, e
}
func recoverIdentity(ctx context.Context, panel, key string) (enrollReply, error) {
	var r enrollReply
	if e := apiJSON(ctx, panel, "/api/v1/agent/state", key, nil, &r); e != nil {
		return r, e
	}
	if !uuidPattern.MatchString(r.NodeID) || !safeTag(r.Inbound) || r.Flow != "" && r.Flow != "xtls-rprx-vision" {
		return r, errors.New("invalid active agent identity")
	}
	r.Status = "approved"
	return r, nil
}
func doctorEnv(ctx context.Context, file string) error {
	v, e := readEnv(file)
	if e != nil {
		return e
	}
	b, addr, tag := v["XRAY_BIN"], v["XRAY_API"], v["XRAY_INBOUND"]
	if !trustedBin(b) || !addrLoop(addr) || !safeTag(tag) {
		return errors.New("invalid local Xray executable, loopback API or inbound tag in agent.env")
	}
	if issue := listenerProof("/proc/self/net", addr, nil); issue != "" {
		return errors.New(describeIssue(issue))
	}
	x := xray{b, addr, tag}
	if _, e = x.probeFlows(ctx); e != nil {
		return errors.New("локальный Xray API: проверьте HandlerService, адрес и тег inbound (GetInboundUsers)")
	}
	id := envVal(v, "XRPANEL_NODE_ID", "AIRONET_NODE_ID")
	var r state
	if e = apiJSON(ctx, envVal(v, "XRPANEL_PANEL", "AIRONET_PANEL"), "/api/v1/agent/state", envVal(v, "XRPANEL_AGENT_KEY", "AIRONET_AGENT_KEY"), nil, &r); e != nil {
		return e
	}
	if r.NodeID != id || r.Inbound != tag {
		return errors.New("saved node ID or inbound differs from panel")
	}
	fmt.Println("Xray API и inbound доступны. Панель подтвердила ID агента. Внешнее клиентское соединение не проверялось.")
	// Root doctor is explicitly read-only. It can inspect protected Nginx
	// configuration for an exact mapping without returning the actual path.
	if os.Geteuid() == 0 {
		dc, cancel := context.WithTimeout(ctx, 20*time.Second)
		d, _ := discover(dc, setupOpts{Binary: b, API: addr})
		cancel()
		if d.XrayVersion != "" {
			fmt.Printf("Xray: %s\n", d.XrayVersion)
		}
		if d.NginxVersion != "" {
			fmt.Printf("Nginx: %s\n", d.NginxVersion)
		}
		if d.StatsOK == nil {
			fmt.Println("StatsService/policy: нет данных")
		} else if *d.StatsOK {
			fmt.Println("StatsService/policy: доступно")
		} else {
			fmt.Println("StatsService/policy: отсутствует или не подтверждено")
		}
		if m := r.NodeModel; m != nil && m.Version == 1 {
			match := false
			known := false
			for _, c := range d.Candidates {
				if c.Tag != tag || c.Standard == nil {
					continue
				}
				known = true
				match = c.Path == m.Path && c.ExternalPort == m.Port && len(c.SNames) == 1 && strings.EqualFold(c.SNames[0], m.SNI) && c.Endpoint == m.Address
				if c.Standard.CertExpiresAt > 0 {
					fmt.Printf("Сертификат (UTC): %s\n", time.UnixMilli(c.Standard.CertExpiresAt).UTC().Format(time.RFC3339))
				}
				fmt.Printf("DNS: %t; локальный TLS: %t\n", c.Standard.DNSOK, c.Standard.TLSOK)
			}
			if !known {
				fmt.Println("Соответствие внешнего маршрута Nginx: нет данных (нужна проверка оператором)")
			} else if match {
				fmt.Println("Соответствие внешнего маршрута Nginx: подтверждено локально")
			} else {
				fmt.Println("Соответствие внешнего маршрута Nginx: расхождение")
			}
		}
	}
	return nil
}
func describeIssue(v string) string {
	switch v {
	case "service_missing":
		return "Не найдена активная systemd-служба Xray. При необходимости укажите --unit ИМЯ.service и --xray-bin ПУТЬ."
	case "ambiguous_service":
		return "Найдено несколько служб Xray. Укажите --unit ИМЯ.service."
	case "xray_missing":
		return "Не найден защищённый исполняемый файл Xray."
	case "unsupported_version":
		return "Не удалось определить поддерживаемую версию Xray."
	case "config_unknown":
		return "Не удалось прочитать действующий конфиг. Укажите --config или --confdir и при необходимости --api."
	case "api_unavailable":
		return "Loopback HandlerService или GetInboundUsers недоступен. Проверьте конфиг и тег; перед ручным применением проверьте xray run -test."
	case "api_public":
		return "Xray API может быть доступен извне. Ограничьте listener адресом loopback; агент не меняет Xray."
	case "no_inbound":
		return "Нет поддерживаемого VLESS inbound (RAW/REALITY или XHTTP)."
	default:
		return "Локальная диагностика не подтверждена."
	}
}
func setupFlags(name string, args []string) (setupOpts, error) {
	o := setupOpts{}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.Panel, "panel", "", "public HTTPS origin")
	f.StringVar(&o.Unit, "unit", "", "active service")
	f.StringVar(&o.Binary, "xray-bin", "", "running Xray binary")
	f.StringVar(&o.API, "api", "", "loopback API")
	f.StringVar(&o.Config, "config", "", "active config")
	f.StringVar(&o.Confdir, "confdir", "", "active config dir")
	f.StringVar(&o.EnvFile, "env-file", defaultEnv, "private agent.env")
	f.StringVar(&o.CodeFile, "code-file", "", "read invitation from a mode-0600 file")
	f.BoolVar(&o.CodeStdin, "code-stdin", false, "read invitation from standard input")
	if name == "enroll" {
		f.BoolVar(&o.Reconnect, "reconnect", false, "replace the key on this already-enrolled VPS")
	}
	if name == "doctor" {
		f.StringVar(&o.Invocation, "service-invocation", "", "verify the running systemd invocation")
	}
	if f.Parse(args) != nil || len(f.Args()) != 0 || !filepath.IsAbs(o.EnvFile) || o.CodeStdin && o.CodeFile != "" || o.Unit != "" && !unitName.MatchString(o.Unit) || o.Binary != "" && !filepath.IsAbs(o.Binary) {
		return o, errors.New("invalid arguments (enroll --panel HTTPS [--unit NAME.service] [--api LOOPBACK:PORT] [--config FILE|--confdir DIR] [--code-file FILE|--code-stdin]; doctor [--env-file FILE])")
	}
	return o, nil
}
func mergedOpts(prev, cur setupOpts) setupOpts {
	if cur.Unit == "" {
		cur.Unit = prev.Unit
	}
	if cur.Binary == "" {
		cur.Binary = prev.Binary
	}
	if cur.API == "" {
		cur.API = prev.API
	}
	if cur.Config == "" && cur.Confdir == "" {
		cur.Config = prev.Config
		cur.Confdir = prev.Confdir
	}
	return cur
}
func waitSetup(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func enrollCLI(ctx context.Context, o setupOpts) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return errors.New("supported setup platforms: Linux amd64/arm64 with systemd")
	}
	if os.Geteuid() != 0 {
		return errors.New("agent installation requires administrator privileges")
	}
	return runEnrollment(ctx, o, discover, 3*time.Second)
}

// runEnrollment separates the verified systemd/process adapter from the recoverable network protocol.
func runEnrollment(ctx context.Context, o setupOpts, probe func(context.Context, setupOpts) (descriptor, localSetup), poll time.Duration) error {
	orig, e := panelOrigin(o.Panel)
	if e != nil {
		return e
	}
	o.Panel = orig
	dir := filepath.Dir(o.EnvFile)
	lock, e := setupLock(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	journal := filepath.Join(dir, "enrollment.pending")
	if _, e = os.Lstat(o.EnvFile); e == nil {
		v, e := readEnv(o.EnvFile)
		if e != nil {
			return e
		}
		saved, e := panelOrigin(envVal(v, "XRPANEL_PANEL", "AIRONET_PANEL"))
		if e != nil || saved != orig {
			return errors.New("another panel is already configured; existing agent was not modified")
		}
		if o.Reconnect {
			key, e := readCode(ctx, o)
			if e != nil {
				return e
			}
			if e = replaceBoundKey(ctx, o.EnvFile, orig, key); e != nil {
				return e
			}
			fmt.Println("Ключ того же VPS обновлён. Состояние назначений и очередь трафика сохранены.")
			return nil
		}
		if e = doctorEnv(ctx, o.EnvFile); e != nil {
			return e
		}
		if _, e = os.Lstat(journal); e == nil {
			if e = removeJournal(journal); e != nil {
				return e
			}
		}
		fmt.Println("Существующая регистрация сохранена.")
		return nil
	} else if !os.IsNotExist(e) {
		return e
	}
	if o.Reconnect {
		return errors.New("переподключение требует ранее установленного agent.env на том же VPS")
	}
	var a attempt
	e = readPrivateJSON(journal, &a)
	startingNew := os.IsNotExist(e)
	if startingNew {
		code, e := readCode(ctx, o)
		if e != nil {
			return e
		}
		a, e = newAttempt(orig, code)
		if e != nil {
			return e
		}
		a.Opts = setupOpts{Unit: o.Unit, Binary: o.Binary, API: o.API, Config: o.Config, Confdir: o.Confdir}
		if e = savePrivate(journal, a); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if a.Panel != orig || !keyPattern.MatchString(a.Key) || !keyPattern.MatchString(a.Secret) || (a.ID != "" && !uuidPattern.MatchString(a.ID)) || a.ID == "" && !keyPattern.MatchString(a.Invite) {
		return errors.New("invalid pending enrollment or different panel; the saved key was not overwritten")
	}
	o = mergedOpts(a.Opts, o)
	durableOpts := setupOpts{Unit: o.Unit, Binary: o.Binary, API: o.API, Config: o.Config, Confdir: o.Confdir}
	if a.Opts != durableOpts {
		a.Opts = durableOpts
		if e := savePrivate(journal, a); e != nil {
			return e
		}
	}
	var d descriptor
	var local localSetup
	finish := func(r enrollReply) error {
		d, local = probe(ctx, o)
		if e := installEnv(o.EnvFile, a, r, d, local); e != nil {
			return e
		}
		if e := removeJournal(journal); e != nil {
			return e
		}
		fmt.Println("Панель подтвердила сервер. Настройки агента сохранены.")
		return nil
	}
	if !startingNew {
		if r, e := recoverIdentity(ctx, orig, a.Key); e == nil {
			return finish(r)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 17*time.Minute)
	defer cancel()
	var checked time.Time
	last := ""
	failures := 0
	for ctx.Err() == nil {
		var fresh *descriptor
		if checked.IsZero() || time.Since(checked) >= 20*time.Second {
			d, local = probe(ctx, o)
			checked = time.Now()
			fresh = &d
			if d.Issue != "" && last != d.Issue {
				fmt.Fprintln(os.Stderr, describeIssue(d.Issue))
			}
		}
		var r enrollReply
		var e error
		if a.ID == "" {
			r, e = claimAttempt(ctx, a, d)
		} else {
			r, e = attemptStatus(ctx, a, fresh)
		}
		if e != nil {
			if failedAuth(e) {
				if recovered, er := recoverIdentity(ctx, orig, a.Key); er == nil {
					return finish(recovered)
				} else if failedAuth(er) {
					// Unknown, spent, expired or revoked invitation plus a definite "not an active agent".
					// Never discard the durable key after a network error or ambiguous response.
					if de := removeJournal(journal); de != nil {
						return de
					}
					return errors.New("приглашение недействительно или истекло; проверьте заявку в панели и создайте новое")
				}
				return errors.New("не удалось подтвердить статус; регистрация сохранена, повторите ту же команду")
			}
			var pe panelError
			if errors.As(e, &pe) && pe.status >= 400 && pe.status < 500 && pe.status != 429 {
				return fmt.Errorf("%w; регистрация сохранена, проверьте панель", e)
			}
			failures++
			if failures >= 5 {
				return fmt.Errorf("%w; регистрация сохранена, повторите команду", e)
			}
			if er := waitSetup(ctx, time.Duration(failures)*time.Second); er != nil {
				break
			}
			continue
		}
		failures = 0
		if !uuidPattern.MatchString(r.ID) || a.ID != "" && r.ID != a.ID {
			return errors.New("invalid registration identity returned by panel")
		}
		if a.ID == "" {
			a.ID = r.ID
			a.Invite = ""
			if e = savePrivate(journal, a); e != nil {
				return e
			}
		}
		switch r.Status {
		case "approved", "connected":
			return finish(r)
		case "expired", "cancelled":
			if e = removeJournal(journal); e != nil {
				return e
			}
			return errors.New("заявка отменена или истекла; создайте новое приглашение")
		case "pending", "needs_input", "ready", "issued":
			if r.Status != last {
				fmt.Println("VPS найден панелью. Проверьте параметры и подтвердите подключение в мастере.")
				last = r.Status
			}
		default:
			return errors.New("unsupported enrollment status")
		}
		if e = waitSetup(ctx, poll); e != nil {
			break
		}
	}
	return errors.New("ожидание остановлено; регистрация сохранена, повторите команду")
}
func setupCommand(ctx context.Context, args []string) error {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Println("xrpanel-agent " + version)
		return nil
	}
	if len(args) == 0 || args[0] != "enroll" && args[0] != "doctor" {
		return errors.New("commands: enroll, doctor, version; no arguments starts the existing agent")
	}
	o, e := setupFlags(args[0], args[1:])
	if e != nil {
		return e
	}
	if args[0] == "enroll" {
		return enrollCLI(ctx, o)
	}
	if o.Invocation != "" {
		return installedReceipt(o.EnvFile, o.Invocation)
	}
	if _, e := os.Lstat(o.EnvFile); e == nil {
		return doctorEnv(ctx, o.EnvFile)
	} else if !os.IsNotExist(e) {
		return e
	}
	d, _ := discover(ctx, o)
	if d.Issue != "" {
		return errors.New(describeIssue(d.Issue))
	}
	fmt.Printf("Xray %s: служба и локальный API доступны; входов VLESS: %d. Агент пока не настроен.\n", d.XrayVersion, len(d.Candidates))
	return nil
}
