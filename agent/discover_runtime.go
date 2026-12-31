package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type serviceInfo struct {
	Binary, Cwd, Unit string
	PID               int
	UID, GID          uint32
	Args              []string
	Env               map[string]string
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9_:@.\\-]{1,160}\.service$`)

func localPath(s, wd string) (string, error) {
	if !clean(s, 4096) || s == "stdin:" || strings.Contains(s, "://") || strings.HasPrefix(s, "-") {
		return "", errors.New("only local configuration paths are accepted")
	}
	if !filepath.IsAbs(s) {
		if !filepath.IsAbs(wd) {
			return "", errors.New("unknown service working directory")
		}
		s = filepath.Join(wd, s)
	}
	return filepath.Clean(s), nil
}
func configArgs(s serviceInfo, o setupOpts) ([]string, error) {
	var files []string
	dir := o.Confdir
	format := ""
	manual := o.Config != "" || o.Confdir != ""
	if o.Config != "" {
		files = append(files, o.Config)
	}
	if !manual {
		for i := 1; i < len(s.Args); i++ {
			arg := s.Args[i]
			k, v, eq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if !strings.HasPrefix(arg, "-") || k != "c" && k != "config" && k != "confdir" && k != "format" {
				continue
			}
			if !eq {
				if i+1 >= len(s.Args) {
					return nil, errors.New("missing config flag value")
				}
				i++
				v = s.Args[i]
			}
			switch k {
			case "c", "config":
				files = append(files, v)
			case "confdir":
				dir = v
			case "format":
				format = v
			}
		}
		if dir == "" {
			dir = envVal(s.Env, "xray.location.confdir", "XRAY_LOCATION_CONFDIR")
		}
	}
	args := []string{}
	for _, p := range files {
		v, e := localPath(p, s.Cwd)
		if e != nil {
			return nil, e
		}
		args = append(args, "-c", v)
	}
	if dir != "" {
		v, e := localPath(dir, s.Cwd)
		if e != nil {
			return nil, e
		}
		args = append(args, "-confdir", v)
	}
	if len(args) == 0 {
		for _, ext := range []string{"json", "jsonc", "toml", "yaml", "yml"} {
			p := filepath.Join(s.Cwd, "config."+ext)
			if st, e := os.Stat(p); e == nil && st.Mode().IsRegular() {
				args = []string{"-c", p}
				break
			}
		}
		if len(args) == 0 {
			p := envVal(s.Env, "xray.location.config", "XRAY_LOCATION_CONFIG")
			if p == "" {
				p = filepath.Dir(s.Binary)
			}
			p = filepath.Join(p, "config.json")
			v, e := localPath(p, s.Cwd)
			if e != nil {
				return nil, e
			}
			if st, e := os.Stat(v); e != nil || !st.Mode().IsRegular() {
				return nil, errors.New("working config not found")
			}
			args = []string{"-c", v}
		}
	}
	if format != "" && format != "auto" {
		switch format {
		case "json", "yaml", "yml", "toml":
			args = append(args, "-format", format)
		default:
			return nil, errors.New("unsupported config format")
		}
	}
	return args, nil
}
func envVal(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if s := m[k]; s != "" {
			return s
		}
	}
	return ""
}
func trustedBin(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	real, e := filepath.EvalSymlinks(p)
	if e != nil {
		return false
	}
	st, e := os.Stat(real)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return false
	}
	if os.Geteuid() != 0 {
		return true
	}
	for f := real; ; f = filepath.Dir(f) {
		st, e := os.Stat(f)
		if e != nil || st.Mode().Perm()&0022 != 0 {
			return false
		}
		ss, ok := st.Sys().(*syscall.Stat_t)
		if !ok || ss.Uid != 0 {
			return false
		}
		if filepath.Dir(f) == f {
			return true
		}
	}
}
func serviceByProc(ctx context.Context, o setupOpts) (serviceInfo, string) {
	if o.Unit != "" && !unitName.MatchString(o.Unit) {
		return serviceInfo{}, "service_missing"
	}
	paths, _ := os.ReadDir("/proc")
	var matches []serviceInfo
	for _, d := range paths {
		pid, e := strconv.Atoi(d.Name())
		if e != nil || pid <= 1 {
			continue
		}
		dir := "/proc/" + d.Name()
		exe, e := os.Readlink(dir + "/exe")
		if e != nil {
			continue
		}
		if o.Binary != "" {
			b, e := filepath.EvalSymlinks(o.Binary)
			if e != nil || b != exe {
				continue
			}
		} else if n := strings.ToLower(filepath.Base(exe)); n != "xray" && !strings.HasPrefix(n, "xray-") {
			continue
		}
		cg, _ := os.ReadFile(dir + "/cgroup")
		unit := ""
		for _, line := range strings.Split(string(cg), "\n") {
			for _, p := range strings.Split(line, "/") {
				if unitName.MatchString(p) {
					unit = p
				}
			}
		}
		// A delegated cgroup namespace can hide the unit component. Only accept an explicit unit verified via MainPID below.
		if o.Unit != "" {
			if unit != "" && unit != o.Unit {
				continue
			}
			unit = o.Unit
		}
		if unit == "" {
			continue
		}
		bin := "/usr/bin/systemctl"
		out, e := commandOutput(ctx, bin, []string{"show", "--property=MainPID,ActiveState,ControlGroup", "--", unit}, nil, 2048, nil)
		if e != nil || !strings.Contains(string(out), "ActiveState=active") {
			continue
		}
		mainPID := 0
		group := ""
		for _, s := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(s, "ControlGroup=") {
				group = strings.TrimPrefix(s, "ControlGroup=")
			}
			if strings.HasPrefix(s, "MainPID=") {
				mainPID, _ = strconv.Atoi(strings.TrimPrefix(s, "MainPID="))
			}
		}
		if mainPID != pid {
			// If systemd runs a wrapper, accept only an Xray process in that very same unit's cgroup.
			same := false
			for _, line := range strings.Split(string(cg), "\n") {
				parts := strings.SplitN(line, ":", 3)
				if len(parts) == 3 && parts[2] == group && filepath.Base(group) == unit {
					same = true
				}
			}
			if mainPID <= 1 || !same {
				continue
			}
		}
		if !trustedBin(exe) {
			return serviceInfo{}, "xray_missing"
		}
		wd, _ := os.Readlink(dir + "/cwd")
		cmdline, _ := os.ReadFile(dir + "/cmdline")
		blob, _ := os.ReadFile(dir + "/environ")
		env := map[string]string{}
		for _, p := range strings.Split(string(blob), "\x00") {
			k, v, _ := strings.Cut(p, "=")
			switch k {
			case "xray.location.confdir", "XRAY_LOCATION_CONFDIR", "xray.location.config", "XRAY_LOCATION_CONFIG":
				env[k] = v
			}
		}
		var uid, gid uint32
		status, _ := os.ReadFile(dir + "/status")
		for _, ln := range strings.Split(string(status), "\n") {
			f := strings.Fields(ln)
			if len(f) > 2 && (f[0] == "Uid:" || f[0] == "Gid:") {
				n, _ := strconv.ParseUint(f[2], 10, 32)
				if f[0] == "Uid:" {
					uid = uint32(n)
				} else {
					gid = uint32(n)
				}
			}
		}
		matches = append(matches, serviceInfo{Binary: exe, Cwd: wd, Unit: unit, PID: pid, UID: uid, GID: gid, Args: strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00"), Env: env})
	}
	if len(matches) == 1 {
		return matches[0], ""
	}
	if len(matches) > 1 {
		return serviceInfo{}, "ambiguous_service"
	}
	return serviceInfo{}, "service_missing"
}
func dumpSource(ctx context.Context, s serviceInfo, o setupOpts) []byte {
	args, e := configArgs(s, o)
	if e != nil {
		return nil
	}
	for i := 0; i+1 < len(args); i += 2 {
		p := args[i+1]
		switch args[i] {
		case "-c":
			st, e := os.Stat(p)
			if e != nil || !st.Mode().IsRegular() || st.Size() > maxStateBytes {
				return nil
			}
		case "-confdir":
			entries, e := os.ReadDir(p)
			if e != nil || len(entries) > 128 {
				return nil
			}
			var total int64
			for _, d := range entries {
				switch strings.ToLower(filepath.Ext(d.Name())) {
				case ".json", ".jsonc", ".toml", ".yaml", ".yml":
					st, e := os.Stat(filepath.Join(p, d.Name()))
					if e != nil || !st.Mode().IsRegular() {
						return nil
					}
					total += st.Size()
				}
			}
			if total > maxStateBytes {
				return nil
			}
		}
	}
	out, e := commandOutput(ctx, s.Binary, append([]string{"run", "-dump"}, args...), nil, maxStateBytes, func(cmd *exec.Cmd) {
		cmd.Dir = s.Cwd
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
		if os.Geteuid() == 0 && (s.UID != 0 || s.GID != 0) {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.UID, Gid: s.GID}}
		}
	})
	if e != nil || !json.Valid(out) {
		return nil
	}
	return out
}
func addrLoop(s string) bool {
	h, p, e := net.SplitHostPort(s)
	if e != nil {
		return false
	}
	port, e := strconv.Atoi(p)
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback() && e == nil && port > 0 && port <= 65535
}
func configAPI(raw []byte, explicit string) (string, string) {
	var cfg mapj
	_ = json.Unmarshal(raw, &cfg)
	api := asMap(cfg["api"])
	if explicit != "" && !addrLoop(explicit) {
		return "", "api_public"
	}
	if api != nil {
		ok := false
		for _, n := range arr(api["services"]) {
			if n == "HandlerService" {
				ok = true
			}
		}
		if !ok {
			return "", "api_unavailable"
		}
	}
	discovered := []string{}
	if a := str(api["listen"]); a != "" {
		discovered = append(discovered, a)
	}
	tag := str(api["tag"])
	if tag != "" {
		tags := map[string]bool{}
		for _, r := range arr(asMap(cfg["routing"])["rules"]) {
			m := asMap(r)
			if str(m["outboundTag"]) == tag {
				for _, t := range arr(m["inboundTag"]) {
					tags[str(t)] = true
				}
			}
		}
		for _, i := range arr(cfg["inbounds"]) {
			in := asMap(i)
			if !tags[str(in["tag"])] {
				continue
			}
			switch str(in["protocol"]) {
			case "dokodemo-door", "tunnel":
			default:
				continue
			}
			h := str(in["listen"])
			p := num(in["port"])
			if p > 0 {
				discovered = append(discovered, net.JoinHostPort(h, strconv.Itoa(p)))
			}
		}
	}
	for _, a := range discovered {
		if !addrLoop(a) {
			return "", "api_public"
		}
	}
	if explicit != "" {
		if len(discovered) > 0 {
			match := false
			for _, a := range discovered {
				if a == explicit {
					match = true
				}
			}
			if !match {
				return "", "api_unavailable"
			}
		}
		return explicit, ""
	}
	if len(discovered) != 1 {
		return "", "api_unavailable"
	}
	return discovered[0], ""
}
func procIP(s string) net.IP {
	data, e := hex.DecodeString(s)
	if e != nil || len(data) != 4 && len(data) != 16 {
		return nil
	}
	for i := 0; i < len(data); i += 4 {
		data[i], data[i+3] = data[i+3], data[i]
		data[i+1], data[i+2] = data[i+2], data[i+1]
	}
	return net.IP(data)
}

// Verifies the listening socket belongs to the selected Xray PID, and not a wildcard.
// Merely dialing 127.0.0.1 would also reach a publicly bound control API.
func socketProof(pid int, addr string) string {
	if pid <= 1 || !addrLoop(addr) {
		return "api_unavailable"
	}
	pr := fmt.Sprintf("/proc/%d", pid)
	fds, e := os.ReadDir(pr + "/fd")
	if e != nil {
		return "api_unavailable"
	}
	owned := map[string]bool{}
	for _, fd := range fds {
		ln, _ := os.Readlink(pr + "/fd/" + fd.Name())
		if strings.HasPrefix(ln, "socket:[") {
			owned[strings.TrimSuffix(strings.TrimPrefix(ln, "socket:["), "]")] = true
		}
	}
	return listenerProof(pr+"/net", addr, owned)
}
func listenerProof(netdir, addr string, owned map[string]bool) string {
	if !addrLoop(addr) {
		return "api_public"
	}
	host, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	ok := false
	for _, proto := range []string{"tcp", "tcp6"} {
		raw, _ := os.ReadFile(filepath.Join(netdir, proto))
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" {
				continue
			}
			a, b, _ := strings.Cut(fields[1], ":")
			n, e := strconv.ParseInt(b, 16, 32)
			if e != nil || int(n) != port {
				continue
			}
			ip := procIP(a)
			if ip == nil || !ip.IsLoopback() {
				return "api_public"
			}
			if (owned == nil || owned[fields[9]]) && ip.Equal(net.ParseIP(host)) {
				ok = true
			}
		}
	}
	if !ok {
		return "api_unavailable"
	}
	return ""
}
func canManageUsers(ctx context.Context, b string) bool {
	for _, action := range []string{"inbounduser", "adu", "rmu"} {
		out, e := commandOutput(ctx, b, []string{"help", "api", action}, nil, 16384, nil)
		if e != nil || !strings.Contains(strings.ToLower(string(out)), " api "+action+" ") {
			return false
		}
	}
	return true
}
func inspectService(ctx context.Context, s serviceInfo, o setupOpts) (descriptor, localSetup) {
	d := initialDesc()
	d.ServiceOK = true
	local := localSetup{Binary: s.Binary}
	d.XrayVersion = xrayVersion(ctx, s.Binary)
	if d.XrayVersion == "" || !canManageUsers(ctx, s.Binary) {
		d.Issue = "unsupported_version"
		return d, local
	}
	raw := dumpSource(ctx, s, o)
	api, issue := configAPI(raw, o.API)
	if issue != "" && len(raw) == 0 && o.API == "" {
		d.Issue = "config_unknown"
		return d, local
	}
	if issue != "" {
		d.Issue = issue
		return d, local
	}
	local.API = api
	if issue = socketProof(s.PID, api); issue != "" {
		d.Issue = issue
		return d, local
	}
	x := xray{s.Binary, api, ""}
	disk, okDisk := collectCandidates(raw, false)
	output, e := x.call(ctx, "lsi", nil)
	live, okLive := collectCandidates(output, true)
	if e == nil && okLive {
		d.Candidates = live
		for i := range d.Candidates {
			c := &d.Candidates[i]
			for _, dc := range disk {
				if dc.Tag == c.Tag && dc.Transport == c.Transport && dc.PublicKey == c.PublicKey && c.Transport == "reality" && linkedShortIDs(c.ShortIDs, dc.ShortIDs) {
					c.ShortIDs = dc.ShortIDs
				}
			}
		}
	} else if okDisk {
		d.Candidates = disk
	} else {
		d.Issue = "config_unknown"
		return d, local
	}
	if len(d.Candidates) == 0 {
		d.Issue = "no_inbound"
		return d, local
	}
	for i := range d.Candidates {
		c := &d.Candidates[i]
		x.inbound = c.Tag
		flows, e := x.probeFlows(ctx)
		if e == nil {
			c.APIOK = true
			d.APIOK = true
			if c.Transport == "reality" {
				c.Flows = flows
			}
		}
	}
	if !d.APIOK {
		d.Issue = "api_unavailable"
	}
	d.CheckedAt = time.Now().UnixMilli()
	d.NginxVersion = nginxVersion(ctx)
	if len(raw) > 0 && d.APIOK {
		ok := statsPolicy(raw)
		d.StatsOK = &ok
		d.StatsCheckedAt = time.Now().UnixMilli()
		if !ok {
			d.StatsIssue = "stats_policy_missing"
		} else {
			if _, _, e := x.stats(ctx); e != nil {
				ok = false
				d.StatsIssue = "stats_unavailable"
			}
		}
	}
	addStandardEvidence(ctx, &d, raw)
	return d, local
}
func discover(ctx context.Context, o setupOpts) (descriptor, localSetup) {
	s, issue := serviceByProc(ctx, o)
	if issue != "" {
		d := initialDesc()
		d.Issue = issue
		return d, localSetup{}
	}
	return inspectService(ctx, s, o)
}
