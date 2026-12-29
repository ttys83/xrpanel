package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const defaultEnv = "/etc/xrpanel/agent.env"

type attempt struct {
	Panel, Invite, Secret, Key, ID string
	Opts                           setupOpts
}

func token() (string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func tokenHash(s string) string {
	b := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func newAttempt(panel, invite string) (attempt, error) {
	if !keyPattern.MatchString(invite) {
		return attempt{}, errors.New("invalid invitation format (expected 43 characters)")
	}
	k, e := token()
	if e != nil {
		return attempt{}, e
	}
	s, e := token()
	return attempt{Panel: panel, Invite: invite, Secret: s, Key: k}, e
}
func secureDir(d string) error {
	if !filepath.IsAbs(d) {
		return errors.New("expected absolute setup directory")
	}
	if e := os.MkdirAll(d, 0700); e != nil {
		return errors.New("could not create private setup directory")
	}
	st, e := os.Lstat(d)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errors.New("setup directory must be owned by this user with mode 0700")
	}
	ss, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(ss.Uid) != os.Geteuid() {
		return errors.New("unsafe setup directory owner")
	}
	return nil
}
func privateRead(name string, limit int64, allowCaller bool) ([]byte, error) {
	f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return nil, errors.New("private file must be regular and mode 0600")
	}
	ss, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("unverified file owner")
	}
	if int(ss.Uid) != os.Geteuid() {
		u, e := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
		if !allowCaller || os.Geteuid() != 0 || e != nil || uint32(u) != ss.Uid {
			return nil, errors.New("untrusted private file owner")
		}
	}
	v, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(v)) > limit {
		return nil, errors.New("invalid private file size")
	}
	return v, nil
}
func readPrivateJSON(name string, dest any) error {
	v, e := privateRead(name, 16384, false)
	if e != nil {
		return e
	}
	if json.Unmarshal(v, dest) != nil {
		return errors.New("damaged enrollment journal; keep it and check the existing node before resetting")
	}
	return nil
}
func writePrivate(name string, b []byte, replace bool) error {
	dir := filepath.Dir(name)
	if e := secureDir(dir); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".xrpanel-write-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if replace {
		e = os.Rename(f.Name(), name)
	} else {
		e = os.Link(f.Name(), name)
	}
	if e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func savePrivate(name string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writePrivate(name, b, true)
}
func removeJournal(path string) error {
	if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func setupLock(d string) (*os.File, error) {
	if e := secureDir(d); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(d, "enroll.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("another installation is running or the setup lock is unsafe")
	}
	return f, nil
}
func tokenLine(r io.Reader) (string, error) {
	s, e := bufio.NewReader(io.LimitReader(r, 128)).ReadString('\n')
	if e != nil && e != io.EOF {
		return "", errors.New("cannot read invitation")
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
	if !keyPattern.MatchString(s) {
		return "", errors.New("invalid invitation format (expected 43 characters)")
	}
	return s, nil
}
func readCode(ctx context.Context, o setupOpts) (string, error) {
	if o.CodeFile != "" && o.CodeStdin {
		return "", errors.New("choose only one invitation input")
	}
	if o.CodeFile != "" {
		v, e := privateRead(o.CodeFile, 128, true)
		if e != nil {
			return "", e
		}
		return tokenLine(strings.NewReader(string(v)))
	}
	if o.CodeStdin {
		return tokenLine(os.Stdin)
	}
	return ttyCode(ctx)
}
func readEnv(path string) (map[string]string, error) {
	raw, e := privateRead(path, 65536, false)
	if e != nil {
		return nil, e
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("invalid agent.env: expected KEY=value")
		}
		if _, exists := m[k]; exists {
			return nil, errors.New("invalid duplicate setting in agent.env")
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "\"") {
			s, e := strconv.Unquote(v)
			if e != nil {
				return nil, errors.New("invalid quoted setting")
			}
			v = s
		} else if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1]
		}
		m[k] = v
	}
	return m, nil
}
func installEnv(path string, a attempt, r enrollReply, d descriptor, l localSetup) error {
	if _, e := panelOrigin(a.Panel); e != nil {
		return e
	}
	if !uuidPattern.MatchString(r.NodeID) || !keyPattern.MatchString(a.Key) || !safeTag(r.Inbound) || !d.ServiceOK || !d.APIOK || !filepath.IsAbs(l.Binary) || !clean(l.Binary, 4096) || !addrLoop(l.API) {
		return errors.New("approval does not match local setup")
	}
	verified := false
	for _, c := range d.Candidates {
		if c.Tag != r.Inbound || !c.APIOK {
			continue
		}
		if r.Flow != "" && r.Flow != "xtls-rprx-vision" || c.Transport == "xhttp" && r.Flow != "" {
			continue
		}
		if len(c.Flows) == 0 {
			verified = true
		}
		for _, v := range c.Flows {
			if r.Flow == v {
				verified = true
			}
		}
	}
	if !verified {
		return errors.New("approved inbound or flow was not verified locally; check the current Xray service")
	}
	var buf strings.Builder
	for _, kv := range [][2]string{{"XRPANEL_PANEL", a.Panel}, {"XRPANEL_NODE_ID", r.NodeID}, {"XRPANEL_AGENT_KEY", a.Key}, {"XRAY_BIN", l.Binary}, {"XRAY_API", l.API}, {"XRAY_INBOUND", r.Inbound}, {"XRPANEL_STATE_DIR", "/var/lib/xrpanel"}} {
		fmt.Fprintf(&buf, "%s=%s\n", kv[0], strconv.Quote(kv[1]))
	}
	return writePrivate(path, []byte(buf.String()), false)
}
