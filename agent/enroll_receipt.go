package main

// systemd health proof for the installer. Only the running service can observe both
// its real sandbox/permissions and acknowledgement of its authenticated report.
import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

var invocationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var receiptMissing = errors.New("для текущего запуска службы ещё нет свежей успешной проверки Xray и обмена с панелью")

type receiptData struct {
	Invocation string `json:"invocation"`
	Version    string `json:"version"`
	At         int64  `json:"at"`
	APIOK      bool   `json:"api_ok"`
}
type serviceProbeReceipt struct {
	invocation, path string
	written          time.Time
}

func (r *serviceProbeReceipt) observe(ackAndHealthy bool, now time.Time) error {
	if !invocationPattern.MatchString(r.invocation) {
		return nil
	}
	if !ackAndHealthy {
		if r.written.IsZero() {
			return nil
		}
		if e := os.Remove(r.path); e != nil && !os.IsNotExist(e) {
			return e
		}
		r.written = time.Time{}
		return nil
	}
	if !r.written.IsZero() && now.Sub(r.written) >= 0 && now.Sub(r.written) < 30*time.Second {
		return nil
	}
	if e := storeJSON(r.path, receiptData{r.invocation, version, now.UnixMilli(), true}); e != nil {
		return e
	}
	r.written = now
	return nil
}
func verifyReceipt(path, invocation string, now time.Time) error {
	if !invocationPattern.MatchString(invocation) {
		return errors.New("invalid systemd InvocationID")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return receiptMissing
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 1024 {
		return receiptMissing
	}
	b, e := io.ReadAll(io.LimitReader(f, 1025))
	if e != nil || len(b) > 1024 {
		return receiptMissing
	}
	var data receiptData
	if json.Unmarshal(b, &data) != nil || data.Invocation != invocation || data.Version != version || !data.APIOK {
		return receiptMissing
	}
	age := now.Sub(time.UnixMilli(data.At))
	if age < -5*time.Second || age > 90*time.Second {
		return receiptMissing
	}
	return nil
}
func installedReceipt(envFile, invocation string) error {
	m, e := readEnv(envFile)
	if e != nil {
		return e
	}
	dir := envVal(m, "XRPANEL_STATE_DIR", "AIRONET_STATE_DIR")
	if dir == "" {
		dir = "/var/lib/xrpanel"
	}
	if !filepath.IsAbs(dir) {
		return errors.New("invalid StateDirectory path")
	}
	return verifyReceipt(filepath.Join(dir, "service-receipt.json"), invocation, time.Now())
}
