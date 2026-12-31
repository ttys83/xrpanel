package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Only replaces the credential of an already-enrolled VPS. The origin, node ID,
// inbound and cached assignments must remain compatible. Never use a key on a
// different host: rotating the HTTP key does not revoke cached Xray users there.
func replaceBoundKey(ctx context.Context, file, panel, key string) error {
	if !keyPattern.MatchString(key) {
		return errors.New("invalid new key format")
	}
	v, e := readEnv(file)
	if e != nil {
		return e
	}
	origin, e := panelOrigin(panel)
	if e != nil {
		return e
	}
	saved, e := panelOrigin(envVal(v, "XRPANEL_PANEL", "AIRONET_PANEL"))
	if e != nil || saved != origin {
		return errors.New("configured panel origin differs")
	}
	id, tag := envVal(v, "XRPANEL_NODE_ID", "AIRONET_NODE_ID"), v["XRAY_INBOUND"]
	var next state
	if e = apiJSON(ctx, origin, "/api/v1/agent/state", key, nil, &next); e != nil {
		return e
	}
	a := agent{nodeID: id, xray: xray{inbound: tag}}
	dir := envVal(v, "XRPANEL_STATE_DIR", "AIRONET_STATE_DIR")
	if dir == "" {
		dir = "/var/lib/xrpanel"
	}
	if !filepath.IsAbs(dir) {
		return errors.New("invalid saved state directory")
	}
	b, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e == nil {
		var old state
		if len(b) > maxStateBytes || json.Unmarshal(b, &old) != nil || a.validate(old) != nil {
			return errors.New("invalid cached state; leave env unchanged")
		}
		a.desired = &old
	} else if !os.IsNotExist(e) {
		return errors.New("cached state unreadable; leave env unchanged")
	}
	if e = a.validate(next); e != nil {
		return errors.New("new key does not authorize the same node, inbound and compatible assignments")
	}
	v["XRPANEL_AGENT_KEY"] = key
	if _, legacy := v["AIRONET_AGENT_KEY"]; legacy {
		v["AIRONET_AGENT_KEY"] = key
	}
	ks := make([]string, 0, len(v))
	for k := range v {
		if !envKey.MatchString(k) {
			return errors.New("invalid saved environment")
		}
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var out strings.Builder
	for _, k := range ks {
		fmt.Fprintf(&out, "%s=%s\n", k, strconv.Quote(v[k]))
	}
	return writePrivate(file, []byte(out.String()), true)
}
