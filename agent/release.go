package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// release.json is also compiled into the Worker and read by the signing
// script. Do not supply a separate version with linker flags.
type agentRelease struct {
	Version string `json:"version"`
	Tag     string `json:"tag"`
}

//go:embed release.json
var releaseJSON []byte

var agentSemver = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func parseAgentRelease(data []byte) (agentRelease, error) {
	var r agentRelease
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return r, err
	}
	if len(fields) != 2 || fields["version"] == nil || fields["tag"] == nil ||
		json.Unmarshal(fields["version"], &r.Version) != nil ||
		json.Unmarshal(fields["tag"], &r.Tag) != nil {
		return r, errors.New("expected exact agent version and tag fields")
	}
	if !agentSemver.MatchString(r.Version) {
		return r, errors.New("invalid agent version")
	}
	parts := strings.Split(r.Version, ".")
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	patch, _ := strconv.Atoi(parts[2])
	legacy := r.Tag == "v1.2.1" && r.Tag == "v"+r.Version
	newer := major > 1 || major == 1 && (minor > 2 || minor == 2 && patch > 1)
	if !legacy && (!newer || r.Tag != "agent-v"+r.Version) {
		return r, errors.New("invalid agent release tag")
	}
	return r, nil
}

func embeddedAgentRelease() agentRelease {
	r, err := parseAgentRelease(releaseJSON)
	if err != nil {
		panic("Invalid agent/release.json: " + err.Error())
	}
	return r
}

var version = embeddedAgentRelease().Version
