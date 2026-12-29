package main

import "testing"

func TestIndependentAgentReleaseMetadata(t *testing.T) {
	r := embeddedAgentRelease()
	if r.Version != version {
		t.Fatal("embedded version differs")
	}
	if _, err := parseAgentRelease([]byte(`{"version":"9.2.3","tag":"agent-v9.2.3"}`)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"version":"9.2.3","tag":"v9.2.3"}`,
		`{"version":"1.2.1","tag":"agent-v1.2.1"}`,
		`{"version":"1.2.0","tag":"agent-v1.2.0"}`,
		`{"Version":"9.2.3","Tag":"agent-v9.2.3"}`,
		`{"version":"9.2.3","tag":"agent-v1.2.1"}`,
		`{"version":"01.2.3","tag":"agent-v01.2.3"}`,
		`{"version":"9.2.3\n","tag":"agent-v9.2.3\n"}`,
		`{"version":"9.2.3","tag":"agent-v9.2.3/../../other"}`,
		`{"version":"9.2.3","tag":"agent-v9.2.3","url":"not allowed"}`,
		`{"version":"9.2.3","tag":"agent-v9.2.3"} {}`,
	} {
		if _, err := parseAgentRelease([]byte(invalid)); err == nil {
			t.Fatalf("accepted invalid agent metadata: %s", invalid)
		}
	}
}
