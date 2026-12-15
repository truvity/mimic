package mimic

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// policyTable is the table that the extension's policy (extension/policy.js) passes too.
type policyTable struct {
	Hosts []struct {
		Host string `json:"host"`
		OK   bool   `json:"ok"`
	} `json:"hosts"`
	Entries []struct {
		Entry PasskeyHost `json:"entry"`
		OK    bool        `json:"ok"`
	} `json:"entries"`
}

func readPolicyTable(t *testing.T) policyTable {
	t.Helper()
	b, err := os.ReadFile("testdata/passkey-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var tab policyTable
	if err := json.Unmarshal(b, &tab); err != nil {
		t.Fatal(err)
	}
	return tab
}

func TestThePasskeyHostSuffixListTakesTheTableAndNoOtherHost(t *testing.T) {
	for _, c := range readPolicyTable(t).Hosts {
		if err := checkPasskeyHost(c.Host); (err == nil) != c.OK {
			t.Errorf("host %q: error %v, want accepted=%v", c.Host, err, c.OK)
		}
	}
}

func TestAnEntryNamesItsPagesOneWayAndNoPathsNeverMeansTheWholeHost(t *testing.T) {
	for _, c := range readPolicyTable(t).Entries {
		errs := (&Passkeys{Hosts: []PasskeyHost{c.Entry}}).check()
		if (len(errs) == 0) != c.OK {
			t.Errorf("entry %+v: errors %v, want accepted=%v", c.Entry, errs, c.OK)
		}
	}
}

// The extension's policy is JavaScript, tested with Node against the same table. Where Node is not installed the test
// says so and skips; CI's runner has it.
func TestTheExtensionPolicyPassesTheSameTable(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the extension's policy tests did not run")
	}
	if out, err := exec.Command(node, "--test", "extension/policy.test.js").CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
		t.Fatalf("node --test: %v\n%s", err, out)
	}
}
