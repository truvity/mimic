package mimic

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// policyTable is the table that the extension's policy (extension/policy.js) passes too.
type policyTable struct {
	Hosts []struct {
		Host string `json:"host"`
		OK   bool   `json:"ok"`
	} `json:"hosts"`
	PageEntries []PasskeyHost `json:"page_entries"`
	Pages       []struct {
		Name string `json:"name"`
		Page string `json:"page"`
		OK   bool   `json:"ok"`
	} `json:"pages"`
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

// The table is the extension's too, which knows no tenants: each entry here binds one known tenant, so that the shape
// of its pages alone decides. TestAHostBindsItsTenants in passkey_test.go holds the tenants.
func TestAnEntryNamesItsPagesOneWayAndNoPathsNeverMeansTheWholeHost(t *testing.T) {
	for _, c := range readPolicyTable(t).Entries {
		c.Entry.Tenants = []string{"google/example"}
		errs := (&Passkeys{Hosts: []PasskeyHost{c.Entry}}).check(map[string]bool{"/google/example": true})
		if (len(errs) == 0) != c.OK {
			t.Errorf("entry %+v: errors %v, want accepted=%v", c.Entry, errs, c.OK)
		}
	}
}

// The page guard is a filter, not a boundary (pathRefused says so); this table holds the bypasses of the review of the PR.
func TestThePageGuardRefusesEncodedDotsSlashesParametersAndPorts(t *testing.T) {
	tab := readPolicyTable(t)
	pk := &passkeys{cfg: &Passkeys{Hosts: tab.PageEntries}}
	for _, c := range tab.Pages {
		u, err := url.Parse(c.Page)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		_, err = pk.allowed(u.Scheme+"://"+u.Host, c.Page)
		if (err == nil) != c.OK {
			t.Errorf("%s: %s: error %v, want allowed=%v", c.Name, c.Page, err, c.OK)
		}
	}
}

// The extension's policy and worker are JavaScript, tested with Node (the policy against the same table). Where Node is not installed the test
// says so and skips; CI's runner has it.
func TestTheExtensionsOwnTestsPass(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the extension's policy tests did not run")
	}
	files, err := filepath.Glob("extension/*.test.js")
	if err != nil || len(files) == 0 {
		t.Fatalf("the extension's tests: %v %v", files, err)
	}
	if out, err := exec.Command(node, append([]string{"--test"}, files...)...).CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
		t.Fatalf("node --test: %v\n%s", err, out)
	}
}
