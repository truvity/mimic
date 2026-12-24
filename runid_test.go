package mimic_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

// "<username>+<run id>" is a user of its own: its own `sub` and e-mail, with the configured identity's name and groups.
func TestAPerRunIdentityIsItsOwnUser(t *testing.T) {
	m := mimictest.Start(t, nil)
	r := newRP(t, m, "entra", "example-a")
	b := m.HandOff("ci-job", []string{actA})
	base, one, two := r.signIn(b, "alice"), r.signIn(b, "alice+run-1"), r.signIn(b, "alice+run-2")
	for _, k := range []string{"sub", "oid", "email"} {
		if base[k] == one[k] || one[k] == two[k] || base[k] == two[k] {
			t.Errorf("%s is shared: %v %v %v", k, base[k], one[k], two[k])
		}
	}
	if one["name"] != base["name"] || !equal(one["groups"], []string{"staff", "admins"}) {
		t.Errorf("another name or other groups: %v %v", one["name"], one["groups"])
	}
	if again := r.signIn(m.HandOff("ci-job", []string{actA}), "alice+run-1"); again["sub"] != one["sub"] || again["email"] != one["email"] {
		t.Errorf("the same run is another user: %v %v", again["sub"], again["email"])
	}
	if other := r.signIn(m.HandOff("ci-job-2", []string{actA}), "alice+run-1"); other["sub"] == one["sub"] || other["email"] == one["email"] {
		t.Errorf("two callers share a run's user")
	}
	if c := r.signIn(b, "alice+"+strings.Repeat("9", 32)); c["name"] != "Alice Example" {
		t.Errorf("32 characters: %v", c["name"])
	}
}

// The rights are the base identity's: the tenant's group, and nothing for a name that is not an identity or a run id
// outside the limited form.
func TestAPerRunIdentityIsRefusedAsItsBaseIs(t *testing.T) {
	m := mimictest.Start(t, nil)
	r := newRP(t, m, "entra", "example-a")
	ask := func(groups []string, hint string) url.Values {
		return r.authorize(m.HandOff("ci-job", groups), func(q url.Values) { q.Set("login_hint", hint) })
	}
	for _, groups := range [][]string{nil, {actB}} {
		if q := ask(groups, "alice+run-1"); q.Get("error") != "access_denied" || q.Get("code") != "" {
			t.Errorf("groups %v: %v", groups, q)
		}
	}
	for _, hint := range []string{
		"carol+run-1", "+run-1", "alice+", "alice+Run", "alice+a+b", "alice+a.b", "alice+a_b", "alice+a b", "alice+é",
		"alice+" + strings.Repeat("9", 33),
	} {
		if q := ask([]string{actA}, hint); q.Get("error") != "access_denied" || q.Get("code") != "" {
			t.Errorf("%q was not refused: %v", hint, q)
		}
	}
}

// A run's user has a mailbox of its own under its name.
func TestAPerRunIdentityHasItsMailbox(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	b := m.HandOff("ci-job", []string{actA})
	addr, _ := newRP(t, m, "entra", "example-a").signIn(b, "alice+run-1")["email"].(string)
	id := f.add("no-reply@example-a.test", []string{addr}, nil, "Verify email", "x", "")
	l := list(t, b, issuer, "alice+run-1")
	if l.Mailbox != addr || len(l.Messages) != 1 || l.Messages[0].ID != id {
		t.Fatalf("the run's mailbox is %+v, want %s", l, addr)
	}
	if other := list(t, b, issuer, "alice"); len(other.Messages) != 0 {
		t.Fatalf("the base identity sees the run's mail: %+v", other)
	}
	if status, body, _ := call(t, b, http.MethodGet, issuer+"/mail/alice+run-1"); status != http.StatusOK {
		t.Fatalf("the run's mail page answered %d: %s", status, body)
	}
}
