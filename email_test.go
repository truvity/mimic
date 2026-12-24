package mimic_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

var tagRE = regexp.MustCompile(`\+[0-9a-f]{12}@`)

// untagged is an identity's address without the caller's tag, for a test that is not about the tag.
func untagged(v any) any {
	s, _ := v.(string)
	return tagRE.ReplaceAllString(s, "@")
}

// own is the address of an identity's mailbox for one subject.
func own(t *testing.T, m *mimictest.Mimic, issuer, group, sub, identity string) string {
	t.Helper()
	return list(t, m.HandOff(sub, []string{group}), issuer, identity).Mailbox
}

// emailOf is the e-mail claim of a sign-in as identity by a new session of sub.
func emailOf(t *testing.T, m *mimictest.Mimic, profile, tenant, group, sub, identity string) string {
	t.Helper()
	c := newRP(t, m, profile, tenant).signIn(m.HandOff(sub, []string{group}), identity)
	e, _ := c["email"].(string)
	if profile == mimic.ProfileEntra && c["preferred_username"] != e {
		t.Fatalf("preferred_username %v, email %v", c["preferred_username"], e)
	}
	return e
}

// Two subjects that use one identity send two addresses, as they send two `sub` values: a relying party holds an e-mail
// address once. The address is the same on every run of one subject, and does not say who the subject is.
func TestEachCallerHasItsOwnEmail(t *testing.T) {
	m := mimictest.Start(t, nil)
	const sub = "person-jane@corp.example"
	mine := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, sub, "alice")
	if !regexp.MustCompile(`^alice\+[0-9a-f]{12}@example-a\.test$`).MatchString(mine) {
		t.Fatalf("the address is %q", mine)
	}
	if strings.Contains(mine, "jane") {
		t.Fatalf("the address names the caller: %q", mine)
	}
	if again := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, sub, "alice"); again != mine {
		t.Fatalf("another session of the same subject: %q, then %q", mine, again)
	}
	other := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, "ci-job-2", "alice")
	if other == mine {
		t.Fatalf("two subjects share %q", mine)
	}
	// The configured local part still starts the address.
	bob := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, sub, "bob")
	if !strings.HasPrefix(bob, "bob.builder+") {
		t.Fatalf("bob's address is %q", bob)
	}
	tag := func(e string) string { return e[strings.Index(e, "+")+1 : strings.Index(e, "@")] }
	b := emailOf(t, m, mimic.ProfileGoogle, "example-b", actB, sub, "alice")
	if tag(mine) == tag(bob) || tag(mine) == tag(b) {
		t.Fatalf("one tag for two identities or two tenants: %q %q %q", mine, bob, b)
	}
}

// The mailbox of an identity is the mailbox of the address that this session's sign-in sends; another caller's mail is
// not in it. Every address, the plain one too, stays readable in the catch-all.
func TestTheIdentityMailboxIsTheCallersOwn(t *testing.T) {
	m, f := startMail(t)
	issuer := m.Issuer(mimic.ProfileEntra, "example-a")
	mine := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, "ci-job-1", "alice")
	theirs := emailOf(t, m, mimic.ProfileEntra, "example-a", actA, "ci-job-2", "alice")
	id := f.add("no-reply@example-a.test", []string{mine}, nil, "mine", "a", "")
	f.add("no-reply@example-a.test", []string{theirs}, nil, "theirs", "b", "")
	f.add("no-reply@example-a.test", []string{"alice@example-a.test"}, nil, "plain", "c", "")

	b := m.HandOff("ci-job-1", []string{actA})
	l := list(t, b, issuer, "alice")
	if l.Mailbox != mine || len(l.Messages) != 1 || l.Messages[0].ID != id {
		t.Fatalf("the mailbox is %+v, want %s with its one message", l, mine)
	}
	_, page, _ := call(t, b, http.MethodGet, issuer+"/mail")
	// html/template writes "+" as &#43; in text.
	if !strings.Contains(string(page), strings.Replace(mine, "+", "&#43;", 1)) {
		t.Fatalf("the mailboxes page does not show %s:\n%s", mine, page)
	}
	if status, body, _ := call(t, b, http.MethodGet, issuer+"/addresses/alice@example-a.test/messages"); status != http.StatusOK ||
		!strings.Contains(string(body), "plain") {
		t.Fatalf("the plain address answered %d: %s", status, body)
	}
}

// An identity whose address would not fit a mailbox's local part with its tag is refused by the config check.
func TestAnEmailTooLongForItsTagIsRefused(t *testing.T) {
	c := mimictest.Config(t, "http://127.0.0.1:9", "http://127.0.0.1:9")
	c.Tenants[0].Identities[0].Email = strings.Repeat("a", 51)
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	c.Tenants[0].Identities[0].Email = strings.Repeat("a", 52)
	if err := c.Check(); err == nil || !strings.Contains(err.Error(), "identities[0].email") {
		t.Fatalf("52 characters: %v", err)
	}
}
