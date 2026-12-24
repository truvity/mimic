package mimic_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

const (
	tenantPathA = "/entra/example-a"
	tenantPathB = "/google/example-b"
)

// handOffBody posts a hand-off with a body to mimic in a new browser, and returns the browser, the status and the answer.
func handOffBody(t *testing.T, m *mimictest.Mimic, groups []string, contentType, body string) (*http.Client, int, string) {
	t.Helper()
	b := m.Browser()
	req, _ := http.NewRequest(http.MethodPost, m.URL+"/session", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+m.Sluis.Token("ci-job", groups, mimictest.SluisClientID, "at+jwt", nil))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	return b, res.StatusCode, string(out)
}

func chose(tenant, identity string) string {
	return `{"tenant":"` + tenant + `","identity":"` + identity + `"}`
}

// The identity that a session chose stands for a missing login_hint in its tenant, and nowhere else.
func TestTheSessionsChoiceStandsForAMissingHint(t *testing.T) {
	m := mimictest.Start(t, nil)
	a, other := newRP(t, m, "entra", "example-a"), newRP(t, m, "google", "example-b")
	b, status, body := handOffBody(t, m, []string{actA, actB}, "application/json", chose(tenantPathA, "bob"))
	if status != http.StatusNoContent {
		t.Fatalf("the hand-off answered %d: %s", status, body)
	}
	if c := a.signIn(b, ""); c["name"] != "Bob Example" {
		t.Fatalf("with no hint: %v", c["name"])
	}
	// A silent request takes it too, as it takes a hint.
	if q := a.authorize(b, func(q url.Values) { q.Set("prompt", "none") }); q.Get("code") == "" {
		t.Fatalf("silent: %v", q)
	}
	// A hint is what the relying party asks for, and wins.
	if c := a.signIn(b, "alice"); c["name"] != "Alice Example" {
		t.Fatalf("with a hint: %v", c["name"])
	}
	if q := a.authorize(b, func(q url.Values) { q.Set("login_hint", "carol") }); q.Get("error") != "access_denied" {
		t.Fatalf("an unknown hint was not refused: %v", q)
	}
	// Another tenant has no choice: the chooser, as before.
	res, err := b.Get(other.issuer + "/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {other.client}, "redirect_uri": {mimictest.Callback}, "scope": {"openid"},
		"code_challenge": {challenge(other.verifier)}, "code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	page, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(page), "Choose an identity") {
		t.Fatalf("another tenant answered %d: %s", res.StatusCode, page)
	}
}

// A choice is refused at the door unless the session could ask for the identity by hint, and a refusal starts no
// session: there is no chooser to fall to.
func TestAChoiceThatAHintCouldNotAskForIsRefused(t *testing.T) {
	m := mimictest.Start(t, func(c *mimic.Config) {
		withPasskeys(c)
		c.Tenants[0].KeychainGroups = []string{ciGroup}
	})
	for name, c := range map[string]struct {
		groups      []string
		contentType string
		body        string
		status      int
	}{
		"no group":                    {nil, "application/json", chose(tenantPathA, "alice"), http.StatusForbidden},
		"another tenant's group":      {[]string{actB}, "application/json", chose(tenantPathA, "alice"), http.StatusForbidden},
		"no group, unknown identity":  {nil, "application/json", chose(tenantPathA, "carol"), http.StatusForbidden},
		"an unknown identity":         {[]string{actA}, "application/json", chose(tenantPathA, "carol"), http.StatusNotFound},
		"an unknown tenant":           {[]string{actA}, "application/json", chose("/entra/nobody", "alice"), http.StatusNotFound},
		"a tenant's name, not a path": {[]string{actA}, "application/json", chose("example-a", "alice"), http.StatusNotFound},
		"a tenant alone":              {[]string{actA}, "application/json", `{"tenant":"` + tenantPathA + `"}`, http.StatusBadRequest},
		"an identity alone":           {[]string{actA}, "application/json", `{"identity":"alice"}`, http.StatusBadRequest},
		"an unknown key":              {[]string{actA}, "application/json", `{"tenant":"/entra/example-a","identity":"alice","groups":[]}`, http.StatusBadRequest},
		"two documents":               {[]string{actA}, "application/json", chose(tenantPathA, "alice") + "{}", http.StatusBadRequest},
		"not JSON":                    {[]string{actA}, "application/json", "tenant=x", http.StatusBadRequest},
		"a form":                      {[]string{actA}, "application/x-www-form-urlencoded", "tenant=x", http.StatusUnsupportedMediaType},
		"too large":                   {[]string{actA}, "application/json", chose(tenantPathA, strings.Repeat("a", 5000)), http.StatusBadRequest},
	} {
		b, status, body := handOffBody(t, m, c.groups, c.contentType, c.body)
		u, _ := url.Parse(m.URL)
		if status != c.status || len(b.Jar.Cookies(u)) != 0 {
			t.Errorf("%s: answered %d with %d cookies, want %d and none: %s", name, status, len(b.Jar.Cookies(u)), c.status, body)
		}
	}
	// No body is the hand-off as before, for a caller with no group too.
	if _, status, body := handOffBody(t, m, nil, "", ""); status != http.StatusNoContent {
		t.Fatalf("no body answered %d: %s", status, body)
	}
}
