package mimic_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

const missingSecret = "env:MIMIC_TEST_NOT_SET_ANYWHERE" //nolint:gosec // the name of a variable that is not set, no credential

// One tenant with a secret that cannot be read is not ready, and says so; the other tenant signs in as before.
func TestATenantWithAMissingSecretDoesNotStopTheOthers(t *testing.T) {
	var logs bytes.Buffer
	m := mimictest.StartWith(t, func(c *mimic.Config) { c.Tenants[1].Clients[0].Secret = missingSecret },
		mimic.Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})

	if c := newRP(t, m, "entra", "example-a").signIn(m.HandOff("ci-job", []string{actA}), "alice"); c["name"] != "Alice Example" {
		t.Fatalf("the ready tenant: %v", c["name"])
	}

	b := m.HandOff("ci-job", []string{actA, actB})
	issuer := m.Issuer(mimic.ProfileGoogle, "example-b")
	for method, path := range map[string]string{
		http.MethodGet:    "/.well-known/openid-configuration",
		http.MethodPost:   "/token",
		http.MethodDelete: "/mailboxes/alice/messages",
		http.MethodPut:    "/authorize",
	} {
		status, body, _ := call(t, b, method, issuer+path)
		if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "not ready") || strings.Contains(string(body), "MIMIC_TEST") {
			t.Fatalf("%s %s answered %d: %s", method, path, status, body)
		}
	}
	status, body, _ := call(t, b, http.MethodGet, m.URL+"/healthz")
	if status != http.StatusOK || string(body) != "ok\nnot ready: /google/example-b\n" {
		t.Fatalf("healthz answered %d: %q", status, body)
	}
	for _, want := range []string{"level=ERROR", "a tenant is not ready", "tenant=/google/example-b", "MIMIC_TEST_NOT_SET_ANYWHERE"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("the log does not hold %q:\n%s", want, logs.String())
		}
	}
	if err := m.Mimic.NotReady(); err == nil || !strings.Contains(err.Error(), "/google/example-b") {
		t.Fatalf("NotReady: %v", err)
	}
}

func TestEveryTenantReady(t *testing.T) {
	m := mimictest.Start(t, nil)
	if err := m.Mimic.NotReady(); err != nil {
		t.Fatal(err)
	}
	if status, body, _ := call(t, m.Browser(), http.MethodGet, m.URL+"/healthz"); status != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("healthz answered %d: %q", status, body)
	}
}

// With no tenant ready there is nothing to serve: mimic does not start.
func TestNoTenantReadyStopsTheStart(t *testing.T) {
	c := mimictest.Config(t, "http://127.0.0.1:9", "http://127.0.0.1:9")
	c.Tenants[0].Clients[0].Secret, c.Tenants[1].Clients[0].Secret = missingSecret, missingSecret
	srv, err := mimic.New(c, mimic.Options{})
	if err == nil || srv != nil || !strings.Contains(err.Error(), "no tenant is ready") {
		t.Fatalf("started: %v", err)
	}
}
