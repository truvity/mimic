package mimic

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// A tenant whose client secret cannot be read is not ready: mimic logs why, answers 503 on every path under that
// tenant's issuer, names it at /healthz and serves the other tenants. It never runs the tenant's client with no secret
// or as a public client. mimic reads secrets at its start only, so a tenant becomes ready at a restart. mimic does not
// start when no tenant is ready, and `mimic check` fails when any is not.

const notReadyText = "this tenant is not ready: mimic cannot read a client secret of it (see mimic's log)"

// NotReady is why each tenant that mimic does not serve is not ready, or nil when every tenant is served. An error
// names the tenant, the client and the source, never a secret.
func (s *Server) NotReady() error {
	errs := make([]error, 0, len(s.notReady))
	for _, p := range slices.Sorted(maps.Keys(s.notReady)) {
		errs = append(errs, s.notReady[p])
	}
	return errors.Join(errs...)
}

// healthz answers 200 while mimic serves: a tenant that is not ready must not take the others out of service. Each
// such tenant is a line of its own.
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	b.WriteString("ok\n")
	for _, p := range slices.Sorted(maps.Keys(s.notReady)) {
		b.WriteString("not ready: " + p + "\n")
	}
	_, _ = w.Write([]byte(b.String()))
}

func handleNotReady(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": notReadyText})
}
