package mimic

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// A CI job may name, at POST /session, the identity that its session signs in as:
//
//	{"tenant": "/google/example-b", "identity": "alice"}
//
// An authorization request of that tenant with no login_hint then takes that identity, for a relying party that does
// not pass the hint on. The choice admits nobody to anything: it is refused here unless the session could ask for the
// identity by hint, and the authorization endpoint checks it again as a hint.

// choice is the identity that a session chose; the zero value is no choice.
type choice struct {
	Tenant   string `json:"tenant"` // the issuer's path, "/<profile>/<tenant>"
	Identity string `json:"identity"`
}

// choiceRefused is why a choice is refused, and the status that says it.
type choiceRefused struct {
	status int
	reason string
}

// choiceOf reads the choice from the body of a hand-off, and checks it for a subject with these groups. A hand-off
// with no body chooses nothing.
func (s *Server) choiceOf(w http.ResponseWriter, r *http.Request, groups []string) (choice, *choiceRefused) {
	var c choice
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	switch {
	case err != nil:
		return c, &choiceRefused{http.StatusBadRequest, "the body cannot be read, or is over 4 KiB"}
	case len(body) == 0:
		return c, nil
	case !jsonBody(r):
		return c, &choiceRefused{http.StatusUnsupportedMediaType, "a body is JSON: Content-Type application/json"}
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.More() || c.Tenant == "" || c.Identity == "" {
		return choice{}, &choiceRefused{http.StatusBadRequest, `the body is {"tenant": "/<profile>/<tenant>", "identity": "<username>"}, both or no body`}
	}
	t := s.tenants[c.Tenant]
	switch {
	case t == nil:
		return choice{}, &choiceRefused{http.StatusNotFound, "no such tenant"}
	case !t.cfg.maySignIn(groups):
		return choice{}, &choiceRefused{http.StatusForbidden, "the subject may not act as an identity of this tenant"}
	case t.identity(c.Identity) == nil:
		return choice{}, &choiceRefused{http.StatusNotFound, "no such identity in this tenant"}
	}
	return c, nil
}
