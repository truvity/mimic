//go:build keycloak

// A test against a real Keycloak in a container, not part of `just test`: it needs Docker and host networking.
//
//	go test -tags keycloak -run Keycloak -v .
//
// It starts Keycloak, makes a realm that signs in through mimic as a staff realm does (trustEmail, sync mode FORCE,
// idp-create-user-if-unique alone at the first sign-in), and signs two subjects in as one identity. A Keycloak user
// holds an e-mail address once, so the second sign-in passes only when the two addresses differ.
package mimic_test

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

const keycloakImage = "quay.io/keycloak/keycloak:26.8"

// plainJar sends Keycloak's Secure cookies over http on the loopback address, as a browser does.
type plainJar struct{ *cookiejar.Jar }

func (j plainJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	for _, c := range cookies {
		c.Secure = false
	}
	j.Jar.SetCookies(u, cookies)
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

func TestKeycloakTakesTwoCallersOfOneIdentity(t *testing.T) {
	port, management := freePort(t), freePort(t)
	kc := "http://127.0.0.1:" + port
	out, err := exec.Command("docker", "run", "-d", "--rm", "--network", "host", //nolint:gosec // a test's own container
		"-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin", keycloakImage,
		"start-dev", "--http-host=127.0.0.1", "--http-port="+port, "--http-management-port="+management).Output()
	if err != nil {
		t.Fatalf("docker run: %v", err)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() }) //nolint:gosec // the container above
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(2 * time.Second) {
		res, err := http.Get(kc + "/realms/master") //nolint:gosec // loopback
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Keycloak did not start: %v", err)
		}
	}

	m := mimictest.Start(t, func(c *mimic.Config) {
		c.Tenants[1].Clients[0].RedirectURIs = []string{kc + "/realms/staff/broker/mimic/endpoint"}
	})
	issuer := m.Issuer(mimic.ProfileGoogle, "example-b")

	res, err := http.PostForm(kc+"/realms/master/protocol/openid-connect/token", url.Values{ //nolint:gosec // loopback
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&tok)
	_ = res.Body.Close()
	admin := func(method, path string, body any) []byte {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, kc+"/admin/realms"+path, r)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		out, _ := io.ReadAll(res.Body)
		if res.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, out)
		}
		return out
	}
	admin(http.MethodPost, "", map[string]any{"realm": "staff", "enabled": true})
	admin(http.MethodPost, "/staff/authentication/flows", map[string]any{"alias": "create-only", "providerId": "basic-flow", "topLevel": true})
	admin(http.MethodPost, "/staff/authentication/flows/create-only/executions/execution", map[string]any{"provider": "idp-create-user-if-unique"})
	var execs []map[string]any
	_ = json.Unmarshal(admin(http.MethodGet, "/staff/authentication/flows/create-only/executions", nil), &execs)
	execs[0]["requirement"] = "REQUIRED"
	admin(http.MethodPut, "/staff/authentication/flows/create-only/executions", execs[0])
	admin(http.MethodPost, "/staff/identity-provider/instances", map[string]any{
		"alias": "mimic", "providerId": "oidc", "enabled": true, "trustEmail": true, "firstBrokerLoginFlowAlias": "create-only",
		"config": map[string]string{
			"clientId": "rp-example-b", "clientSecret": mimictest.ClientSecret, "clientAuthMethod": "client_secret_basic",
			"issuer": issuer, "authorizationUrl": issuer + "/authorize", "tokenUrl": issuer + "/token", "jwksUrl": issuer + "/jwks",
			"validateSignature": "true", "useJwksUrl": "true", "pkceEnabled": "true", "pkceMethod": "S256",
			"defaultScope": "openid profile email", "syncMode": "FORCE", "loginHint": "true",
		},
	})
	admin(http.MethodPost, "/staff/clients", map[string]any{
		"clientId": "test", "publicClient": true, "redirectUris": []string{mimictest.Callback},
	})

	// signIn is one subject's sign-in at the realm through mimic, as alice: the status of the last page, and whether it
	// ended at the client with a code.
	signIn := func(sub string) (int, bool, string) {
		t.Helper()
		b := m.HandOff(sub, []string{actB})
		jar, _ := cookiejar.New(nil)
		u, _ := url.Parse(m.URL)
		jar.SetCookies(u, b.Jar.Cookies(u))
		b.Jar = plainJar{jar}
		res, err := b.Get(kc + "/realms/staff/protocol/openid-connect/auth?" + url.Values{
			"client_id": {"test"}, "redirect_uri": {mimictest.Callback}, "response_type": {"code"}, "scope": {"openid"},
			"kc_idp_hint": {"mimic"}, "login_hint": {"alice"},
		}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		loc := res.Header.Get("Location")
		return res.StatusCode, strings.HasPrefix(loc, mimictest.Callback) && strings.Contains(loc, "code="), string(body)
	}
	type user struct{ ID, Username, Email string }
	users := func() []user {
		var u []user
		_ = json.Unmarshal(admin(http.MethodGet, "/staff/users", nil), &u)
		t.Logf("the realm's users: %+v", u)
		return u
	}
	must := func(sub string) {
		t.Helper()
		if status, ok, body := signIn(sub); !ok {
			t.Errorf("%s: not signed in (status %d): %.600s", sub, status, body)
		}
	}

	// A user that the realm made under the plain address, before the address carried a tag: the same link to mimic's
	// `sub`, which did not change.
	must("ci-job-1")
	first := users()
	if len(first) != 1 {
		t.Fatalf("want one user, got %+v", first)
	}
	var links []struct{ UserID string }
	_ = json.Unmarshal(admin(http.MethodGet, "/staff/users/"+first[0].ID+"/federated-identity", nil), &links)
	admin(http.MethodDelete, "/staff/users/"+first[0].ID, nil)
	const plain = "alice@example-b.test"
	admin(http.MethodPost, "/staff/users", map[string]any{
		"username": plain, "email": plain, "emailVerified": true, "enabled": true, "firstName": "Alice", "lastName": "Example",
	})
	old := users()[0].ID
	admin(http.MethodPost, "/staff/users/"+old+"/federated-identity/mimic", map[string]any{"userId": links[0].UserID, "userName": plain})

	// Its subject signs in again as the same user; then a second subject, and the first once more.
	must("ci-job-1")
	after := users()
	if len(after) != 1 || after[0].ID != old || after[0].Email == plain {
		t.Errorf("want the old user with its new address, got %+v", after)
	}
	must("ci-job-2")
	must("ci-job-1")
	both := users()
	if len(both) != 2 || both[0].Email == both[1].Email {
		t.Errorf("want two users with two addresses, got %+v", both)
	}
}
