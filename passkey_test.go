package mimic_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

const (
	rpHost    = "rp-test.truvity.xyz"
	rpOrigin  = "https://" + rpHost
	hubHost   = "idp.devel.truvity.xyz"
	hubOrigin = "https://" + hubHost
	tenantB   = "/google/example-b"
)

var actAsB = mimic.DefaultActAs("example-b")

func withPasskeys(c *mimic.Config) {
	c.Passkeys = &mimic.Passkeys{Hosts: []mimic.PasskeyHost{
		{Host: rpHost, WholeHost: true},
		{Host: "localhost", WholeHost: true},
		{Host: hubHost, Paths: []string{"/realms/hub/"}},
	}}
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("not base64url: %q", s)
	}
	return b
}

func send(t *testing.T, b *http.Client, method, u string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, u, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out
}

func challengeB64() string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) }

func createOptions(rpID string, user string, exclude ...string) map[string]any {
	o := map[string]any{
		"rp":               map[string]any{"id": rpID, "name": "RP"},
		"user":             map[string]any{"id": base64.RawURLEncoding.EncodeToString([]byte(user)), "name": user, "displayName": user},
		"challenge":        challengeB64(),
		"pubKeyCredParams": []any{map[string]any{"type": "public-key", "alg": -257}, map[string]any{"type": "public-key", "alg": -7}},
		"attestation":      "direct",
		"extensions":       map[string]any{"credProps": true},
	}
	if rpID == "" {
		delete(o["rp"].(map[string]any), "id")
	}
	var ex []any
	for _, id := range exclude {
		ex = append(ex, map[string]any{"type": "public-key", "id": id})
	}
	if ex != nil {
		o["excludeCredentials"] = ex
	}
	return o
}

func getOptions(rpID string, allow ...string) map[string]any {
	o := map[string]any{"challenge": challengeB64(), "userVerification": "required"}
	if rpID != "" {
		o["rpId"] = rpID
	}
	var al []any
	for _, id := range allow {
		al = append(al, map[string]any{"type": "public-key", "id": id})
	}
	if al != nil {
		o["allowCredentials"] = al
	}
	return o
}

func ceremony(t *testing.T, m *mimictest.Mimic, b *http.Client, kind, origin, page string, options map[string]any) (int, map[string]any) {
	t.Helper()
	return send(t, b, http.MethodPost, m.URL+"/passkeys/"+kind, map[string]any{"origin": origin, "url": page, "publicKey": options})
}

func plugIn(t *testing.T, m *mimictest.Mimic, b *http.Client, tenant, identity string) {
	t.Helper()
	if st, out := send(t, b, http.MethodPost, m.URL+tenant+"/passkeys/"+identity+"/plug", map[string]any{}); st != http.StatusOK {
		t.Fatalf("plug: %d %v", st, out)
	}
}

// A minimal CBOR reader, enough for an attestation object and a COSE key: the test reads mimic's output as a relying
// party would, with no code of mimic's.
type cbor struct {
	b []byte
	i int
}

func (c *cbor) head() (byte, uint64) {
	x := c.b[c.i]
	c.i++
	major, info := x>>5, uint64(x&0x1f)
	switch info {
	case 24:
		info = uint64(c.b[c.i])
		c.i++
	case 25:
		info = uint64(binary.BigEndian.Uint16(c.b[c.i:]))
		c.i += 2
	case 26:
		info = uint64(binary.BigEndian.Uint32(c.b[c.i:]))
		c.i += 4
	}
	return major, info
}

//nolint:gosec // a test reader of mimic's own CBOR, whose items are small
func (c *cbor) value() any {
	major, n := c.head()
	switch major {
	case 0:
		return int64(n)
	case 1:
		return -1 - int64(n)
	case 2:
		v := c.b[c.i : c.i+int(n)]
		c.i += int(n)
		return v
	case 3:
		v := string(c.b[c.i : c.i+int(n)])
		c.i += int(n)
		return v
	case 5:
		m := map[any]any{}
		for range n {
			k := c.value()
			m[k] = c.value()
		}
		return m
	}
	panic("cbor: major type not read by this test")
}

// p256Key reads a P-256 public key from its coordinates, through the SubjectPublicKeyInfo of an uncompressed point.
func p256Key(t *testing.T, x, y []byte) *ecdsa.PublicKey {
	t.Helper()
	spki := append([]byte{0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
		0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04}, append(append([]byte{}, x...), y...)...)
	k, err := x509.ParsePKIXPublicKey(spki)
	pub, ok := k.(*ecdsa.PublicKey)
	if err != nil || !ok {
		t.Fatalf("the COSE key is not a P-256 point: %v", err)
	}
	return pub
}

type made struct {
	id      []byte
	public  *ecdsa.PublicKey
	flags   byte
	counter uint32
}

// checkAttestation reads a registration response as a relying party does.
func checkAttestation(t *testing.T, out map[string]any, rpID, origin string) made {
	t.Helper()
	resp := out["response"].(map[string]any)
	var cd map[string]any
	if err := json.Unmarshal(b64(t, resp["clientDataJSON"].(string)), &cd); err != nil {
		t.Fatal(err)
	}
	if cd["type"] != "webauthn.create" || cd["challenge"] != challengeB64() || cd["origin"] != origin || cd["crossOrigin"] != false {
		t.Fatalf("client data: %v", cd)
	}
	att := (&cbor{b: b64(t, resp["attestationObject"].(string))}).value().(map[any]any)
	if att["fmt"] != "none" || len(att["attStmt"].(map[any]any)) != 0 {
		t.Fatalf("attestation: fmt %v attStmt %v", att["fmt"], att["attStmt"])
	}
	ad := att["authData"].([]byte)
	h := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], h[:]) {
		t.Fatal("authData: rpIdHash is not the relying party's")
	}
	flags := ad[32]
	if flags&0x41 != 0x41 {
		t.Fatalf("authData: flags %08b lack UP or AT", flags)
	}
	if string(ad[37:53]) != "mimic-passkey\x00\x00\x01" {
		t.Fatalf("authData: aaguid %x", ad[37:53])
	}
	n := int(binary.BigEndian.Uint16(ad[53:55]))
	id := ad[55 : 55+n]
	if !bytes.Equal(id, b64(t, out["rawId"].(string))) || out["id"] != out["rawId"] || out["type"] != "public-key" {
		t.Fatal("the credential id differs between authData and the response")
	}
	key := (&cbor{b: ad[55+n:]}).value().(map[any]any)
	if key[int64(1)] != int64(2) || key[int64(3)] != int64(-7) || key[int64(-1)] != int64(1) {
		t.Fatalf("COSE key: %v", key)
	}
	pub := p256Key(t, key[int64(-2)].([]byte), key[int64(-3)].([]byte))
	if !bytes.Equal(b64(t, resp["authenticatorData"].(string)), ad) || resp["publicKeyAlgorithm"] != float64(-7) {
		t.Fatal("the response's authenticatorData or algorithm differs from the attestation's")
	}
	return made{id: id, public: pub, flags: flags, counter: binary.BigEndian.Uint32(ad[33:37])}
}

// checkAssertion verifies an authentication response with the public key of the registration.
func checkAssertion(t *testing.T, out map[string]any, m made, rpID, origin, user string) (byte, uint32) {
	t.Helper()
	resp := out["response"].(map[string]any)
	cdRaw := b64(t, resp["clientDataJSON"].(string))
	var cd map[string]any
	_ = json.Unmarshal(cdRaw, &cd)
	if cd["type"] != "webauthn.get" || cd["challenge"] != challengeB64() || cd["origin"] != origin {
		t.Fatalf("client data: %v", cd)
	}
	ad := b64(t, resp["authenticatorData"].(string))
	h := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], h[:]) {
		t.Fatal("authData: rpIdHash is not the relying party's")
	}
	cdHash := sha256.Sum256(cdRaw)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	if !ecdsa.VerifyASN1(m.public, digest[:], b64(t, resp["signature"].(string))) {
		t.Fatal("the signature does not verify with the registered public key")
	}
	if !bytes.Equal(b64(t, out["rawId"].(string)), m.id) || string(b64(t, resp["userHandle"].(string))) != user {
		t.Fatal("the assertion names another credential or user")
	}
	return ad[32], binary.BigEndian.Uint32(ad[33:37])
}

func TestAPasskeyIsMadeAndThenSignsAsARelyingPartyChecksIt(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")

	st, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/register", createOptions("", "user-1"))
	if st != http.StatusOK {
		t.Fatalf("create: %d %v", st, out)
	}
	mk := checkAttestation(t, out, rpHost, rpOrigin)
	if mk.flags&0x04 == 0 || mk.counter != 0 {
		t.Fatalf("a new credential: flags %08b counter %d, want UV and 0", mk.flags, mk.counter)
	}
	if out["clientExtensionResults"].(map[string]any)["credProps"].(map[string]any)["rk"] != true {
		t.Fatal("credProps: a discoverable credential")
	}
	for want := uint32(1); want <= 2; want++ {
		st, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/login", getOptions(rpHost))
		if st != http.StatusOK {
			t.Fatalf("get: %d %v", st, out)
		}
		if flags, counter := checkAssertion(t, out, mk, rpHost, rpOrigin, "user-1"); counter != want || flags&0x05 != 0x05 {
			t.Fatalf("get %d: flags %08b counter %d", want, flags, counter)
		}
	}
	// allowCredentials that names the credential, and one that does not.
	if st, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions("", base64.RawURLEncoding.EncodeToString(mk.id))); st != http.StatusOK {
		t.Fatalf("get with allowCredentials: %d %v", st, out)
	}
	if st, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions("", "AAAA")); st != http.StatusForbidden || out["error"] != "NotAllowedError" {
		t.Fatalf("get allowing another credential: %d %v", st, out)
	}
	// The same keychain, plugged into another session of the tenant, holds the same passkey.
	b2 := m.HandOff("someone-else", []string{actAsB})
	plugIn(t, m, b2, tenantB, "alice")
	if st, out = ceremony(t, m, b2, "get", rpOrigin, rpOrigin+"/", getOptions("")); st != http.StatusOK {
		t.Fatalf("get from another session: %d %v", st, out)
	}
	// Another identity's keychain does not.
	plugIn(t, m, b2, tenantB, "bob")
	if st, _ = ceremony(t, m, b2, "get", rpOrigin, rpOrigin+"/", getOptions("")); st != http.StatusForbidden {
		t.Fatalf("get from bob's keychain: %d", st)
	}
}

func TestOnlyTheAllowListAndItsPathsAreSignedFor(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")
	for _, c := range []struct {
		name, origin, page, rpID string
	}{
		{"a host off the list", "https://other.example", "https://other.example/", ""},
		{"a parent domain of a listed host", rpOrigin, rpOrigin + "/", "truvity.xyz"},
		{"another host as the rp id", rpOrigin, rpOrigin + "/", hubHost},
		{"a page of another origin", rpOrigin, hubOrigin + "/realms/hub/", ""},
		{"http on a listed host", "http://" + rpHost, "http://" + rpHost + "/", ""},
		{"a guarded host outside its paths", hubOrigin, hubOrigin + "/realms/staff/login", ""},
		{"a guarded host by a dot segment", hubOrigin, hubOrigin + "/realms/hub/../staff/", ""},
		{"an origin with a path", rpOrigin + "/x", rpOrigin + "/x", ""},
	} {
		st, out := ceremony(t, m, b, "create", c.origin, c.page, createOptions(c.rpID, "u"))
		if st != http.StatusForbidden || out["error"] != "SecurityError" {
			t.Errorf("%s: %d %v, want 403 SecurityError", c.name, st, out)
		}
	}
	for _, c := range []struct{ origin, page, rpID string }{
		{hubOrigin, hubOrigin + "/realms/hub/protocol/openid-connect/auth?x=1", hubHost},
		{"http://localhost:8080", "http://localhost:8080/", "localhost"},
	} {
		if st, out := ceremony(t, m, b, "create", c.origin, c.page, createOptions(c.rpID, "u")); st != http.StatusOK {
			t.Errorf("%s: %d %v, want 200", c.page, st, out)
		}
	}
	st, out := send(t, http.DefaultClient, http.MethodGet, m.URL+"/passkeys/hosts", nil)
	if st != http.StatusOK || len(out["hosts"].([]any)) != 3 {
		t.Fatalf("hosts: %d %v", st, out)
	}
	for _, h := range out["hosts"].([]any) {
		e := h.(map[string]any)
		whole := e["whole_host"] == true
		if whole != (e["host"] != hubHost) || (e["paths"] != nil) == whole {
			t.Errorf("the allow-list names its pages one way per host: %v", e)
		}
	}
}

func TestNoKeychainNoActAsNoSignature(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	if st, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", createOptions("", "u")); st != http.StatusConflict || out["error"] != "NotAllowedError" {
		t.Fatalf("no keychain plugged in: %d %v", st, out)
	}
	if st, out := send(t, b, http.MethodPost, m.URL+"/entra/example-a/passkeys/alice/plug", map[string]any{}); st != http.StatusForbidden {
		t.Fatalf("plug without the tenant's act-as group: %d %v", st, out)
	}
	if st, _ := send(t, b, http.MethodPost, m.URL+tenantB+"/passkeys/nobody/plug", map[string]any{}); st != http.StatusNotFound {
		t.Fatalf("plug of an unknown identity: %d", st)
	}
	if st, _ := send(t, m.Browser(), http.MethodPost, m.URL+"/passkeys/create", map[string]any{}); st != http.StatusUnauthorized {
		t.Fatalf("no session: %d", st)
	}
	req, _ := http.NewRequest(http.MethodPost, m.URL+"/passkeys/create", strings.NewReader(`{"origin":"x"}`))
	req.Header.Set("Content-Type", "text/plain")
	if res, err := b.Do(req); err != nil || res.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("a body that is not JSON: %v %v", res.StatusCode, err)
	}
}

func TestExcludedCredentialsAndOnlyES256(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")
	_, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", createOptions("", "u"))
	id := out["id"].(string)
	if st, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", createOptions("", "u", id)); st != http.StatusConflict || out["error"] != "InvalidStateError" {
		t.Fatalf("an excluded credential: %d %v", st, out)
	}
	o := createOptions("", "u")
	o["pubKeyCredParams"] = []any{map[string]any{"type": "public-key", "alg": -257}}
	if st, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", o); st != http.StatusBadRequest || out["error"] != "NotSupportedError" {
		t.Fatalf("RS256 only: %d %v", st, out)
	}
	o = createOptions("", "u")
	o["challenge"] = "AAAA"
	if st, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", o); st != http.StatusBadRequest || out["error"] != "TypeError" {
		t.Fatalf("a short challenge: %d %v", st, out)
	}
}

func TestFlagsAndInjectedFailures(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")
	_, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", createOptions("", "u"))
	mk := checkAttestation(t, out, rpHost, rpOrigin)

	set := func(body map[string]any) {
		t.Helper()
		if st, out := send(t, b, http.MethodPut, m.URL+"/passkeys/settings", body); st != http.StatusOK {
			t.Fatalf("settings %v: %d %v", body, st, out)
		}
	}
	set(map[string]any{"flags": map[string]bool{"up": true, "uv": false, "be": true, "bs": true}})
	_, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions(""))
	if flags, _ := checkAssertion(t, out, mk, rpHost, rpOrigin, "u"); flags != 0x01|0x08|0x10 {
		t.Fatalf("flags %08b, want UP, BE and BS", flags)
	}
	set(map[string]any{"fail": "cancel"})
	if st, out := ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions("")); st != http.StatusForbidden || out["error"] != "NotAllowedError" {
		t.Fatalf("cancel: %d %v", st, out)
	}
	_, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions(""))
	_, before := checkAssertion(t, out, mk, rpHost, rpOrigin, "u")
	set(map[string]any{"fail": "counter_back"})
	_, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions(""))
	if _, after := checkAssertion(t, out, mk, rpHost, rpOrigin, "u"); after >= before {
		t.Fatalf("counter_back: %d after %d", after, before)
	}
	set(map[string]any{"fail": "wrong_rp"})
	_, out = ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions(""))
	ad := b64(t, out["response"].(map[string]any)["authenticatorData"].(string))
	if h := sha256.Sum256([]byte(rpHost)); bytes.Equal(ad[:32], h[:]) {
		t.Fatal("wrong_rp: the rpIdHash is still the relying party's")
	}
	if st, _ := send(t, b, http.MethodPut, m.URL+"/passkeys/settings", map[string]any{"fail": "explode"}); st != http.StatusBadRequest {
		t.Fatalf("an unknown failure: %d", st)
	}
}

func TestTheKeychainShowsNoPrivateKeyAndForgetsADeletedPasskey(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")
	_, out := ceremony(t, m, b, "create", rpOrigin, rpOrigin+"/", createOptions("", "u"))
	id := out["id"].(string)
	st, list := send(t, b, http.MethodGet, m.URL+tenantB+"/passkeys/alice", nil)
	if st != http.StatusOK {
		t.Fatalf("list: %d %v", st, list)
	}
	creds := list["credentials"].([]any)
	if len(creds) != 1 {
		t.Fatalf("list: %v", list)
	}
	c := creds[0].(map[string]any)
	for k := range c {
		if !regexp.MustCompile(`^(id|rp_id|user_handle|user_name|counter|created|public_key|aaguid)$`).MatchString(k) {
			t.Errorf("the list shows %q", k)
		}
	}
	if c["id"] != id || c["rp_id"] != rpHost {
		t.Fatalf("list: %v", c)
	}
	if st, _ := send(t, b, http.MethodDelete, m.URL+tenantB+"/passkeys/alice/"+id, nil); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if st, out := ceremony(t, m, b, "get", rpOrigin, rpOrigin+"/", getOptions("")); st != http.StatusForbidden || out["error"] != "NotAllowedError" {
		t.Fatalf("get after the delete: %d %v", st, out)
	}
	if st, _ := send(t, b, http.MethodDelete, m.URL+"/passkeys/plug", nil); st != http.StatusNoContent {
		t.Fatalf("unplug: %d", st)
	}
	if st, _ := send(t, b, http.MethodGet, m.URL+"/passkeys/plug", nil); st != http.StatusNotFound {
		t.Fatalf("after unplug: %d", st)
	}
}

func TestPasskeysAreOffWithoutTheirConfig(t *testing.T) {
	m := mimictest.Start(t, nil)
	b := m.HandOff("ci-job", []string{actAsB})
	if st, out := send(t, b, http.MethodPost, m.URL+"/passkeys/create", map[string]any{}); st != http.StatusNotImplemented || out["error"] != "passkeys_off" {
		t.Fatalf("create: %d %v", st, out)
	}
	if st, _ := send(t, b, http.MethodGet, m.URL+"/passkeys/hosts", nil); st != http.StatusNotImplemented {
		t.Fatalf("hosts: %d", st)
	}
}

func TestThePageNeedsTheSessionsToken(t *testing.T) {
	m := mimictest.Start(t, withPasskeys)
	b := m.HandOff("ci-job", []string{actAsB})
	res, err := b.Get(m.URL + "/passkeys")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("CSP: %q", csp)
	}
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindSubmatch(page)
	if tok == nil || !bytes.Contains(page, []byte("Plug in alice")) {
		t.Fatalf("the page: %s", page)
	}
	form := url.Values{"action": {"plug"}, "tenant": {tenantB}, "identity": {"alice"}}
	if res, _ := b.PostForm(m.URL+"/passkeys", form); res.StatusCode != http.StatusForbidden {
		t.Fatalf("a form without the token: %d", res.StatusCode)
	}
	form.Set("token", string(tok[1]))
	noFollow := *b
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if res, _ := noFollow.PostForm(m.URL+"/passkeys", form); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("a form with the token: %d", res.StatusCode)
	}
	if st, out := send(t, b, http.MethodGet, m.URL+"/passkeys/plug", nil); st != http.StatusOK || out["identity"] != "alice" {
		t.Fatalf("plugged: %d %v", st, out)
	}
}

func TestTheConfigRefusesAWildcardOrAnAddress(t *testing.T) {
	for _, h := range []mimic.PasskeyHost{
		{Host: "*.example"}, {Host: "127.0.0.1"}, {Host: "example"}, {Host: "rp-test.truvity.xyz:443"}, {Host: "https://rp-test.truvity.xyz"}, {Host: "github.com"}, {Host: "idp.example.com"},
		{Host: "rp-test.truvity.xyz", Paths: []string{"/realms/hub"}}, {Host: "rp-test.truvity.xyz", Paths: []string{"realms/"}},
	} {
		m := mimictest.Config(t, "http://127.0.0.1:1", "https://sluis.example")
		m.Passkeys = &mimic.Passkeys{Hosts: []mimic.PasskeyHost{h}}
		if err := m.Check(); err == nil {
			t.Errorf("%+v: accepted", h)
		}
	}
	// No paths never means the whole host: an entry names its paths or says whole_host, and only a test host may.
	for _, h := range []mimic.PasskeyHost{
		{Host: hubHost}, {Host: hubHost, Paths: []string{}}, {Host: rpHost}, {Host: "localhost"},
		{Host: hubHost, WholeHost: true}, {Host: "github.com", WholeHost: true},
		{Host: rpHost, WholeHost: true, Paths: []string{"/realms/hub/"}},
	} {
		m := mimictest.Config(t, "http://127.0.0.1:1", "https://sluis.example")
		m.Passkeys = &mimic.Passkeys{Hosts: []mimic.PasskeyHost{h}}
		if err := m.Check(); err == nil {
			t.Errorf("%+v: accepted", h)
		}
	}
	for _, h := range []mimic.PasskeyHost{
		{Host: hubHost, Paths: []string{"/realms/hub/"}}, {Host: rpHost, WholeHost: true}, {Host: "localhost", WholeHost: true},
		{Host: rpHost, Paths: []string{"/realms/hub/"}},
	} {
		m := mimictest.Config(t, "http://127.0.0.1:1", "https://sluis.example")
		m.Passkeys = &mimic.Passkeys{Hosts: []mimic.PasskeyHost{h}}
		if err := m.Check(); err != nil {
			t.Errorf("%+v: refused: %v", h, err)
		}
	}
	m := mimictest.Config(t, "http://127.0.0.1:1", "https://sluis.example")
	m.Passkeys = &mimic.Passkeys{}
	if err := m.Check(); err == nil {
		t.Error("no hosts: accepted")
	}
}

// syncBuffer is a log sink that the server's goroutines and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestTheAuditLogHoldsAPageByOriginAndPathOnly(t *testing.T) {
	var logs syncBuffer
	m := mimictest.StartWith(t, withPasskeys, mimic.Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	b := m.HandOff("ci-job", []string{actAsB})
	plugIn(t, m, b, tenantB, "alice")
	const query = "?session_code=SECRETCODE&tab_id=TABID&execution=EXEC#FRAGMENT"
	if st, out := ceremony(t, m, b, "create", hubOrigin, hubOrigin+"/realms/hub/login-actions/authenticate"+query, createOptions(hubHost, "u")); st != http.StatusOK {
		t.Fatalf("a page of a listed realm: %d %v", st, out)
	}
	if st, _ := ceremony(t, m, b, "create", hubOrigin, hubOrigin+"/realms/staff/login"+query, createOptions(hubHost, "u")); st != http.StatusForbidden {
		t.Fatalf("a page of another realm: %d", st)
	}
	out := logs.String()
	for _, want := range []string{"passkey made", "refused, a passkey request off the allow-list", hubOrigin + "/realms/hub/login-actions/authenticate", hubOrigin + "/realms/staff/login"} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"SECRETCODE", "TABID", "EXEC", "FRAGMENT", "session_code"} {
		if strings.Contains(out, leak) {
			t.Errorf("the log holds %q of the page's query or fragment:\n%s", leak, out)
		}
	}
}
