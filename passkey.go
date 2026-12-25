package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// mimic's virtual passkeys (ADR 0057, "Virtual passkey keychains"): one keychain per tenant and fixed identity, each
// credential an ES256 key pair born in mimic, kept only sealed, and never returned by any API or page. A connector
// (the browser extension) carries a page's WebAuthn request here and mimic's answer back; mimic builds the client
// data, signs, and audits each signature with the real subject of the session.
//
// The keychains are kept in memory: a restart empties them, and a CI run registers its passkeys afresh. ADR 0057 asks
// for durable keychains, counters and audit in a database of mimic's own; that store is the next step.

// The authenticator data flags (WebAuthn Level 3, section 6.1).
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// coseES256 is the COSE algorithm of ES256 (RFC 9053), the only one mimic makes.
const coseES256 = -7

// passkeyAAGUID marks every credential mimic makes. With attestation "none" an AAGUID is self-asserted, so it is a
// marker for audit and display, never a control (ADR 0057, Guards).
var passkeyAAGUID = []byte("mimic-passkey\x00\x00\x01")

// The failures a session can inject into its next answer (ADR 0057, the page's Failures).
const (
	failCancel      = "cancel"
	failTimeout     = "timeout"
	failCounterBack = "counter_back"
	failWrongRP     = "wrong_rp"
)

var passkeyFailures = []string{failCancel, failTimeout, failCounterBack, failWrongRP}

const passkeysOff = "passkeys are off: this mimic's config has no passkeys"

// credential is one passkey of a keychain.
type credential struct {
	ID         []byte
	RPID       string
	UserHandle []byte
	UserName   string
	Counter    uint32
	Created    time.Time
	Public     []byte // the uncompressed P-256 point
	sealed     []byte // the PKCS#8 private key, sealed under the passkey key
}

// plug is the keychain plugged into one session, and the settings of its next answers.
type plug struct {
	tenant   *tenant
	identity string
	flags    byte
	fail     string
	exp      int64
}

// passkeys holds the keychains and the plugs. Every method locks.
type passkeys struct {
	cfg    *Passkeys
	mu     sync.Mutex
	chains map[string][]*credential // by keychainKey
	plugs  map[string]*plug         // by session id
}

func newPasskeys(cfg *Passkeys) *passkeys {
	return &passkeys{cfg: cfg, chains: map[string][]*credential{}, plugs: map[string]*plug{}}
}

func keychainKey(tenantPath, username string) string { return tenantPath + "|" + username }

func (pk *passkeys) entry(host string) *PasskeyHost {
	for i := range pk.cfg.Hosts {
		if pk.cfg.Hosts[i].Host == host {
			return &pk.cfg.Hosts[i]
		}
	}
	return nil
}

// pathRefused says why a page path is refused whatever the allow-list says, or "" when it is not. The path is the
// escaped one, as the page sent it: no encoded dot (%2e) or slash (%2f) or backslash (%5c, a literal backslash), no `;` (a path
// parameter, which some servers strip), and no `.` or `..` segment. Each of these lets a path that starts under a
// listed prefix reach another one on a server that decodes or normalizes it.
//
// This is a filter on what the connector reports, not a boundary: the page URL comes from a caller who holds a session
// and may send any claim, and a script on a listed page can still act inside it. What it keeps out is the honest
// mistake and the obvious bypass, such as /realms/hub/%2e%2e/staff/login.
func pathRefused(escaped string) string {
	lower := strings.ToLower(escaped)
	for _, bad := range []string{"%2e", "%2f", "%5c", "\\", ";"} {
		if strings.Contains(lower, bad) {
			return fmt.Sprintf("a path with %q", bad)
		}
	}
	for seg := range strings.SplitSeq(escaped, "/") {
		if seg == "." || seg == ".." {
			return "a path with a dot segment"
		}
	}
	return ""
}

// allowed checks a request's origin and page against the allow-list and answers the entry of the origin's host. Its
// host is the only relying party id mimic signs for on that page, and its tenants are the only ones whose keychains
// may sign there (PasskeyHost.admits). The path guard (pathRefused) applies to every page, and a port is allowed on
// localhost only.
func (pk *passkeys) allowed(origin, page string) (*PasskeyHost, error) {
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" || o.Path != "" || o.RawQuery != "" || o.Fragment != "" || o.User != nil {
		return nil, errors.New("origin: a scheme and a host only")
	}
	host := o.Hostname()
	if o.Scheme != "https" && (o.Scheme != "http" || host != "localhost") {
		return nil, errors.New("origin: https, or http on localhost")
	}
	if o.Port() != "" && host != "localhost" {
		return nil, errors.New("origin: a port is allowed on localhost only")
	}
	e := pk.entry(host)
	if e == nil {
		return nil, fmt.Errorf("%s is not on mimic's allow-list", host)
	}
	p, err := url.Parse(page)
	if err != nil || p.Scheme+"://"+p.Host != origin || p.User != nil {
		return nil, errors.New("page: a URL of the origin")
	}
	path := p.EscapedPath()
	if why := pathRefused(path); why != "" {
		return nil, fmt.Errorf("page: %s", why)
	}
	if !e.WholeHost && !slices.ContainsFunc(e.Paths, func(x string) bool { return strings.HasPrefix(path, x) }) {
		return nil, fmt.Errorf("the page is not under a path that the allow-list holds for %s", host)
	}
	return e, nil
}

func (pk *passkeys) plugOf(ses *session, now time.Time) *plug {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	p := pk.plugs[ses.SID]
	if p == nil || now.Unix() >= p.exp {
		delete(pk.plugs, ses.SID)
		return nil
	}
	c := *p
	return &c
}

func (pk *passkeys) setPlug(ses *session, p *plug, now time.Time) {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	for sid, o := range pk.plugs {
		if now.Unix() >= o.exp {
			delete(pk.plugs, sid)
		}
	}
	if p == nil {
		delete(pk.plugs, ses.SID)
		return
	}
	p.exp = ses.Exp
	pk.plugs[ses.SID] = p
}

// takeFail answers the session's one-shot failure and clears it.
func (pk *passkeys) takeFail(ses *session) string {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	p := pk.plugs[ses.SID]
	if p == nil {
		return ""
	}
	f := p.fail
	p.fail = ""
	return f
}

func (pk *passkeys) list(chain string) []credential {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	out := make([]credential, 0, len(pk.chains[chain]))
	for _, c := range pk.chains[chain] {
		out = append(out, *c)
	}
	return out
}

// add stores a credential. As an authenticator does, a new credential replaces one of the same relying party and user.
// When the keychains' file cannot be written, the keychain stays as it was, so memory and the file agree.
func (pk *passkeys) add(chain string, c *credential) error {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	old := pk.chains[chain]
	next := slices.DeleteFunc(slices.Clone(old), func(o *credential) bool {
		return o.RPID == c.RPID && bytes.Equal(o.UserHandle, c.UserHandle)
	})
	pk.chains[chain] = append(next, c)
	if err := pk.persistLocked(); err != nil {
		pk.chains[chain] = old
		return err
	}
	return nil
}

// remove deletes a credential and says whether the keychain held it. When the keychains' file cannot be written, the
// credential stays, in memory as in the file, and the error says so.
func (pk *passkeys) remove(chain string, id []byte) (bool, error) {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	old := pk.chains[chain]
	next := slices.DeleteFunc(slices.Clone(old), func(o *credential) bool { return bytes.Equal(o.ID, id) })
	if len(next) == len(old) {
		return false, nil
	}
	pk.chains[chain] = next
	if err := pk.persistLocked(); err != nil {
		pk.chains[chain] = old
		return false, err
	}
	return true, nil
}

// candidates lists the credentials of the keychain for the relying party, among allow when it names any, newest first. It
// moves no counter: it is the list a person picks from.
func (pk *passkeys) candidates(chain, rpID string, allow [][]byte) []credential {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	var out []credential
	for _, c := range pk.chains[chain] {
		if c.RPID == rpID && (len(allow) == 0 || slices.ContainsFunc(allow, func(id []byte) bool { return bytes.Equal(id, c.ID) })) {
			out = append(out, *c)
		}
	}
	slices.SortStableFunc(out, func(a, b credential) int { return b.Created.Compare(a.Created) })
	return out
}

// pick finds the newest credential of the keychain for the relying party, among allow when it names any, and moves its
// counter on by one. When the keychains' file cannot be written, the counter stays where it was and the error says so:
// the caller signs nothing.
func (pk *passkeys) pick(chain, rpID string, allow [][]byte) (credential, bool, error) {
	pk.mu.Lock()
	defer pk.mu.Unlock()
	var best *credential
	for _, c := range pk.chains[chain] {
		if c.RPID != rpID || (len(allow) > 0 && !slices.ContainsFunc(allow, func(id []byte) bool { return bytes.Equal(id, c.ID) })) {
			continue
		}
		if best == nil || !c.Created.Before(best.Created) {
			best = c
		}
	}
	if best == nil {
		return credential{}, false, nil
	}
	best.Counter++
	if err := pk.persistLocked(); err != nil {
		best.Counter--
		return credential{}, false, err
	}
	return *best, true, nil
}

// The seal of a private key: AES-256-GCM under the passkey key, bound to the keychain and the credential id.
func (k *keys) sealPasskey(chain string, id, plain []byte) ([]byte, error) {
	a, err := k.passkeyAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, plain, passkeyAAD(chain, id)), nil
}

func (k *keys) openPasskey(chain string, id, sealed []byte) ([]byte, error) {
	a, err := k.passkeyAEAD()
	if err != nil {
		return nil, err
	}
	if len(sealed) < a.NonceSize() {
		return nil, errors.New("a sealed key too short")
	}
	return a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], passkeyAAD(chain, id))
}

func (k *keys) passkeyAEAD() (cipher.AEAD, error) {
	b, err := aes.NewCipher(k.passkey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func passkeyAAD(chain string, id []byte) []byte {
	return []byte(chain + "|" + base64.RawURLEncoding.EncodeToString(id))
}

// webauthnError is an answer that the connector turns into the DOMException of the same name.
type webauthnError struct {
	status int
	name   string // NotAllowedError, InvalidStateError, NotSupportedError, SecurityError, TypeError
	desc   string
}

func (e *webauthnError) write(w http.ResponseWriter) {
	writeJSON(w, e.status, map[string]string{"error": e.name, "error_description": e.desc})
}

func refused(status int, name, format string, a ...any) *webauthnError {
	return &webauthnError{status: status, name: name, desc: fmt.Sprintf(format, a...)}
}

// pkRequest is what the connector sends: the page's origin and URL, as the browser names them, and the options of the
// page's call in the WebAuthn JSON form (binary values in base64url).
type pkRequest struct {
	Origin    string          `json:"origin"`
	URL       string          `json:"url"`
	PublicKey json.RawMessage `json:"publicKey"`
	// Credential is the passkey the person picked from mimic's list (a get only), its id in base64url. Empty: mimic
	// picks, or asks a person to pick when the keychain holds more than one for the page.
	Credential string `json:"credential,omitempty"`
}

// pkChoice is one passkey of the list that a person picks from: its id, its user and when it was made.
type pkChoice struct {
	ID       string    `json:"id"`
	UserName string    `json:"user_name"`
	Created  time.Time `json:"created"`
}

type pkDescriptor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type pkCreateOptions struct {
	RP struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"rp"`
	User struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	Challenge        string `json:"challenge"`
	PubKeyCredParams []struct {
		Type string `json:"type"`
		Alg  int    `json:"alg"`
	} `json:"pubKeyCredParams"`
	ExcludeCredentials []pkDescriptor `json:"excludeCredentials"`
}

type pkGetOptions struct {
	RPID             string         `json:"rpId"`
	Challenge        string         `json:"challenge"`
	AllowCredentials []pkDescriptor `json:"allowCredentials"`
}

// b64 reads base64url with or without padding.
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// clientData is the client data JSON the browser would build (WebAuthn Level 3, section 5.8.1), in the browser's order.
func clientData(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{typ, enc(challenge), origin, false})
	return b
}

func challengeOf(s string) ([]byte, *webauthnError) {
	c, err := b64(s)
	if err != nil || len(c) < 16 || len(c) > 1024 {
		return nil, refused(http.StatusBadRequest, "TypeError", "challenge: 16 to 1024 bytes in base64url")
	}
	return c, nil
}

// rpIDOf checks the relying party id the page asked for: the page's own host, never a parent domain (ADR 0057).
func rpIDOf(asked, host string) (string, *webauthnError) {
	if asked == "" {
		return host, nil
	}
	if asked != host {
		return "", refused(http.StatusForbidden, "SecurityError", "the relying party id %q is not the page's host; mimic signs only for the host itself", cut(asked, 255))
	}
	return host, nil
}

func ids(l []pkDescriptor) ([][]byte, *webauthnError) {
	out := make([][]byte, 0, len(l))
	for _, d := range l {
		id, err := b64(d.ID)
		if err != nil || len(id) == 0 || len(id) > 1023 {
			return nil, refused(http.StatusBadRequest, "TypeError", "a credential id in base64url")
		}
		out = append(out, id)
	}
	return out, nil
}

// authData is the authenticator data: the relying party id's hash, the flags, the counter, and for a new credential
// the attested credential data (WebAuthn Level 3, section 6.1).
func authData(rpID string, flags byte, counter uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, counter)
	return append(out, attested...)
}

// The CBOR that mimic writes: heads, byte and text strings, and maps of them (RFC 8949).
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n)) //nolint:gosec // mimic writes no CBOR item of 4 GiB or more
	}
}

func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

// coseKey is the COSE_Key of a P-256 public key for ES256 (RFC 9053), in CTAP2's canonical order.
func coseKey(point []byte) []byte {
	out := cborHead(5, 5)
	out = append(out, 0x01, 0x02) // kty: EC2
	out = append(out, 0x03, 0x26) // alg: -7, ES256
	out = append(out, 0x20, 0x01) // crv: P-256
	out = append(out, 0x21)       // x
	out = append(out, cborBytes(point[1:33])...)
	out = append(out, 0x22) // y
	return append(out, cborBytes(point[33:65])...)
}

// attestationNone is the attestation object of format "none": fmt, attStmt and authData, in canonical key order.
func attestationNone(ad []byte) []byte {
	out := cborHead(5, 3)
	out = append(out, cborText("fmt")...)
	out = append(out, cborText("none")...)
	out = append(out, cborText("attStmt")...)
	out = append(out, cborHead(5, 0)...)
	out = append(out, cborText("authData")...)
	return append(out, cborBytes(ad)...)
}

// makeCredential answers navigator.credentials.create for the plugged keychain.
func (s *Server) makeCredential(p *plug, fail, origin, host string, raw json.RawMessage) (map[string]any, *credential, *webauthnError) {
	var o pkCreateOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, nil, refused(http.StatusBadRequest, "TypeError", "publicKey: the creation options in their JSON form")
	}
	rpID, werr := rpIDOf(o.RP.ID, host)
	if werr != nil {
		return nil, nil, werr
	}
	challenge, werr := challengeOf(o.Challenge)
	if werr != nil {
		return nil, nil, werr
	}
	user, err := b64(o.User.ID)
	if err != nil || len(user) == 0 || len(user) > 64 {
		return nil, nil, refused(http.StatusBadRequest, "TypeError", "user.id: 1 to 64 bytes in base64url")
	}
	if !slices.ContainsFunc(o.PubKeyCredParams, func(c struct {
		Type string `json:"type"`
		Alg  int    `json:"alg"`
	}) bool {
		return c.Type == "public-key" && c.Alg == coseES256
	}) {
		return nil, nil, refused(http.StatusBadRequest, "NotSupportedError", "pubKeyCredParams: mimic makes ES256 (-7) only")
	}
	exclude, werr := ids(o.ExcludeCredentials)
	if werr != nil {
		return nil, nil, werr
	}
	chain := keychainKey(p.tenant.cfg.path(), p.identity)
	for _, c := range s.pk.list(chain) {
		if c.RPID == rpID && slices.ContainsFunc(exclude, func(id []byte) bool { return bytes.Equal(id, c.ID) }) {
			return nil, nil, refused(http.StatusConflict, "InvalidStateError", "the plugged keychain already holds an excluded credential for %s", rpID)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	ecdhKey, err := key.PublicKey.ECDH()
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	point := ecdhKey.Bytes()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	sealed, err := s.keys.sealPasskey(chain, id, der)
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	c := &credential{ID: id, RPID: rpID, UserHandle: user, UserName: cut(o.User.Name, 255), Created: s.now(), Public: point, sealed: sealed}

	attested := append([]byte{}, passkeyAAGUID...)
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(id))) //nolint:gosec // a credential id is 32 bytes
	attested = append(attested, id...)
	attested = append(attested, coseKey(point)...)
	hashed := rpID
	if fail == failWrongRP {
		hashed = "wrong-rp." + rpID
	}
	ad := authData(hashed, p.flags|flagAT, 0, attested)
	cd := clientData("webauthn.create", challenge, origin)
	if err := s.pk.add(chain, c); err != nil {
		s.log.Error("mimic: the keychains' file", "error", err.Error())
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	return map[string]any{
		"id": enc(id), "rawId": enc(id), "type": "public-key", "authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": enc(cd), "attestationObject": enc(attestationNone(ad)), "authenticatorData": enc(ad),
			"transports": []string{"internal"}, "publicKey": enc(spki), "publicKeyAlgorithm": coseES256,
		},
		"clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": true}},
	}, c, nil
}

// getAssertion answers navigator.credentials.get with the credential the person chose, else the newest credential of the
// plugged keychain for the relying party.
func (s *Server) getAssertion(p *plug, fail, origin, host string, raw json.RawMessage, chosen []byte) (map[string]any, *credential, *webauthnError) {
	var o pkGetOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, nil, refused(http.StatusBadRequest, "TypeError", "publicKey: the request options in their JSON form")
	}
	rpID, werr := rpIDOf(o.RPID, host)
	if werr != nil {
		return nil, nil, werr
	}
	challenge, werr := challengeOf(o.Challenge)
	if werr != nil {
		return nil, nil, werr
	}
	allow, werr := ids(o.AllowCredentials)
	if werr != nil {
		return nil, nil, werr
	}
	if chosen != nil {
		if len(allow) > 0 && !slices.ContainsFunc(allow, func(id []byte) bool { return bytes.Equal(id, chosen) }) {
			return nil, nil, refused(http.StatusForbidden, "NotAllowedError", "the chosen passkey is not one that the page allows")
		}
		allow = [][]byte{chosen}
	}
	chain := keychainKey(p.tenant.cfg.path(), p.identity)
	c, ok, err := s.pk.pick(chain, rpID, allow)
	if err != nil {
		s.log.Error("mimic: the keychains' file", "error", err.Error())
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	if !ok {
		return nil, nil, refused(http.StatusForbidden, "NotAllowedError", "the plugged keychain holds no passkey for %s that the page allows", rpID)
	}
	der, err := s.keys.openPasskey(chain, c.ID, c.sealed)
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	counter, hashed := c.Counter, rpID
	switch fail {
	case failCounterBack:
		if counter > 1 {
			counter -= 2
		} else {
			counter = 0
		}
	case failWrongRP:
		hashed = "wrong-rp." + rpID
	}
	ad := authData(hashed, p.flags, counter, nil)
	cd := clientData("webauthn.get", challenge, origin)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, nil, refused(http.StatusInternalServerError, "UnknownError", "internal error")
	}
	c.Counter = counter
	return map[string]any{
		"id": enc(c.ID), "rawId": enc(c.ID), "type": "public-key", "authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON": enc(cd), "authenticatorData": enc(ad), "signature": enc(sig), "userHandle": enc(c.UserHandle),
		},
		"clientExtensionResults": map[string]any{},
	}, &c, nil
}

// jsonBody checks that a request that changes state is JSON: a cross-site form cannot send that type, and a cross-site
// script that does must pass a preflight that mimic never answers.
func jsonBody(r *http.Request) bool {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && t == "application/json"
}

// readJSON reads a JSON body of at most limit bytes with no unknown top-level key.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("one JSON value only")
	}
	return nil
}

// pkSession is the session of a passkey API request: passkeys on, a session, and JSON when the request changes state.
func (s *Server) pkSession(w http.ResponseWriter, r *http.Request) (*session, bool) {
	if s.pk == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "passkeys_off", "error_description": passkeysOff})
		return nil, false
	}
	ses := s.sessionOf(r)
	if ses == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no_session", "error_description": "no session at mimic: sign in, or hand over a token at POST /session"})
		return nil, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodDelete && !jsonBody(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "invalid_request", "error_description": "a JSON body (Content-Type: application/json)"})
		return nil, false
	}
	return ses, true
}

func (s *Server) passkeyRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /passkeys/hosts", s.handlePKHosts)
	m.HandleFunc("GET /passkeys/extension.zip", s.handleExtensionZip)
	m.HandleFunc("POST /passkeys/create", func(w http.ResponseWriter, r *http.Request) { s.handlePKCeremony(w, r, true) })
	m.HandleFunc("POST /passkeys/get", func(w http.ResponseWriter, r *http.Request) { s.handlePKCeremony(w, r, false) })
	m.HandleFunc("GET /passkeys/plug", s.handlePKPlugged)
	m.HandleFunc("DELETE /passkeys/plug", s.handlePKUnplug)
	m.HandleFunc("PUT /passkeys/settings", s.handlePKSettings)
	m.HandleFunc("GET /passkeys", s.pagePasskeys)
	m.HandleFunc("POST /passkeys", s.pagePasskeysPost)
	for p, t := range s.tenants {
		m.HandleFunc("GET "+p+"/passkeys/{identity}", t.handlePKList)
		m.HandleFunc("POST "+p+"/passkeys/{identity}/plug", t.handlePKPlug)
		m.HandleFunc("DELETE "+p+"/passkeys/{identity}/{credential}", t.handlePKDelete)
	}
}

// handlePKHosts answers the allow-list, which the connector reads to know where to take over WebAuthn calls.
func (s *Server) handlePKHosts(w http.ResponseWriter, _ *http.Request) {
	if s.pk == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "passkeys_off", "error_description": passkeysOff})
		return
	}
	type host struct {
		Host      string   `json:"host"`
		Paths     []string `json:"paths,omitempty"`
		WholeHost bool     `json:"whole_host,omitempty"`
		Tenants   []string `json:"tenants,omitempty"`
	}
	out := make([]host, 0, len(s.pk.cfg.Hosts))
	for _, h := range s.pk.cfg.Hosts {
		out = append(out, host(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

// handlePKCeremony answers a page's create or get, carried by the connector.
func (s *Server) handlePKCeremony(w http.ResponseWriter, r *http.Request, create bool) {
	ses, ok := s.pkSession(w, r)
	if !ok {
		return
	}
	var req pkRequest
	if err := readJSON(w, r, 64<<10, &req); err != nil || len(req.PublicKey) == 0 {
		refused(http.StatusBadRequest, "TypeError", "a body of origin, url and publicKey").write(w)
		return
	}
	entry, err := s.pk.allowed(req.Origin, req.URL)
	if err != nil {
		s.log.Info("mimic: refused, a passkey request off the allow-list", "origin", cut(req.Origin, 255), "page", pageForLog(req.URL),
			"reason", err.Error(), "sluis_sub", ses.Sub, "via", ses.Via)
		refused(http.StatusForbidden, "SecurityError", "%v", err).write(w)
		return
	}
	host := entry.Host
	p := s.pk.plugOf(ses, s.now())
	if p == nil {
		s.log.Info("mimic: refused, a passkey request with no keychain plugged in", "origin", req.Origin, "sluis_sub", ses.Sub, "via", ses.Via)
		refused(http.StatusConflict, "NotAllowedError", "no keychain is plugged into this session: plug one in at /passkeys").write(w)
		return
	}
	if !p.tenant.cfg.mayUseKeychains(ses.Groups) {
		s.log.Info("mimic: refused, the subject may not act in this tenant", "tenant", p.tenant.cfg.path(), "sluis_sub", ses.Sub)
		refused(http.StatusForbidden, "NotAllowedError", "the subject may not act as an identity of this tenant").write(w)
		return
	}
	// The host's tenants: a keychain of a tenant the host is not bound to makes and uses no passkey there, whatever the
	// session may otherwise do. This is the control; the connector's own checks are a filter.
	if !entry.admits(p.tenant.cfg.path()) {
		s.log.Info("mimic: refused, the keychain's tenant is not bound to this host", "tenant", p.tenant.cfg.path(), "identity", p.identity,
			"rp_id", host, "page", pageForLog(req.URL), "sluis_sub", ses.Sub, "via", ses.Via)
		refused(http.StatusForbidden, "NotAllowedError", "the plugged keychain's tenant %s is not bound to %s", p.tenant.cfg.path(), host).write(w)
		return
	}
	ceremony := "get"
	if create {
		ceremony = "create"
	}
	var chosen []byte
	if !create {
		var werr *webauthnError
		chosen, werr = chosenOf(req.Credential)
		if werr != nil {
			werr.write(w)
			return
		}
		// A person picks a passkey as on a real device when the keychain holds more than one for the page. A CI job
		// gets the newest, as before. Asking takes no planned failure: that waits for the answer that signs.
		if chosen == nil && ses.Via == viaPerson {
			if list := s.choices(p, host, req.PublicKey); len(list) > 1 {
				s.log.Info("mimic: passkey choice asked", "tenant", p.tenant.cfg.path(), "identity", p.identity, "rp_id", host,
					"choices", len(list), "sluis_sub", ses.Sub, "via", ses.Via)
				writeJSON(w, http.StatusMultipleChoices, map[string]any{"error": "choose",
					"error_description": "the keychain holds more than one passkey for this page: pick one", "choices": list})
				return
			}
		}
	}
	fail := s.pk.takeFail(ses)
	if fail == failCancel || fail == failTimeout {
		s.log.Info("mimic: passkey request failed on purpose", "tenant", p.tenant.cfg.path(), "identity", p.identity, "ceremony", ceremony,
			"failure", fail, "rp_id", host, "sluis_sub", ses.Sub, "via", ses.Via)
		refused(http.StatusForbidden, "NotAllowedError", "the %s was refused on purpose (%s)", ceremony, fail).write(w)
		return
	}
	var (
		out  map[string]any
		c    *credential
		werr *webauthnError
	)
	if create {
		out, c, werr = s.makeCredential(p, fail, req.Origin, host, req.PublicKey)
	} else {
		out, c, werr = s.getAssertion(p, fail, req.Origin, host, req.PublicKey, chosen)
	}
	if werr != nil {
		s.log.Info("mimic: refused, a passkey "+ceremony, "tenant", p.tenant.cfg.path(), "identity", p.identity, "rp_id", host,
			"error", werr.name, "reason", werr.desc, "sluis_sub", ses.Sub, "via", ses.Via)
		werr.write(w)
		return
	}
	event := "mimic: passkey signed"
	if create {
		event = "mimic: passkey made"
	}
	s.log.Info(event, "tenant", p.tenant.cfg.path(), "identity", p.identity, "credential", enc(c.ID), "rp_id", c.RPID,
		"flags", flagNames(p.flags), "counter", c.Counter, "failure", fail, "page", pageForLog(req.URL), "sluis_sub", ses.Sub, "via", ses.Via)
	writeJSON(w, http.StatusOK, out)
}

// chosenOf reads the passkey a person picked: none, or a credential id in base64url.
func chosenOf(raw string) ([]byte, *webauthnError) {
	if raw == "" {
		return nil, nil
	}
	id, err := b64(raw)
	if err != nil || len(id) == 0 || len(id) > 1023 {
		return nil, refused(http.StatusBadRequest, "TypeError", "credential: the id of a passkey of the list, in base64url")
	}
	return id, nil
}

// choices is the list a person picks from for a get: the plugged keychain's passkeys for the page's relying party, among
// those the page allows. Options that do not parse give no list: the get itself refuses them.
func (s *Server) choices(p *plug, host string, raw json.RawMessage) []pkChoice {
	var o pkGetOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil
	}
	rpID, werr := rpIDOf(o.RPID, host)
	if werr != nil {
		return nil
	}
	allow, werr := ids(o.AllowCredentials)
	if werr != nil {
		return nil
	}
	var out []pkChoice
	for _, c := range s.pk.candidates(keychainKey(p.tenant.cfg.path(), p.identity), rpID, allow) {
		out = append(out, pkChoice{ID: enc(c.ID), UserName: c.UserName, Created: c.Created.UTC()})
	}
	return out
}

func flagNames(f byte) string {
	var out []string
	for _, x := range []struct {
		bit  byte
		name string
	}{{flagUP, "UP"}, {flagUV, "UV"}, {flagBE, "BE"}, {flagBS, "BS"}} {
		if f&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return strings.Join(out, ",")
}

type pkFlags struct {
	UP bool `json:"up"`
	UV bool `json:"uv"`
	BE bool `json:"be"`
	BS bool `json:"bs"`
}

func (f pkFlags) bits() byte {
	var b byte
	for _, x := range []struct {
		on  bool
		bit byte
	}{{f.UP, flagUP}, {f.UV, flagUV}, {f.BE, flagBE}, {f.BS, flagBS}} {
		if x.on {
			b |= x.bit
		}
	}
	return b
}

func flagsOf(b byte) pkFlags {
	return pkFlags{UP: b&flagUP != 0, UV: b&flagUV != 0, BE: b&flagBE != 0, BS: b&flagBS != 0}
}

func plugJSON(p *plug) map[string]any {
	return map[string]any{"tenant": p.tenant.cfg.path(), "identity": p.identity, "flags": flagsOf(p.flags), "fail": p.fail}
}

func (s *Server) handlePKPlugged(w http.ResponseWriter, r *http.Request) {
	ses, ok := s.pkSession(w, r)
	if !ok {
		return
	}
	p := s.pk.plugOf(ses, s.now())
	if p == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_plugged", "error_description": "no keychain is plugged into this session"})
		return
	}
	writeJSON(w, http.StatusOK, plugJSON(p))
}

func (s *Server) handlePKUnplug(w http.ResponseWriter, r *http.Request) {
	ses, ok := s.pkSession(w, r)
	if !ok {
		return
	}
	s.unplug(ses)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) unplug(ses *session) {
	if p := s.pk.plugOf(ses, s.now()); p != nil {
		s.log.Info("mimic: keychain unplugged", "tenant", p.tenant.cfg.path(), "identity", p.identity, "sluis_sub", ses.Sub, "via", ses.Via)
	}
	s.pk.setPlug(ses, nil, s.now())
}

// handlePKSettings sets the flags of the next answers and a one-shot failure of the next one.
func (s *Server) handlePKSettings(w http.ResponseWriter, r *http.Request) {
	ses, ok := s.pkSession(w, r)
	if !ok {
		return
	}
	var in struct {
		Flags *pkFlags `json:"flags"`
		Fail  string   `json:"fail"`
	}
	if err := readJSON(w, r, 4<<10, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "a body of flags and fail"})
		return
	}
	p, err := s.settings(ses, in.Flags, in.Fail)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, plugJSON(p))
}

func (s *Server) settings(ses *session, flags *pkFlags, fail string) (*plug, error) {
	if fail != "" && !slices.Contains(passkeyFailures, fail) {
		return nil, fmt.Errorf("fail: one of %v, or empty", passkeyFailures)
	}
	p := s.pk.plugOf(ses, s.now())
	if p == nil {
		return nil, errors.New("no keychain is plugged into this session")
	}
	if flags != nil {
		p.flags = flags.bits()
	}
	p.fail = fail
	s.pk.setPlug(ses, p, s.now())
	s.log.Info("mimic: passkey settings set", "tenant", p.tenant.cfg.path(), "identity", p.identity, "flags", flagNames(p.flags),
		"failure", p.fail, "sluis_sub", ses.Sub, "via", ses.Via)
	return p, nil
}

// pkAccess checks a keychain request: passkeys on, a session, the tenant's act-as group, and the identity.
func (t *tenant) pkAccess(w http.ResponseWriter, r *http.Request) (*session, *Identity, bool) {
	ses, ok := t.s.pkSession(w, r)
	if !ok {
		return nil, nil, false
	}
	if !t.cfg.mayUseKeychains(ses.Groups) {
		t.s.log.Info("mimic: refused, the subject may not act in this tenant", "tenant", t.cfg.path(), "sluis_sub", ses.Sub)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "access_denied", "error_description": "the subject may not act as an identity of this tenant"})
		return nil, nil, false
	}
	id := t.identity(r.PathValue("identity"))
	if id == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "error_description": "no such identity in this tenant"})
		return nil, nil, false
	}
	return ses, id, true
}

// handlePKPlug plugs an identity's keychain into the session: the passkeys the connector's requests use from now on.
func (t *tenant) handlePKPlug(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.pkAccess(w, r)
	if !ok {
		return
	}
	p := t.plug(ses, id)
	writeJSON(w, http.StatusOK, plugJSON(p))
}

func (t *tenant) plug(ses *session, id *Identity) *plug {
	p := &plug{tenant: t, identity: id.Username, flags: flagUP | flagUV}
	t.s.pk.setPlug(ses, p, t.s.now())
	t.s.log.Info("mimic: keychain plugged in", "tenant", t.cfg.path(), "identity", id.Username, "sluis_sub", ses.Sub, "via", ses.Via)
	return p
}

type pkCredentialJSON struct {
	ID         string `json:"id"`
	RPID       string `json:"rp_id"`
	UserHandle string `json:"user_handle"`
	UserName   string `json:"user_name"`
	Counter    uint32 `json:"counter"`
	Created    string `json:"created"`
	PublicKey  string `json:"public_key"` // the uncompressed P-256 point, base64url
	AAGUID     string `json:"aaguid"`
}

func credentialJSON(c credential) pkCredentialJSON {
	return pkCredentialJSON{ID: enc(c.ID), RPID: c.RPID, UserHandle: enc(c.UserHandle), UserName: c.UserName, Counter: c.Counter,
		Created: c.Created.UTC().Format(time.RFC3339), PublicKey: enc(c.Public), AAGUID: enc(passkeyAAGUID)}
}

// handlePKList lists the credentials of an identity's keychain: ids and public keys, never a private key.
func (t *tenant) handlePKList(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.pkAccess(w, r)
	if !ok {
		return
	}
	out := []pkCredentialJSON{}
	for _, c := range t.s.pk.list(keychainKey(t.cfg.path(), id.Username)) {
		out = append(out, credentialJSON(c))
	}
	t.s.log.Info("mimic: keychain listed", "tenant", t.cfg.path(), "identity", id.Username, "credentials", len(out), "sluis_sub", ses.Sub, "via", ses.Via)
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (t *tenant) handlePKDelete(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.pkAccess(w, r)
	if !ok {
		return
	}
	cid, err := b64(r.PathValue("credential"))
	gone := false
	if err == nil {
		if gone, err = t.deleteCredential(ses, id, cid); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "internal error"})
			return
		}
	}
	if !gone {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "error_description": "no such credential in this keychain"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteCredential deletes a credential of the identity's keychain and says whether it was there. The error is the
// keychains' file's: the credential is then still there, and the caller answers a server error, not a deletion.
func (t *tenant) deleteCredential(ses *session, id *Identity, cid []byte) (bool, error) {
	gone, err := t.s.pk.remove(keychainKey(t.cfg.path(), id.Username), cid)
	if err != nil {
		t.s.log.Error("mimic: the keychains' file", "error", err.Error())
		return false, err
	}
	if !gone {
		return false, nil
	}
	t.s.log.Info("mimic: passkey deleted", "tenant", t.cfg.path(), "identity", id.Username, "credential", enc(cid), "sluis_sub", ses.Sub, "via", ses.Via)
	return true, nil
}

// cut shortens a string to n bytes for a log line.
// pageForLog is a page URL as the log may hold it: the origin and the path, with no query and no fragment. A page of
// a sign-in carries a session code and a tab id there, and the log holds no code of anyone's.
func pageForLog(page string) string {
	if i := strings.IndexAny(page, "?#"); i >= 0 {
		page = page[:i]
	}
	return cut(page, 512)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
