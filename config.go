package mimic

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Environment is the one environment mimic runs in (ADR 0054, decision 3).
const Environment = "devel"

// The profiles: each shapes the claims like its real counterpart.
const (
	ProfileEntra  = "entra"
	ProfileGoogle = "google"
)

// DefaultActAs is the act-as group of a tenant whose config names none: the five-segment grant name of the stable
// line (v1 ADR 0081), with the tenant's name as the customer.
func DefaultActAs(tenant string) string { return "devel:shared:keycloak:" + tenant + ":act-as" }

// Config is mimic's config file.
type Config struct {
	// Environment must be "devel"; New refuses anything else.
	Environment string `yaml:"environment"`
	// PublicURL is the address relying parties reach mimic at; each issuer is <PublicURL>/<profile>/<tenant>. HTTPS,
	// or HTTP on a loopback address for a test.
	PublicURL string `yaml:"public_url"`
	// Listen is the address the server listens on, such as 127.0.0.1:8080.
	Listen string `yaml:"listen"`
	// SessionTTL is how long a session cookie lasts. Default 1h, at most 12h.
	SessionTTL time.Duration `yaml:"session_ttl"`
	Keys       Keys          `yaml:"keys"`
	Sluis      Sluis         `yaml:"sluis"`
	// Mail is the mailbox feature (ADR 0057, "Virtual mailboxes"); it is off when Mail.MailpitURL is empty. It is not
	// a key of the file: ParseConfig reads it from the environment variable MailpitURLEnv, so a deployment turns the
	// mailboxes on beside a config file that an older mimic reads too.
	Mail    Mail     `yaml:"-"`
	Tenants []Tenant `yaml:"tenants"`
	// Passkeys turns on the virtual passkey keychains (ADR 0057, "Virtual passkey keychains"); they are off when the
	// key is absent.
	Passkeys *Passkeys `yaml:"passkeys"`
}

// Passkeys is where mimic answers WebAuthn requests with the passkeys of its keychains.
type Passkeys struct {
	// Hosts is the allow-list: the exact hosts mimic signs for, each the relying party id of its own pages. Never a
	// wildcard, never a parent domain.
	Hosts []PasskeyHost `yaml:"hosts"`
	// Store is the file the keychains are kept in, so that a restart keeps them: an absolute path on a volume that only
	// mimic writes. The private keys in it are sealed under the passkey key (keys.secret), as in memory, so a new
	// keys.secret makes the stored passkeys unusable. Empty: the keychains are in memory only, and a restart empties
	// them.
	Store string `yaml:"store"`
}

// PasskeyHost is one entry of the allow-list. It names its pages in one of two ways, and one only:
//   - Paths: the host is allowed only for pages under one of them, such as /realms/<realm>/. This is a primary host of
//     development whose listed realms are the only ones there that keep passkeys (the amendment of ADR 0057).
//   - WholeHost: the host is allowed for every page. It is allowed only for localhost and a `-test` host, which only
//     tests use. An entry that has neither is refused, so an empty or missing paths list never means "the whole host".
//
// Tenants binds the host to the tenants whose keychains may register and sign there, each as <profile>/<name>. An entry
// with paths must name at least one: a primary host belongs to one perimeter, and a keychain of another tenant must not
// make or use passkeys there. On a whole_host entry it is optional, and none means every tenant.
type PasskeyHost struct {
	Host      string   `yaml:"host" json:"host"`
	Paths     []string `yaml:"paths" json:"paths"`
	WholeHost bool     `yaml:"whole_host" json:"whole_host"`
	Tenants   []string `yaml:"tenants" json:"tenants"`
}

// admits says whether a keychain of the tenant at tenantPath (/<profile>/<name>) may register and sign on this host:
// a tenant the entry names, or any tenant on a whole_host entry that names none. An entry with paths that names none
// admits no tenant; Check refuses such an entry anyway.
func (h *PasskeyHost) admits(tenantPath string) bool {
	if len(h.Tenants) == 0 {
		return h.WholeHost
	}
	return slices.Contains(h.Tenants, strings.TrimPrefix(tenantPath, "/"))
}

// Mail is where mimic reads the mail that its tenants' test domains receive: the HTTP API of the Mailpit that is the
// installation's SMTP sink. mimic is that API's only client; nobody else reaches it.
type Mail struct {
	// MailpitURL is the base URL of Mailpit's HTTP API, such as http://mimic-mailpit.mimic.svc.cluster.local:8025.
	// Empty turns the mailboxes off, and their pages and API say so.
	MailpitURL string `yaml:"-"`
}

// MailpitURLEnv is the environment variable that holds Mail.MailpitURL; unset or empty turns the mailboxes off.
const MailpitURLEnv = "MIMIC_MAILPIT_URL"

// Enabled says whether the mailboxes are on.
func (m *Mail) Enabled() bool { return m.MailpitURL != "" }

// Keys are where mimic's own keys are. Each is a source: "file:<path>" or "env:<NAME>".
type Keys struct {
	// Signing is a PKCS#8 PEM private key, ECDSA P-256 (ES256) or RSA of 2048 bits or more (RS256).
	Signing string `yaml:"signing"`
	// Secret is at least 32 random bytes; the subject hash and the session cookie use keys derived from it.
	Secret string `yaml:"secret"`
}

// Sluis is the stable sluis that mimic is a relying party of.
type Sluis struct {
	// Issuer is the stable sluis's issuer URL; its discovery document is read from it.
	Issuer string `yaml:"issuer"`
	// ClientID is mimic's client at the stable sluis.
	ClientID string `yaml:"client_id"`
	// ClientSecret is a source of the client's secret; empty for a public client, which signs in with PKCE alone.
	ClientSecret string `yaml:"client_secret"`
	// Audience is the audience a CI job's token must carry; default ClientID.
	Audience string `yaml:"audience"`
	// Scopes are asked for at sign-in; default [openid].
	Scopes []string `yaml:"scopes"`
	// Algorithms are the signing algorithms accepted from the stable sluis; default [ES384].
	Algorithms []string `yaml:"algorithms"`
	// RequireAMR, when set, refuses a person's sign-in whose ID token has none of these `amr` values.
	RequireAMR []string `yaml:"require_amr"`
}

// Tenant is one issuer: a profile, a test domain, the group that may act as its identities, its clients and its
// identities.
type Tenant struct {
	Name    string `yaml:"name"`
	Profile string `yaml:"profile"`
	// Domain is the made-up test domain of the identities' e-mail, under .test or .example.
	Domain string `yaml:"domain"`
	// MailDomain is the test domain of the identities' mailboxes, under .test or .example; default Domain. Two
	// tenants may share one only when they share the act-as group, so a mailbox never shows mail to another group.
	MailDomain string `yaml:"mail_domain"`
	// ActAs is the sluis group whose holders may use this tenant's identities; default DefaultActAs(Name). It alone
	// admits a session to the tenant's sign-in: a code for an identity, which signs it in at the tenant's relying
	// parties (a staff realm, for example).
	ActAs string `yaml:"act_as"`
	// KeychainGroups are further sluis groups, beside ActAs, whose holders may use the identities' passkey keychains
	// and mailboxes, and nothing else: a code still needs ActAs, so such a caller never signs in at the tenant's
	// relying parties. It names one exception, such as the CI job of another team that tests passkeys on this tenant.
	// Empty by default: only ActAs.
	KeychainGroups []string   `yaml:"keychain_groups"`
	Clients        []Client   `yaml:"clients"`
	Identities     []Identity `yaml:"identities"`
}

// Client is a relying party of a tenant, such as a realm of the group's identity provider.
type Client struct {
	ID           string   `yaml:"id"`
	RedirectURIs []string `yaml:"redirect_uris"`
	// Secret is a source of the client's secret; empty for a public client, which must use PKCE (it always does).
	Secret string `yaml:"secret"`
}

// Identity is one fixed test identity.
type Identity struct {
	// Username names the identity; a CI job picks it as login_hint.
	Username string `yaml:"username"`
	// Email is the start of the address's local part; "+<tag>", the tag of the subject that acts as the identity, and
	// the tenant's domain follow it. Default Username; at most 51 characters.
	Email  string   `yaml:"email"`
	Name   string   `yaml:"name"`
	Groups []string `yaml:"groups"`
}

// Issuer is the path of a tenant's issuer under the public URL.
func (t *Tenant) path() string { return "/" + t.Profile + "/" + t.Name }

// maySignIn reports whether a session with these groups may get a code for the tenant's identities: only one that
// holds the tenant's act-as group, whatever keychain_groups lists. Callers have checked the session itself (the door)
// before they ask.
func (t *Tenant) maySignIn(groups []string) bool {
	return slices.Contains(groups, t.ActAs)
}

// mayUseKeychains reports whether a session with these groups may use the identities' passkey keychains and
// mailboxes: one that may sign in as them, or one that holds a group of the tenant's keychain_groups. Every other
// session is refused.
func (t *Tenant) mayUseKeychains(groups []string) bool {
	return t.maySignIn(groups) || slices.ContainsFunc(t.KeychainGroups, func(g string) bool { return slices.Contains(groups, g) })
}

// sameKeychainGroups says whether two tenants list the same keychain_groups, in any order.
func sameKeychainGroups(a, b *Tenant) bool {
	x, y := slices.Clone(a.KeychainGroups), slices.Clone(b.KeychainGroups)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// LoadConfig reads and checks a config file. Unknown keys are refused.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

// ParseConfig reads and checks a config document.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.Mail.MailpitURL = os.Getenv(MailpitURLEnv)
	if err := c.Check(); err != nil {
		return nil, err
	}
	return &c, nil
}

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	labelRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	clientRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	groupRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$`)
)

// maxEmail is the longest configured local part of an identity's e-mail: the address mimic sends adds "+" and the tag.
const maxEmail = mailLocalPart - 1 - emailTagLen

// testTLDs are the reserved top-level names a test domain may end in (RFC 2606 section 2, RFC 6761 section 6.2):
// no real customer's domain can be one of them.
var testTLDs = []string{"test", "example"}

// Check applies the defaults and refuses a config that mimic must not run with. An error names the field, never a
// secret.
func (c *Config) Check() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.Environment != Environment {
		bad("environment: mimic runs on %q only, and this config says %q", Environment, c.Environment)
	}
	if err := checkBaseURL(c.PublicURL); err != nil {
		bad("public_url: %v", err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	switch {
	case c.SessionTTL == 0:
		c.SessionTTL = time.Hour
	case c.SessionTTL < time.Minute || c.SessionTTL > 12*time.Hour:
		bad("session_ttl: between 1m and 12h")
	}
	for k, v := range map[string]string{"keys.signing": c.Keys.Signing, "keys.secret": c.Keys.Secret} {
		if err := checkSource(v); err != nil {
			bad("%s: %v", k, err)
		}
	}
	errs = append(errs, c.Sluis.check()...)
	if c.Mail.Enabled() {
		if err := checkMailpitURL(c.Mail.MailpitURL); err != nil {
			bad("%s: %v", MailpitURLEnv, err)
		}
	}
	if len(c.Tenants) == 0 {
		bad("tenants: at least one")
	}
	seen := map[string]bool{}
	for i := range c.Tenants {
		t := &c.Tenants[i]
		at := fmt.Sprintf("tenants[%d]", i)
		errs = append(errs, t.check(at)...)
		if seen[t.path()] {
			bad("%s: %s is declared twice", at, t.path())
		}
		seen[t.path()] = true
		for j := range c.Tenants[:i] {
			if o := &c.Tenants[j]; o.MailDomain == t.MailDomain && (o.ActAs != t.ActAs || !sameKeychainGroups(o, t)) {
				bad("%s.mail_domain: %s is the mail domain of tenants[%d] too, which has another act_as or keychain_groups", at, t.MailDomain, j)
			}
		}
	}
	if c.Passkeys != nil {
		errs = append(errs, c.Passkeys.check(seen)...)
	}
	return errors.Join(errs...)
}

var passkeyPathRE = regexp.MustCompile(`^/([A-Za-z0-9._~-]+/)+$`)

// check refuses an allow-list that mimic must not run with. tenants holds the path (/<profile>/<name>) of every tenant
// of the config, which an entry's tenants must name.
func (p *Passkeys) check(tenants map[string]bool) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if len(p.Hosts) == 0 {
		bad("passkeys.hosts: at least one")
	}
	if p.Store != "" && (!filepath.IsAbs(p.Store) || filepath.Clean(p.Store) != p.Store || strings.HasSuffix(p.Store, "/")) {
		bad("passkeys.store: %q is not the absolute path of a file", p.Store)
	}
	seen := map[string]bool{}
	for i, h := range p.Hosts {
		at := fmt.Sprintf("passkeys.hosts[%d]", i)
		if err := checkPasskeyHost(h.Host); err != nil {
			bad("%s.host: %v", at, err)
		}
		if seen[h.Host] {
			bad("%s.host: %q is listed twice", at, h.Host)
		}
		seen[h.Host] = true
		switch {
		case h.WholeHost && len(h.Paths) > 0:
			bad("%s: whole_host and paths are two ways to name the pages; give one", at)
		case h.WholeHost && !isTestHost(h.Host):
			bad("%s.whole_host: %q is not localhost or a `-test` host; list the paths of the pages instead", at, h.Host)
		case !h.WholeHost && len(h.Paths) == 0:
			bad("%s: give paths, or whole_host: true for localhost or a `-test` host (no paths never means the whole host)", at)
		}
		paths := map[string]bool{}
		for _, x := range h.Paths {
			if !passkeyPathRE.MatchString(x) || strings.Contains(x, "/../") || strings.Contains(x, "/./") || paths[x] {
				bad("%s.paths: %q is not a path that starts and ends with /, once", at, x)
			}
			paths[x] = true
		}
		if !h.WholeHost && len(h.Tenants) == 0 {
			bad("%s.tenants: a host with paths names the tenants whose keychains may sign there, as <profile>/<name>", at)
		}
		bound := map[string]bool{}
		for _, x := range h.Tenants {
			switch {
			case bound[x]:
				bad("%s.tenants: %q is listed twice", at, x)
			case !tenants["/"+x]:
				bad("%s.tenants: %q is not a tenant of this config, as <profile>/<name>", at, x)
			}
			bound[x] = true
		}
	}
	return errs
}

// The suffix list is the one place that says which hosts mimic may sign passkeys for. A host is on it when it is
//   - localhost;
//   - a `-test` host: a host of passkeyTestDomains with a label that ends in `-test`, such as
//     idp.devel-test.truvity.xyz (see isTestHost); or
//   - a host of passkeyHostSuffixes, the hub hosts of development: the suffix itself, or a host under it.
//
// mimic's connector, the browser extension, holds the same list in extension/policy.js, and the two are tested against
// the same table (testdata/passkey-policy.json). A host outside the list is refused by `mimic check` and by the
// extension, whatever the config says: the extension is installed in people's own browsers, and a config slip must not
// make it take over WebAuthn on a real site. A `-test` label alone is no marker, since anyone can register
// x-test.attacker.com: the label counts only under the group's own domains.
var (
	passkeyHostSuffixes = []string{"devel.truvity.xyz"}
	passkeyTestDomains  = []string{"truvity.xyz", "truvity.com"}
)

// underDomain says whether h is d itself or a host under it.
func underDomain(h, d string) bool { return h == d || strings.HasSuffix(h, "."+d) }

// isTestHost says whether h is localhost or a `-test` host: one of passkeyTestDomains with a label that ends in `-test`,
// such as idp.devel-test.truvity.xyz. The label is the marker of a host that only tests use.
func isTestHost(h string) bool {
	if h == "localhost" {
		return true
	}
	if !slices.ContainsFunc(passkeyTestDomains, func(d string) bool { return underDomain(h, d) }) {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if strings.HasSuffix(l, "-test") && len(l) > len("-test") {
			return true
		}
	}
	return false
}

// passkeyHostAllowed says whether h is on the suffix list: localhost, a `-test` host, or a host of passkeyHostSuffixes.
func passkeyHostAllowed(h string) bool {
	return isTestHost(h) || slices.ContainsFunc(passkeyHostSuffixes, func(s string) bool { return underDomain(h, s) })
}

// checkPasskeyHost takes localhost or an exact lower-case host name of two labels or more: no scheme, port, wildcard
// or IP address, since a relying party id is a host name. It must also be on the suffix list, passkeyHostSuffixes.
func checkPasskeyHost(h string) error {
	if h == "localhost" {
		return nil
	}
	if net.ParseIP(h) != nil {
		return fmt.Errorf("%q is an IP address, which cannot be a relying party id", h)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q is not a host name of two labels or more", h)
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("%q is not an exact lower-case host name (no wildcard, scheme or port)", h)
		}
	}
	if !passkeyHostAllowed(h) {
		return fmt.Errorf("%q is not on the suffix list: localhost, a `-test` host of %s, or a host of %s", h,
			strings.Join(passkeyTestDomains, " or "), strings.Join(passkeyHostSuffixes, ", "))
	}
	return nil
}

func (s *Sluis) check() []error {
	var errs []error
	if err := checkBaseURL(s.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("sluis.issuer: %w", err))
	}
	if !clientRE.MatchString(s.ClientID) {
		errs = append(errs, errors.New("sluis.client_id: a client id"))
	}
	if s.ClientSecret != "" {
		if err := checkSource(s.ClientSecret); err != nil {
			errs = append(errs, fmt.Errorf("sluis.client_secret: %w", err))
		}
	}
	if s.Audience == "" {
		s.Audience = s.ClientID
	}
	if len(s.Scopes) == 0 {
		s.Scopes = []string{"openid"}
	}
	if !slices.Contains(s.Scopes, "openid") {
		errs = append(errs, errors.New("sluis.scopes: must hold openid"))
	}
	if len(s.Algorithms) == 0 {
		s.Algorithms = []string{"ES384"}
	}
	for _, a := range s.Algorithms {
		if !slices.Contains(verifiable, a) {
			errs = append(errs, fmt.Errorf("sluis.algorithms: %q is not one of %v", a, verifiable))
		}
	}
	return errs
}

func (t *Tenant) check(at string) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(at+"."+format, a...)) }
	if !nameRE.MatchString(t.Name) {
		bad("name: lower-case letters, digits and -")
	}
	if t.Profile != ProfileEntra && t.Profile != ProfileGoogle {
		bad("profile: %q or %q", ProfileEntra, ProfileGoogle)
	}
	if err := checkTestDomain(t.Domain); err != nil {
		bad("domain: %v", err)
	}
	if t.MailDomain == "" {
		t.MailDomain = t.Domain
	}
	if err := checkTestDomain(t.MailDomain); err != nil {
		bad("mail_domain: %v", err)
	}
	if t.ActAs == "" {
		t.ActAs = DefaultActAs(t.Name)
	}
	if !groupRE.MatchString(t.ActAs) {
		bad("act_as: a group name")
	}
	named := map[string]bool{}
	for j, g := range t.KeychainGroups {
		if !groupRE.MatchString(g) || named[g] {
			bad("keychain_groups[%d]: a group name, once", j)
		}
		named[g] = true
	}
	if len(t.Clients) == 0 {
		bad("clients: at least one")
	}
	ids := map[string]bool{}
	for j, cl := range t.Clients {
		if !clientRE.MatchString(cl.ID) || ids[cl.ID] {
			bad("clients[%d].id: a client id, once", j)
		}
		ids[cl.ID] = true
		if len(cl.RedirectURIs) == 0 {
			bad("clients[%d].redirect_uris: at least one", j)
		}
		for _, r := range cl.RedirectURIs {
			if err := checkRedirect(r); err != nil {
				bad("clients[%d].redirect_uris: %v", j, err)
			}
		}
		if cl.Secret != "" {
			if err := checkSource(cl.Secret); err != nil {
				bad("clients[%d].secret: %v", j, err)
			}
		}
	}
	if len(t.Identities) == 0 {
		bad("identities: at least one")
	}
	users, mails := map[string]bool{}, map[string]bool{}
	for j := range t.Identities {
		id := &t.Identities[j]
		if !usernameRE.MatchString(id.Username) || users[id.Username] {
			bad("identities[%d].username: lower-case letters, digits, '.', '_' and '-', once", j)
		}
		users[id.Username] = true
		if id.Email == "" {
			id.Email = id.Username
		}
		if !usernameRE.MatchString(id.Email) || mails[id.Email] {
			bad("identities[%d].email: a local part of lower-case letters, digits, '.', '_' and '-', once", j)
		}
		mails[id.Email] = true
		// The address gets "+<tag>" (provider.go), and the whole local part stays within a mailbox's 64 bytes.
		if len(id.Email) > maxEmail {
			bad("identities[%d].email: at most %d characters (the username, when no email is given)", j, maxEmail)
		}
		if strings.TrimSpace(id.Name) == "" || len(id.Name) > 128 {
			bad("identities[%d].name: 1 to 128 characters", j)
		}
		for _, g := range id.Groups {
			if !groupRE.MatchString(g) {
				bad("identities[%d].groups: %q is not a group name", j, g)
			}
		}
	}
	return errs
}

// checkTestDomain refuses a domain that is not under a reserved test name, so a token never carries a real domain.
func checkTestDomain(d string) error {
	labels := strings.Split(d, ".")
	if len(labels) < 2 || !slices.Contains(testTLDs, labels[len(labels)-1]) {
		return fmt.Errorf("%q is not under a reserved test name (.test or .example)", d)
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("%q is not a lower-case domain name", d)
		}
	}
	return nil
}

// checkBaseURL takes an absolute HTTPS URL with no query or fragment, or HTTP on a loopback host for a test.
func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.HasSuffix(raw, "/") {
		return errors.New("an absolute URL with no query, fragment, user or trailing slash")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback(u.Hostname()):
	default:
		return errors.New("https, or http on a loopback address")
	}
	return nil
}

// checkMailpitURL takes the base URL of Mailpit's API: http or https on any host, since Mailpit runs beside mimic in
// the same installation and is reached over the cluster's own network; no query, fragment, user or trailing slash.
func checkMailpitURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.HasSuffix(raw, "/") {
		return errors.New("an absolute URL with no query, fragment, user or trailing slash")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("http or https")
	}
	return nil
}

func checkRedirect(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%q is not an absolute URL without a fragment", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return fmt.Errorf("%q: https, or http on a loopback address", raw)
	}
	return nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkSource takes "file:<path>" or "env:<NAME>".
func checkSource(s string) error {
	switch {
	case strings.HasPrefix(s, "file:") && len(s) > len("file:"):
	case strings.HasPrefix(s, "env:") && len(s) > len("env:"):
	default:
		return errors.New(`a source, "file:<path>" or "env:<NAME>"`)
	}
	return nil
}

// readSource reads a source. A trailing newline, as a tool writes one, is dropped. The value is never logged.
func readSource(s string) ([]byte, error) {
	var b []byte
	switch {
	case strings.HasPrefix(s, "file:"):
		var err error
		b, err = os.ReadFile(strings.TrimPrefix(s, "file:"))
		if err != nil {
			return nil, err
		}
	case strings.HasPrefix(s, "env:"):
		name := strings.TrimPrefix(s, "env:")
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			return nil, fmt.Errorf("the environment variable %s is not set", name)
		}
		b = []byte(v)
	default:
		return nil, checkSource(s)
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return nil, errors.New("the source is empty")
	}
	return b, nil
}
