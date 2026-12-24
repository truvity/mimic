package mimic

import (
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The virtual mailboxes (ADR 0057, "Virtual mailboxes"). Each fixed identity of a tenant has, for each subject that
// uses it, one mailbox, <the local part of its `email` claim for that subject>@<the tenant's mail domain>, so the mail
// that a realm sends to a brokered identity lands in the mailbox of the caller who signed in as it. Every other address at the tenant's mail
// domain has a mailbox too, the catch-all: a test that registers a new user at a realm, under an address of its own
// such as <run-id>@<mail domain>, reads that user's mail there. mimic reads the mail from Mailpit (mailpit.go) and
// serves it under the tenant's issuer path, to a session that holds the tenant's act-as group, as the authorization
// endpoint does:
//
//	GET    <issuer>/mailboxes/{identity}/messages        the messages, newest first (JSON)
//	DELETE <issuer>/mailboxes/{identity}/messages        clears the mailbox
//	GET    <issuer>/mailboxes/{identity}/messages/{id}   one message: headers, text, HTML and links (JSON)
//	DELETE <issuer>/mailboxes/{identity}/messages/{id}   deletes it
//	GET    <issuer>/addresses/{address}/messages         the same four for any address at the tenant's mail domain
//	DELETE <issuer>/addresses/{address}/messages
//	GET    <issuer>/addresses/{address}/messages/{id}
//	DELETE <issuer>/addresses/{address}/messages/{id}
//	GET    <issuer>/mail                                 the page of the tenant's mailboxes
//	GET    <issuer>/mail/{mailbox}                       the page of one mailbox: an identity, or an address
//	GET    <issuer>/mail/{mailbox}/{id}                  the page of one message
//	POST   <issuer>/mail/{mailbox}/delete                the page's delete or clear, with the session's token
//
// A username never holds an '@', so a page's {mailbox} is an address when it holds one and an identity when not.
//
// A tenant never sees another's mail: the tenant comes from the path, the session must hold its act-as group, the
// identity must be the tenant's own or the address must be at the tenant's own mail domain, and a message is shown or
// deleted only when its To, Cc or Bcc holds the mailbox's exact address. Each read, delete and refusal is logged with
// the real subject, as a code is.

// mailboxOf is the address of an identity's mailbox for one subject of the stable sluis.
func (t *tenant) mailboxOf(id *Identity, sluisSub string) string {
	return t.localPart(id, sluisSub) + "@" + t.cfg.MailDomain
}

// mailbox is one mailbox of a tenant: a fixed identity's, or the catch-all mailbox of one address.
type mailbox struct {
	address  string    // the mailbox's address, its domain the tenant's mail domain
	identity *Identity // the fixed identity, or nil for an address of the catch-all
	key      string    // its name in a page's path: the identity's username, or the address
}

func (t *tenant) identityMailbox(id *Identity, sluisSub string) mailbox {
	return mailbox{address: t.mailboxOf(id, sluisSub), identity: id, key: id.Username}
}

// The local part of a catch-all address: a conservative subset of RFC 5321's dot-atom (section 4.1.2), letters,
// digits, '_', '+' and '-' in atoms joined by single dots, at most 64 bytes (section 4.5.3.1.1). It leaves out the
// atom characters that mean something in a URL path or in Mailpit's search ('/', '?', '%', '#', quotes and more).
var localPartRE = regexp.MustCompile(`^[A-Za-z0-9_+-]+(\.[A-Za-z0-9_+-]+)*$`)

const mailLocalPart = 64

// addressMailbox takes an address of the catch-all: <local part>@<the tenant's mail domain>, the domain exactly the
// tenant's, ignoring case, so neither a subdomain nor a longer name of it. The address comes back in lower case.
func (t *tenant) addressMailbox(raw string) (mailbox, bool) {
	local, domain, ok := strings.Cut(raw, "@")
	if !ok || len(local) > mailLocalPart || !localPartRE.MatchString(local) || !strings.EqualFold(domain, t.cfg.MailDomain) {
		return mailbox{}, false
	}
	a := strings.ToLower(local) + "@" + t.cfg.MailDomain
	return mailbox{address: a, key: a}, true
}

// mailboxNamed resolves a page's {mailbox}: an address when it holds an '@', which no username does, else an identity.
func (t *tenant) mailboxNamed(name, sluisSub string) (mailbox, bool) {
	if strings.Contains(name, "@") {
		return t.addressMailbox(name)
	}
	if id := t.identity(name); id != nil {
		return t.identityMailbox(id, sluisSub), true
	}
	return mailbox{}, false
}

// refuseAddress logs a refused catch-all address, cut and cleaned, as it is whatever the caller sent.
func (t *tenant) refuseAddress(ses *session, raw string) {
	t.s.log.Info("mimic: refused, not an address at this tenant's mail domain", "tenant", t.cfg.path(),
		"address", clean(raw, 320, false), "mail_domain", t.cfg.MailDomain, "sluis_sub", ses.Sub, "via", ses.Via)
}

// mailMessage is a message as mimic's API answers it.
type mailMessage struct {
	ID        string    `json:"id"`
	Mailbox   string    `json:"mailbox"`
	MessageID string    `json:"message_id,omitempty"`
	From      *Address  `json:"from,omitempty"`
	To        []Address `json:"to"`
	Cc        []Address `json:"cc"`
	ReplyTo   []Address `json:"reply_to"`
	Subject   string    `json:"subject"`
	Date      string    `json:"date,omitempty"`
	Size      uint64    `json:"size"`
	Text      string    `json:"text"`
	HTML      string    `json:"html"`
	Links     []string  `json:"links"`
	Truncated bool      `json:"truncated"`
}

// mailSummary is a message of a mailbox's list.
type mailSummary struct {
	ID       string    `json:"id"`
	From     *Address  `json:"from,omitempty"`
	To       []Address `json:"to"`
	Subject  string    `json:"subject"`
	Received string    `json:"received,omitempty"`
	Size     uint64    `json:"size"`
	Snippet  string    `json:"snippet"`
}

func summaryOf(s mpSummary) mailSummary {
	out := mailSummary{
		ID: s.ID, To: addresses(s.To), Subject: clean(s.Subject, mailHeader, false), Received: timestamp(s.Created),
		Size: s.Size, Snippet: clean(s.Snippet, 512, false),
	}
	if s.From != nil {
		a := address(*s.From)
		out.From = &a
	}
	return out
}

func messageOf(mailbox string, m *mpMessage) mailMessage {
	out := mailMessage{
		ID: m.ID, Mailbox: mailbox, MessageID: clean(m.MessageID, mailHeader, false), To: addresses(m.To),
		Cc: addresses(m.Cc), ReplyTo: addresses(m.ReplyTo), Subject: clean(m.Subject, mailHeader, false),
		Date: timestamp(m.Date), Size: m.Size, Text: clean(m.Text, mailBodyText, true), HTML: clean(m.HTML, mailBodyText, true),
		Truncated: len(m.Text) > mailBodyText || len(m.HTML) > mailBodyText,
	}
	if m.From != nil {
		a := address(*m.From)
		out.From = &a
	}
	out.Links = links(out.Text, out.HTML)
	return out
}

// timestamp passes on an RFC 3339 time of Mailpit's, in UTC, or nothing.
func timestamp(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Server) mailRoutes(m *http.ServeMux, p string, t *tenant) {
	for _, base := range []string{p + "/mailboxes/{identity}", p + "/addresses/{address}"} {
		m.HandleFunc("GET "+base+"/messages", t.apiList)
		m.HandleFunc("DELETE "+base+"/messages", t.apiClear)
		m.HandleFunc("GET "+base+"/messages/{id}", t.apiRead)
		m.HandleFunc("DELETE "+base+"/messages/{id}", t.apiDelete)
	}
	m.HandleFunc("GET "+p+"/mail", t.pageMailboxes)
	m.HandleFunc("GET "+p+"/mail/{mailbox}", t.pageMailbox)
	m.HandleFunc("GET "+p+"/mail/{mailbox}/{id}", t.pageMessage)
	m.HandleFunc("POST "+p+"/mail/{mailbox}/delete", t.pageDelete)
}

const mailOff = "the mailboxes are off: the environment variable " + MailpitURLEnv + " is not set"

// mailError answers an API request with a JSON error.
func mailError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// apiAccess checks an API request: the mailboxes are on, there is a session, it holds the tenant's act-as group,
// and the path names an identity of the tenant, or an address at the tenant's mail domain. It answers the request
// itself when one fails.
func (t *tenant) apiAccess(w http.ResponseWriter, r *http.Request) (*session, mailbox, bool) {
	if t.s.mail == nil {
		mailError(w, http.StatusNotImplemented, "mail_off", mailOff)
		return nil, mailbox{}, false
	}
	ses := t.s.sessionOf(r)
	if ses == nil {
		mailError(w, http.StatusUnauthorized, "no_session", "no session at mimic: sign in, or hand over a token at POST /session")
		return nil, mailbox{}, false
	}
	if !t.cfg.mayUseKeychains(ses.Groups) {
		t.s.log.Info("mimic: refused, the subject may not read this tenant's mail", "tenant", t.cfg.path(), "sluis_sub", ses.Sub, "via", ses.Via)
		mailError(w, http.StatusForbidden, "access_denied", "the subject may not act as an identity of this tenant")
		return nil, mailbox{}, false
	}
	if raw := r.PathValue("address"); raw != "" {
		b, ok := t.addressMailbox(raw)
		if !ok {
			t.refuseAddress(ses, raw)
			mailError(w, http.StatusNotFound, "not_found", "not an address at this tenant's mail domain")
			return nil, mailbox{}, false
		}
		return ses, b, true
	}
	id := t.identity(r.PathValue("identity"))
	if id == nil {
		mailError(w, http.StatusNotFound, "not_found", "no such identity in this tenant")
		return nil, mailbox{}, false
	}
	return ses, t.identityMailbox(id, ses.Sub), true
}

// sinkFailed answers a request that Mailpit could not serve.
func (t *tenant) sinkFailed(w http.ResponseWriter, err error, page bool) {
	if errors.Is(err, errNotFound) {
		if page {
			http.Error(w, "no such message in this mailbox", http.StatusNotFound)
		} else {
			mailError(w, http.StatusNotFound, "not_found", errNotFound.Error())
		}
		return
	}
	t.s.log.Warn("mimic: the mail sink failed", "tenant", t.cfg.path(), "error", err)
	if page {
		http.Error(w, "the mail sink cannot be read", http.StatusBadGateway)
	} else {
		mailError(w, http.StatusBadGateway, "mail_sink", "the mail sink cannot be read")
	}
}

// auditMail logs a list, read, delete or clear of a mailbox: the tenant, the identity (none for the catch-all), the
// mailbox's address and the real subject.
func (t *tenant) auditMail(event string, ses *session, b mailbox, args ...any) {
	identity := ""
	if b.identity != nil {
		identity = b.identity.Username
	}
	t.s.log.Info("mimic: "+event, append([]any{"tenant", t.cfg.path(), "identity", identity, "mailbox", b.address,
		"catch_all", b.identity == nil, "sluis_sub", ses.Sub, "via", ses.Via}, args...)...)
}

func (t *tenant) apiList(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	list, err := t.s.mail.mailbox(r.Context(), b.address, mailPage, mailScan)
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	out := make([]mailSummary, 0, len(list))
	for _, m := range list {
		out = append(out, summaryOf(m))
	}
	t.auditMail("mailbox listed", ses, b, "messages", len(out))
	writeJSON(w, http.StatusOK, map[string]any{"mailbox": b.address, "messages": out})
}

func (t *tenant) apiRead(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	m, err := t.s.mail.message(r.Context(), b.address, r.PathValue("id"))
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	t.auditMail("mail read", ses, b, "message", m.ID)
	writeJSON(w, http.StatusOK, messageOf(b.address, m))
}

func (t *tenant) apiDelete(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	if err := t.deleteOne(r, ses, b, r.PathValue("id")); err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *tenant) apiClear(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	n, err := t.clear(r, ses, b)
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mailbox": b.address, "deleted": n})
}

// deleteOne deletes a message of the mailbox, after checking that it is the mailbox's.
func (t *tenant) deleteOne(r *http.Request, ses *session, b mailbox, msgID string) error {
	m, err := t.s.mail.message(r.Context(), b.address, msgID)
	if err != nil {
		return err
	}
	if err := t.s.mail.remove(r.Context(), []string{m.ID}); err != nil {
		return err
	}
	t.auditMail("mail deleted", ses, b, "message", m.ID)
	return nil
}

// clear deletes every message of the mailbox that a search finds, up to mailScan.
func (t *tenant) clear(r *http.Request, ses *session, b mailbox) (int, error) {
	list, err := t.s.mail.mailbox(r.Context(), b.address, mailScan, mailScan)
	if err != nil {
		return 0, err
	}
	ids := make([]string, 0, len(list))
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	if len(ids) > 0 {
		if err := t.s.mail.remove(r.Context(), ids); err != nil {
			return 0, err
		}
	}
	t.auditMail("mailbox cleared", ses, b, "messages", len(ids))
	return len(ids), nil
}

// The pages. Each is plain HTML from html/template, which escapes every value it writes, with a content security
// policy that loads nothing, runs no script and cannot be framed. A message's HTML body is shown as escaped source,
// never as markup, and its links are listed as text and anchors of http and https only.

const mailPageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mimic: {{.Title}}</title>
</head>
<body>
`

const mailPageFoot = `<p>mimic is a test identity provider of development. It logs every read and delete of a mailbox with your name.</p>
</body>
</html>
`

var (
	mailboxesPage = template.Must(template.New("mailboxes").Parse(mailPageHead + `<h1>Mailboxes of {{.Issuer}}</h1>
<ul>
{{- range .Boxes}}
<li><a href="{{.Href}}">{{.Name}} ({{.Address}})</a></li>
{{- end}}
</ul>
<p>Every other address at {{.Domain}} has a mailbox too: open {{.Self}}/&lt;address&gt;.</p>
` + mailPageFoot))

	mailboxPage = template.Must(template.New("mailbox").Parse(mailPageHead + `<h1>{{.Address}}</h1>
<p><a href="{{.Back}}">All mailboxes</a></p>
{{- if .Messages}}
<table>
<thead><tr><th>Received</th><th>From</th><th>Subject</th><th></th></tr></thead>
<tbody>
{{- range .Messages}}
<tr><td>{{.Received}}</td><td>{{with .From}}{{.Address}}{{end}}</td><td><a href="{{$.Self}}/{{.ID}}">{{if .Subject}}{{.Subject}}{{else}}(no subject){{end}}</a></td>
<td><form method="post" action="{{$.Delete}}"><input type="hidden" name="token" value="{{$.Token}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit">Delete</button></form></td></tr>
{{- end}}
</tbody>
</table>
<form method="post" action="{{.Delete}}"><input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="all" value="1"><button type="submit">Delete all</button></form>
{{- else}}
<p>No mail.</p>
{{- end}}
` + mailPageFoot))

	messagePage = template.Must(template.New("message").Parse(mailPageHead + `<h1>{{if .M.Subject}}{{.M.Subject}}{{else}}(no subject){{end}}</h1>
<p><a href="{{.Back}}">{{.M.Mailbox}}</a></p>
<dl>
<dt>From</dt><dd>{{with .M.From}}{{.Name}} &lt;{{.Address}}&gt;{{end}}</dd>
<dt>To</dt><dd>{{range .M.To}}{{.Name}} &lt;{{.Address}}&gt; {{end}}</dd>
{{- if .M.Cc}}<dt>Cc</dt><dd>{{range .M.Cc}}{{.Name}} &lt;{{.Address}}&gt; {{end}}</dd>{{end}}
<dt>Date</dt><dd>{{.M.Date}}</dd>
<dt>Message-ID</dt><dd>{{.M.MessageID}}</dd>
</dl>
{{- if .M.Truncated}}<p>The message is longer than mimic shows; it is cut.</p>{{end}}
<h2>Links</h2>
{{- if .M.Links}}
<ul>
{{- range .M.Links}}
<li><a href="{{.}}" rel="noopener noreferrer" target="_blank">{{.}}</a></li>
{{- end}}
</ul>
{{- else}}
<p>No links.</p>
{{- end}}
<h2>Text</h2>
<pre>{{.M.Text}}</pre>
{{- if .M.HTML}}
<details><summary>HTML source</summary>
<pre>{{.M.HTML}}</pre>
</details>
{{- end}}
<form method="post" action="{{.Delete}}"><input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="id" value="{{.M.ID}}"><button type="submit">Delete</button></form>
` + mailPageFoot))
)

// mailToken is the token of a mailbox page's forms for one session cookie, one tenant and one mailbox: an identity's
// username, or an address of the catch-all.
func (k *keys) mailToken(sessionCookie, tenant, mailbox string) string {
	return base64.RawURLEncoding.EncodeToString(mac(k.mail, "mail", sessionCookie, tenant, mailbox))
}

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

// pageAccess checks a page request as apiAccess does an API request. With no session, a GET goes to the sign-in at
// the stable sluis and comes back. one is false for the page of all mailboxes.
func (t *tenant) pageAccess(w http.ResponseWriter, r *http.Request, one bool) (*session, mailbox, bool) {
	if t.s.mail == nil {
		http.Error(w, mailOff, http.StatusNotImplemented)
		return nil, mailbox{}, false
	}
	ses := t.s.sessionOf(r)
	if ses == nil {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login?"+url.Values{"next": {r.URL.Path}}.Encode(), http.StatusSeeOther)
		} else {
			http.Error(w, "no session at mimic", http.StatusForbidden)
		}
		return nil, mailbox{}, false
	}
	if !t.cfg.mayUseKeychains(ses.Groups) {
		t.s.log.Info("mimic: refused, the subject may not read this tenant's mail", "tenant", t.cfg.path(), "sluis_sub", ses.Sub, "via", ses.Via)
		http.Error(w, "you may not act as an identity of this tenant", http.StatusForbidden)
		return nil, mailbox{}, false
	}
	if !one {
		return ses, mailbox{}, true
	}
	name := r.PathValue("mailbox")
	b, ok := t.mailboxNamed(name, ses.Sub)
	if !ok {
		if strings.Contains(name, "@") {
			t.refuseAddress(ses, name)
			http.Error(w, "not an address at this tenant's mail domain", http.StatusNotFound)
		} else {
			http.Error(w, "no such identity in this tenant", http.StatusNotFound)
		}
		return nil, mailbox{}, false
	}
	return ses, b, true
}

func (t *tenant) pageMailboxes(w http.ResponseWriter, r *http.Request) {
	ses, _, ok := t.pageAccess(w, r, false)
	if !ok {
		return
	}
	type box struct{ Href, Name, Address string }
	data := struct {
		Title, Issuer, Domain, Self string
		Boxes                       []box
	}{Title: "mailboxes", Issuer: t.issuer, Domain: t.cfg.MailDomain, Self: t.cfg.path() + "/mail"}
	for i := range t.cfg.Identities {
		id := &t.cfg.Identities[i]
		data.Boxes = append(data.Boxes, box{Href: t.cfg.path() + "/mail/" + url.PathEscape(id.Username), Name: id.Name, Address: t.mailboxOf(id, ses.Sub)})
	}
	pageHeaders(w)
	_ = mailboxesPage.Execute(w, data)
}

func (t *tenant) pageMailbox(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	list, err := t.s.mail.mailbox(r.Context(), b.address, mailPage, mailScan)
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	c, _ := r.Cookie(SessionCookie)
	self := t.cfg.path() + "/mail/" + url.PathEscape(b.key)
	data := struct {
		Title, Address, Back, Self, Delete, Token string
		Messages                                  []mailSummary
	}{
		Title: b.address, Address: b.address, Back: t.cfg.path() + "/mail", Self: self, Delete: self + "/delete",
		Token: t.s.keys.mailToken(c.Value, t.cfg.path(), b.key),
	}
	for _, m := range list {
		data.Messages = append(data.Messages, summaryOf(m))
	}
	t.auditMail("mailbox listed", ses, b, "messages", len(list))
	pageHeaders(w)
	_ = mailboxPage.Execute(w, data)
}

func (t *tenant) pageMessage(w http.ResponseWriter, r *http.Request) {
	ses, b, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	m, err := t.s.mail.message(r.Context(), b.address, r.PathValue("id"))
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	c, _ := r.Cookie(SessionCookie)
	back := t.cfg.path() + "/mail/" + url.PathEscape(b.key)
	data := struct {
		Title, Back, Delete, Token string
		M                          mailMessage
	}{
		Title: "message", Back: back, Delete: back + "/delete", Token: t.s.keys.mailToken(c.Value, t.cfg.path(), b.key),
		M: messageOf(b.address, m),
	}
	t.auditMail("mail read", ses, b, "message", m.ID)
	pageHeaders(w)
	_ = messagePage.Execute(w, data)
}

// pageDelete takes the delete or clear form of a mailbox page. It checks the form's token against the request's own
// session cookie, so a page on another site cannot delete a person's mail.
func (t *tenant) pageDelete(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "the form does not parse", http.StatusBadRequest)
		return
	}
	ses, b, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	c, _ := r.Cookie(SessionCookie)
	got, err := base64.RawURLEncoding.DecodeString(r.PostForm.Get("token"))
	want, _ := base64.RawURLEncoding.DecodeString(t.s.keys.mailToken(c.Value, t.cfg.path(), b.key))
	if err != nil || !hmac.Equal(got, want) {
		t.s.log.Info("mimic: refused, a mail delete without this session's token", "tenant", t.cfg.path(), "sluis_sub", ses.Sub)
		http.Error(w, "token: the form does not belong to this session; open the mailbox again", http.StatusForbidden)
		return
	}
	switch msgID := r.PostForm.Get("id"); {
	case r.PostForm.Get("all") == "1":
		_, err = t.clear(r, ses, b)
	case msgID != "":
		err = t.deleteOne(r, ses, b, msgID)
	default:
		http.Error(w, "id or all: required", http.StatusBadRequest)
		return
	}
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	http.Redirect(w, r, t.cfg.path()+"/mail/"+url.PathEscape(b.key), http.StatusSeeOther)
}
