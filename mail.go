package mimic

import (
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// The virtual mailboxes (ADR 0057, "Virtual mailboxes"). Each fixed identity of a tenant has one mailbox,
// <its e-mail local part>@<the tenant's mail domain>: the same local part as the identity's `email` claim, so the mail
// that a realm sends to a brokered identity lands in that identity's mailbox. mimic reads the mail from Mailpit
// (mailpit.go) and serves it under the tenant's issuer path, to a session that holds the tenant's act-as group, as
// the authorization endpoint does:
//
//	GET    <issuer>/mailboxes/{identity}/messages        the messages, newest first (JSON)
//	DELETE <issuer>/mailboxes/{identity}/messages        clears the mailbox
//	GET    <issuer>/mailboxes/{identity}/messages/{id}   one message: headers, text, HTML and links (JSON)
//	DELETE <issuer>/mailboxes/{identity}/messages/{id}   deletes it
//	GET    <issuer>/mail                                 the page of the tenant's mailboxes
//	GET    <issuer>/mail/{identity}                      the page of one mailbox
//	GET    <issuer>/mail/{identity}/{id}                 the page of one message
//	POST   <issuer>/mail/{identity}/delete               the page's delete or clear, with the session's token
//
// A tenant never sees another's mail: the tenant comes from the path, the session must hold its act-as group, the
// identity must be the tenant's own, and a message is shown or deleted only when its To, Cc or Bcc holds the
// mailbox's exact address. Each read, delete and refusal is logged with the real subject, as a code is.

// mailboxOf is the address of an identity's mailbox.
func (t *tenant) mailboxOf(id *Identity) string { return id.Email + "@" + t.cfg.MailDomain }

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
	m.HandleFunc("GET "+p+"/mailboxes/{identity}/messages", t.apiList)
	m.HandleFunc("DELETE "+p+"/mailboxes/{identity}/messages", t.apiClear)
	m.HandleFunc("GET "+p+"/mailboxes/{identity}/messages/{id}", t.apiRead)
	m.HandleFunc("DELETE "+p+"/mailboxes/{identity}/messages/{id}", t.apiDelete)
	m.HandleFunc("GET "+p+"/mail", t.pageMailboxes)
	m.HandleFunc("GET "+p+"/mail/{identity}", t.pageMailbox)
	m.HandleFunc("GET "+p+"/mail/{identity}/{id}", t.pageMessage)
	m.HandleFunc("POST "+p+"/mail/{identity}/delete", t.pageDelete)
}

const mailOff = "the mailboxes are off: the environment variable " + MailpitURLEnv + " is not set"

// mailError answers an API request with a JSON error.
func mailError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// apiAccess checks an API request: the mailboxes are on, there is a session, it holds the tenant's act-as group,
// and the path names an identity of the tenant. It answers the request itself when one fails.
func (t *tenant) apiAccess(w http.ResponseWriter, r *http.Request) (*session, *Identity, bool) {
	if t.s.mail == nil {
		mailError(w, http.StatusNotImplemented, "mail_off", mailOff)
		return nil, nil, false
	}
	ses := t.s.sessionOf(r)
	if ses == nil {
		mailError(w, http.StatusUnauthorized, "no_session", "no session at mimic: sign in, or hand over a token at POST /session")
		return nil, nil, false
	}
	if !slices.Contains(ses.Groups, t.cfg.ActAs) {
		t.s.log.Info("mimic: refused, the subject may not read this tenant's mail", "tenant", t.cfg.path(), "sluis_sub", ses.Sub, "via", ses.Via)
		mailError(w, http.StatusForbidden, "access_denied", "the subject may not act as an identity of this tenant")
		return nil, nil, false
	}
	id := t.identity(r.PathValue("identity"))
	if id == nil {
		mailError(w, http.StatusNotFound, "not_found", "no such identity in this tenant")
		return nil, nil, false
	}
	return ses, id, true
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

func (t *tenant) auditMail(event string, ses *session, id *Identity, args ...any) {
	t.s.log.Info("mimic: "+event, append([]any{"tenant", t.cfg.path(), "identity", id.Username, "mailbox", t.mailboxOf(id),
		"sluis_sub", ses.Sub, "via", ses.Via}, args...)...)
}

func (t *tenant) apiList(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	box := t.mailboxOf(id)
	list, err := t.s.mail.mailbox(r.Context(), box, mailPage, mailScan)
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	out := make([]mailSummary, 0, len(list))
	for _, m := range list {
		out = append(out, summaryOf(m))
	}
	t.auditMail("mailbox listed", ses, id, "messages", len(out))
	writeJSON(w, http.StatusOK, map[string]any{"mailbox": box, "messages": out})
}

func (t *tenant) apiRead(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	box := t.mailboxOf(id)
	m, err := t.s.mail.message(r.Context(), box, r.PathValue("id"))
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	t.auditMail("mail read", ses, id, "message", m.ID)
	writeJSON(w, http.StatusOK, messageOf(box, m))
}

func (t *tenant) apiDelete(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	if err := t.deleteOne(r, ses, id, r.PathValue("id")); err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *tenant) apiClear(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.apiAccess(w, r)
	if !ok {
		return
	}
	n, err := t.clear(r, ses, id)
	if err != nil {
		t.sinkFailed(w, err, false)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mailbox": t.mailboxOf(id), "deleted": n})
}

// deleteOne deletes a message of the mailbox, after checking that it is the mailbox's.
func (t *tenant) deleteOne(r *http.Request, ses *session, id *Identity, msgID string) error {
	m, err := t.s.mail.message(r.Context(), t.mailboxOf(id), msgID)
	if err != nil {
		return err
	}
	if err := t.s.mail.remove(r.Context(), []string{m.ID}); err != nil {
		return err
	}
	t.auditMail("mail deleted", ses, id, "message", m.ID)
	return nil
}

// clear deletes every message of the mailbox that a search finds, up to mailScan.
func (t *tenant) clear(r *http.Request, ses *session, id *Identity) (int, error) {
	list, err := t.s.mail.mailbox(r.Context(), t.mailboxOf(id), mailScan, mailScan)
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
	t.auditMail("mailbox cleared", ses, id, "messages", len(ids))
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

// mailToken is the token of a mailbox page's forms for one session cookie, one tenant and one identity.
func (k *keys) mailToken(sessionCookie, tenant, identity string) string {
	return base64.RawURLEncoding.EncodeToString(mac(k.mail, "mail", sessionCookie, tenant, identity))
}

func pageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

// pageAccess checks a page request as apiAccess does an API request. With no session, a GET goes to the sign-in at
// the stable sluis and comes back. identity is false for the page of all mailboxes.
func (t *tenant) pageAccess(w http.ResponseWriter, r *http.Request, identity bool) (*session, *Identity, bool) {
	if t.s.mail == nil {
		http.Error(w, mailOff, http.StatusNotImplemented)
		return nil, nil, false
	}
	ses := t.s.sessionOf(r)
	if ses == nil {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login?"+url.Values{"next": {r.URL.Path}}.Encode(), http.StatusSeeOther)
		} else {
			http.Error(w, "no session at mimic", http.StatusForbidden)
		}
		return nil, nil, false
	}
	if !slices.Contains(ses.Groups, t.cfg.ActAs) {
		t.s.log.Info("mimic: refused, the subject may not read this tenant's mail", "tenant", t.cfg.path(), "sluis_sub", ses.Sub, "via", ses.Via)
		http.Error(w, "you may not act as an identity of this tenant", http.StatusForbidden)
		return nil, nil, false
	}
	if !identity {
		return ses, nil, true
	}
	id := t.identity(r.PathValue("identity"))
	if id == nil {
		http.Error(w, "no such identity in this tenant", http.StatusNotFound)
		return nil, nil, false
	}
	return ses, id, true
}

func (t *tenant) pageMailboxes(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := t.pageAccess(w, r, false); !ok {
		return
	}
	type box struct{ Href, Name, Address string }
	data := struct {
		Title, Issuer string
		Boxes         []box
	}{Title: "mailboxes", Issuer: t.issuer}
	for i := range t.cfg.Identities {
		id := &t.cfg.Identities[i]
		data.Boxes = append(data.Boxes, box{Href: t.cfg.path() + "/mail/" + url.PathEscape(id.Username), Name: id.Name, Address: t.mailboxOf(id)})
	}
	pageHeaders(w)
	_ = mailboxesPage.Execute(w, data)
}

func (t *tenant) pageMailbox(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	box := t.mailboxOf(id)
	list, err := t.s.mail.mailbox(r.Context(), box, mailPage, mailScan)
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	c, _ := r.Cookie(SessionCookie)
	self := t.cfg.path() + "/mail/" + url.PathEscape(id.Username)
	data := struct {
		Title, Address, Back, Self, Delete, Token string
		Messages                                  []mailSummary
	}{
		Title: box, Address: box, Back: t.cfg.path() + "/mail", Self: self, Delete: self + "/delete",
		Token: t.s.keys.mailToken(c.Value, t.cfg.path(), id.Username),
	}
	for _, m := range list {
		data.Messages = append(data.Messages, summaryOf(m))
	}
	t.auditMail("mailbox listed", ses, id, "messages", len(list))
	pageHeaders(w)
	_ = mailboxPage.Execute(w, data)
}

func (t *tenant) pageMessage(w http.ResponseWriter, r *http.Request) {
	ses, id, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	box := t.mailboxOf(id)
	m, err := t.s.mail.message(r.Context(), box, r.PathValue("id"))
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	c, _ := r.Cookie(SessionCookie)
	back := t.cfg.path() + "/mail/" + url.PathEscape(id.Username)
	data := struct {
		Title, Back, Delete, Token string
		M                          mailMessage
	}{
		Title: "message", Back: back, Delete: back + "/delete", Token: t.s.keys.mailToken(c.Value, t.cfg.path(), id.Username),
		M: messageOf(box, m),
	}
	t.auditMail("mail read", ses, id, "message", m.ID)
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
	ses, id, ok := t.pageAccess(w, r, true)
	if !ok {
		return
	}
	c, _ := r.Cookie(SessionCookie)
	got, err := base64.RawURLEncoding.DecodeString(r.PostForm.Get("token"))
	want, _ := base64.RawURLEncoding.DecodeString(t.s.keys.mailToken(c.Value, t.cfg.path(), id.Username))
	if err != nil || !hmac.Equal(got, want) {
		t.s.log.Info("mimic: refused, a mail delete without this session's token", "tenant", t.cfg.path(), "sluis_sub", ses.Sub)
		http.Error(w, "token: the form does not belong to this session; open the mailbox again", http.StatusForbidden)
		return
	}
	switch msgID := r.PostForm.Get("id"); {
	case r.PostForm.Get("all") == "1":
		_, err = t.clear(r, ses, id)
	case msgID != "":
		err = t.deleteOne(r, ses, id, msgID)
	default:
		http.Error(w, "id or all: required", http.StatusBadRequest)
		return
	}
	if err != nil {
		t.sinkFailed(w, err, true)
		return
	}
	http.Redirect(w, r, t.cfg.path()+"/mail/"+url.PathEscape(id.Username), http.StatusSeeOther)
}
