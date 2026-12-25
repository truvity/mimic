package mimic

import (
	"crypto/hmac"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"sort"
)

// The passkey page (ADR 0057, "The web page that controls them"): which keychain is plugged into the person's session,
// the flags and a failure of the next answers, the plugged keychain's credentials, and the identities the person may
// plug in. It follows 0056's page rules: escaped output, no script, a strict content security policy, and a token
// bound to the session on every POST.

var passkeyPage = template.Must(template.New("passkeys").Parse(mailPageHead + `<h1>Passkeys</h1>
<p>The browser extension carries an allowed page's passkey calls here: <a href="/passkeys/extension.zip">download it</a>, unzip it, and load the folder at chrome://extensions with the developer mode on. On its options page, grant the hosts below.</p>
<p>mimic signs only for these hosts:</p>
<ul>
{{- range .Hosts}}
<li>{{.Host}}{{if .WholeHost}}, every page{{else}}, under {{range $i, $p := .Paths}}{{if $i}}, {{end}}{{$p}}{{end}}{{end}}{{if .Tenants}}, for the keychains of {{range $i, $t := .Tenants}}{{if $i}}, {{end}}{{$t}}{{end}}{{else if .WholeHost}}, for the keychains of every tenant{{end}}</li>
{{- end}}
</ul>
{{- if .Plug}}
<h2>Plugged in: {{.Plug.Identity}} of {{.Plug.Tenant}}</h2>
<form method="post" action="/passkeys">
<input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="action" value="settings">
<fieldset><legend>Flags of the next answers</legend>
<label><input type="checkbox" name="up" value="1"{{if .Flags.UP}} checked{{end}}> UP</label>
<label><input type="checkbox" name="uv" value="1"{{if .Flags.UV}} checked{{end}}> UV</label>
<label><input type="checkbox" name="be" value="1"{{if .Flags.BE}} checked{{end}}> BE</label>
<label><input type="checkbox" name="bs" value="1"{{if .Flags.BS}} checked{{end}}> BS</label>
</fieldset>
<label>Fail the next answer: <select name="fail"><option value="">no</option>
{{- range .Failures}}<option value="{{.}}"{{if eq . $.Fail}} selected{{end}}>{{.}}</option>{{end}}</select></label>
<button type="submit">Set</button>
</form>
<form method="post" action="/passkeys"><input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="action" value="unplug"><button type="submit">Unplug</button></form>
<h3>Credentials</h3>
{{- if .Credentials}}
<table>
<thead><tr><th>Relying party</th><th>User</th><th>Counter</th><th>Made</th><th>Credential id</th><th></th></tr></thead>
<tbody>
{{- range .Credentials}}
<tr><td>{{.RPID}}</td><td>{{.UserName}}</td><td>{{.Counter}}</td><td>{{.Created}}</td><td><code>{{.ID}}</code></td>
<td><form method="post" action="/passkeys"><input type="hidden" name="token" value="{{$.Token}}"><input type="hidden" name="action" value="delete"><input type="hidden" name="credential" value="{{.ID}}"><button type="submit">Delete</button></form></td></tr>
{{- end}}
</tbody>
</table>
{{- else}}
<p>None yet. A page on an allowed host makes one when it registers a passkey.</p>
{{- end}}
{{- else}}
<p>No keychain is plugged into this session.</p>
{{- end}}
<h2>Keychains you may plug in</h2>
{{- range .Tenants}}
<h3>{{.Path}}</h3>
<ul>
{{- $t := .Path}}
{{- range .Identities}}
<li><form method="post" action="/passkeys"><input type="hidden" name="token" value="{{$.Token}}"><input type="hidden" name="action" value="plug"><input type="hidden" name="tenant" value="{{$t}}"><input type="hidden" name="identity" value="{{.Username}}"><button type="submit">Plug in {{.Username}}</button> ({{.Name}})</form></li>
{{- end}}
</ul>
{{- else}}
<p>None: your groups hold no tenant's act-as group.</p>
{{- end}}
<p>mimic is a test identity provider of development. It logs every passkey it makes or signs with with your name.</p>
</body>
</html>
`))

// pkToken is the token of the passkey page's forms for one session cookie.
func (k *keys) pkToken(sessionCookie string) string {
	return base64.RawURLEncoding.EncodeToString(mac(k.pkPage, "passkeys", sessionCookie))
}

// pageSession is the session of a page request; with no session, a GET goes to the sign-in at the stable sluis.
func (s *Server) pkPageSession(w http.ResponseWriter, r *http.Request) (*session, string, bool) {
	if s.pk == nil {
		http.Error(w, passkeysOff, http.StatusNotImplemented)
		return nil, "", false
	}
	ses := s.sessionOf(r)
	c, err := r.Cookie(SessionCookie)
	if ses == nil || err != nil {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login?"+url.Values{"next": {"/passkeys"}}.Encode(), http.StatusSeeOther)
		} else {
			http.Error(w, "no session at mimic", http.StatusForbidden)
		}
		return nil, "", false
	}
	return ses, c.Value, true
}

func (s *Server) pagePasskeys(w http.ResponseWriter, r *http.Request) {
	ses, cookie, ok := s.pkPageSession(w, r)
	if !ok {
		return
	}
	type tenantView struct {
		Path       string
		Identities []Identity
	}
	var tenants []tenantView
	for p, t := range s.tenants {
		if t.cfg.mayUseKeychains(ses.Groups) {
			tenants = append(tenants, tenantView{p, t.cfg.Identities})
		}
	}
	sort.Slice(tenants, func(i, j int) bool { return tenants[i].Path < tenants[j].Path })
	data := map[string]any{"Title": "passkeys", "Hosts": s.pk.cfg.Hosts, "Tenants": tenants, "Token": s.keys.pkToken(cookie),
		"Failures": passkeyFailures}
	if p := s.pk.plugOf(ses, s.now()); p != nil {
		var creds []pkCredentialJSON
		for _, c := range s.pk.list(keychainKey(p.tenant.cfg.path(), p.identity)) {
			creds = append(creds, credentialJSON(c))
		}
		data["Plug"] = map[string]string{"Tenant": p.tenant.cfg.path(), "Identity": p.identity}
		data["Flags"], data["Fail"], data["Credentials"] = flagsOf(p.flags), p.fail, creds
	}
	pageHeaders(w)
	_ = passkeyPage.Execute(w, data)
}

func (s *Server) pagePasskeysPost(w http.ResponseWriter, r *http.Request) {
	ses, cookie, ok := s.pkPageSession(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "a form", http.StatusBadRequest)
		return
	}
	f := r.PostForm
	got, _ := base64.RawURLEncoding.DecodeString(f.Get("token"))
	want, _ := base64.RawURLEncoding.DecodeString(s.keys.pkToken(cookie))
	if !hmac.Equal(got, want) {
		s.log.Info("mimic: refused, a passkey form without this session's token", "sluis_sub", ses.Sub)
		http.Error(w, "the form is not this session's", http.StatusForbidden)
		return
	}
	switch f.Get("action") {
	case "plug":
		t := s.tenants[f.Get("tenant")]
		if t == nil || !t.cfg.mayUseKeychains(ses.Groups) {
			http.Error(w, "you may not act as an identity of this tenant", http.StatusForbidden)
			return
		}
		id := t.identity(f.Get("identity"))
		if id == nil {
			http.Error(w, "no such identity in this tenant", http.StatusNotFound)
			return
		}
		t.plug(ses, id)
	case "unplug":
		s.unplug(ses)
	case "settings":
		flags := pkFlags{UP: f.Get("up") == "1", UV: f.Get("uv") == "1", BE: f.Get("be") == "1", BS: f.Get("bs") == "1"}
		if _, err := s.settings(ses, &flags, f.Get("fail")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	case "delete":
		p := s.pk.plugOf(ses, s.now())
		cid, err := b64(f.Get("credential"))
		gone := false
		if p != nil && err == nil {
			if gone, err = p.tenant.deleteCredential(ses, p.tenant.identity(p.identity), cid); err != nil {
				http.Error(w, "internal error: the passkey is not deleted", http.StatusInternalServerError)
				return
			}
		}
		if !gone {
			http.Error(w, "no such credential in the plugged keychain", http.StatusNotFound)
			return
		}
	default:
		http.Error(w, "action: plug, unplug, settings or delete", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/passkeys", http.StatusSeeOther)
}
