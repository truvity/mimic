package mimic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// mimic reads the mail of its tenants' test domains from the HTTP API of Mailpit, the SMTP sink of the installation
// (ADR 0057, "Virtual mailboxes"). It uses three endpoints of Mailpit v1.34.0's API (its OpenAPI document,
// server/ui/api/v1/swagger.json at the tag v1.34.0):
//
//   - GET /api/v1/search?query=addressed:<address>&start=<n>&limit=<n>: the summaries of the messages that name the
//     address in To, From, Cc, Bcc or Reply-To, newest first (MessagesSummary);
//   - GET /api/v1/message/{ID}: one message, with its text and HTML bodies (Message);
//   - DELETE /api/v1/messages with the body {"IDs": [...]}: deletes those messages. Mailpit deletes every message
//     when the list is empty, so mimic never sends an empty one.
//
// Mailpit's search matches a substring ("addressed:alice@a.test" also finds "malice@a.test"), so mimic keeps only
// the messages whose To, Cc or Bcc holds the mailbox's address exactly, and checks the same of a message it reads or
// deletes by its ID. That check, not Mailpit's search, keeps one mailbox's mail out of another.
//
// Everything Mailpit answers is untrusted: it is the text of whoever sent the mail. Each answer is read up to a
// limit, each string is cut to a limit and made valid UTF-8, and a page shows it escaped, never as markup.

// The limits on what mimic reads from Mailpit and passes on.
const (
	mailListBody    = 4 << 20  // one search answer
	mailMessageBody = 16 << 20 // one message answer
	mailPage        = 100      // messages per search request
	mailScan        = 1000     // messages a clear looks through at most
	mailBodyText    = 1 << 20  // the text body, and the HTML body, each
	mailHeader      = 998      // a header value (RFC 5322 section 2.1.1)
	mailAddresses   = 50       // addresses per header
	mailLinks       = 100      // links of one message
	mailLink        = 4096     // one link
)

// errNotFound is a message that does not exist, or is not in the mailbox asked for; the two answer the same.
var errNotFound = errors.New("no such message in this mailbox")

// mailpit is a client of Mailpit's API.
type mailpit struct {
	base string
	http *http.Client
}

func newMailpit(base string) *mailpit {
	return &mailpit{base: base, http: &http.Client{
		Timeout: 10 * time.Second,
		// Mailpit's API does not redirect; a redirect is not followed anywhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// The shapes of Mailpit's answers, the fields mimic reads (definitions Address, MessageSummary, MessagesSummary and
// Message of the OpenAPI document). Other fields are ignored.
type (
	mpAddress struct {
		Name    string `json:"Name"`
		Address string `json:"Address"`
	}
	mpSummary struct {
		ID      string      `json:"ID"`
		From    *mpAddress  `json:"From"`
		To      []mpAddress `json:"To"`
		Cc      []mpAddress `json:"Cc"`
		Bcc     []mpAddress `json:"Bcc"`
		Subject string      `json:"Subject"`
		Created string      `json:"Created"`
		Size    uint64      `json:"Size"`
		Snippet string      `json:"Snippet"`
	}
	mpSummaries struct {
		Messages []mpSummary `json:"messages"`
	}
	mpMessage struct {
		ID        string      `json:"ID"`
		MessageID string      `json:"MessageID"`
		From      *mpAddress  `json:"From"`
		To        []mpAddress `json:"To"`
		Cc        []mpAddress `json:"Cc"`
		Bcc       []mpAddress `json:"Bcc"`
		ReplyTo   []mpAddress `json:"ReplyTo"`
		Subject   string      `json:"Subject"`
		Date      string      `json:"Date"`
		Size      uint64      `json:"Size"`
		Text      string      `json:"Text"`
		HTML      string      `json:"HTML"`
	}
)

// do sends one request and reads a JSON answer of at most limit bytes into v (when v is not nil).
func (m *mailpit) do(ctx context.Context, method, path string, q url.Values, body any, limit int64, v any) error {
	u := m.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd) //nolint:gosec // u is the operator's MIMIC_MAILPIT_URL and a fixed path of Mailpit's API
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	res, err := m.http.Do(req) //nolint:gosec // as above
	if err != nil {
		return fmt.Errorf("mailpit: %s %s: %w", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return fmt.Errorf("mailpit: %s %s: %w", method, path, err)
	}
	switch {
	case res.StatusCode == http.StatusNotFound:
		return errNotFound
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("mailpit: %s %s answered %d", method, path, res.StatusCode)
	case int64(len(b)) > limit:
		return fmt.Errorf("mailpit: %s %s answered more than %d bytes", method, path, limit)
	case v == nil:
		return nil
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("mailpit: %s %s: the answer does not parse", method, path)
	}
	return nil
}

// mailbox lists the messages of one address, newest first: at most max, from the first scan messages that Mailpit's
// search finds.
func (m *mailpit) mailbox(ctx context.Context, address string, maxN, scan int) ([]mpSummary, error) {
	var out []mpSummary
	for start := 0; start < scan && len(out) < maxN; start += mailPage {
		var page mpSummaries
		q := url.Values{"query": {"addressed:" + address}, "start": {fmt.Sprint(start)}, "limit": {fmt.Sprint(mailPage)}}
		if err := m.do(ctx, http.MethodGet, "/api/v1/search", q, nil, mailListBody, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Messages {
			if validMessageID(s.ID) && addressedTo(address, s.To, s.Cc, s.Bcc) && len(out) < maxN {
				out = append(out, s)
			}
		}
		if len(page.Messages) < mailPage {
			break
		}
	}
	return out, nil
}

// message reads one message of an address; errNotFound when it does not exist or is not that address's.
func (m *mailpit) message(ctx context.Context, address, id string) (*mpMessage, error) {
	if !validMessageID(id) {
		return nil, errNotFound
	}
	var msg mpMessage
	if err := m.do(ctx, http.MethodGet, "/api/v1/message/"+url.PathEscape(id), nil, nil, mailMessageBody, &msg); err != nil {
		return nil, err
	}
	if msg.ID != id || !addressedTo(address, msg.To, msg.Cc, msg.Bcc) {
		return nil, errNotFound
	}
	return &msg, nil
}

// remove deletes the messages of these IDs. It refuses an empty list, which Mailpit takes as "every message".
func (m *mailpit) remove(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return errors.New("mailpit: no message to delete")
	}
	for _, id := range ids {
		if !validMessageID(id) {
			return errors.New("mailpit: not a message ID")
		}
	}
	return m.do(ctx, http.MethodDelete, "/api/v1/messages", nil, map[string][]string{"IDs": ids}, 4<<10, nil)
}

var messageIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// validMessageID takes a Mailpit database ID, such as 4oRBnPtCXgAqZniRhzLNmS, and not "latest", which Mailpit reads
// as the newest message of all.
func validMessageID(id string) bool { return id != "latest" && messageIDRE.MatchString(id) }

// addressedTo says whether one of the lists holds the address exactly (ignoring case).
func addressedTo(address string, lists ...[]mpAddress) bool {
	for _, l := range lists {
		for _, a := range l {
			if strings.EqualFold(strings.TrimSpace(a.Address), address) {
				return true
			}
		}
	}
	return false
}

// clean makes an untrusted string safe to pass on: valid UTF-8, cut to at most n bytes on a rune boundary, and with
// no control character but tab and newline when multiline, or none at all when not.
func clean(s string, n int, multiline bool) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) > n {
		cut := n
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case multiline && (r == '\n' || r == '\t'):
			return r
		case r == '\r' && multiline:
			return -1
		case unicode.IsControl(r) || r == ' ' || r == ' ':
			if multiline {
				return -1
			}
			return ' '
		}
		return r
	}, s)
}

// Address is a mail address of a header.
type Address struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
}

func addresses(l []mpAddress) []Address {
	out := []Address{}
	for i, a := range l {
		if i == mailAddresses {
			break
		}
		out = append(out, address(a))
	}
	return out
}

func address(a mpAddress) Address {
	return Address{Name: clean(a.Name, mailHeader, false), Address: clean(a.Address, 320, false)}
}

// The links of a message: the href of each anchor of the HTML body, and each http or https URL of the text body.
var (
	hrefRE    = regexp.MustCompile(`(?i)<a\s[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))`)
	textURLRE = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `]+`)
)

// links extracts the http and https links of a message, in order and each once, such as the verify-email link of
// the group's identity provider. A link with a user, or of any other scheme (javascript:, data:, mailto:), is dropped.
func links(text, htmlBody string) []string {
	out, seen := []string{}, map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(html.UnescapeString(raw))
		raw = strings.TrimRight(raw, ".,;:!?)]}")
		if len(out) >= mailLinks || len(raw) > mailLink || seen[raw] || !webLink(raw) {
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}
	for _, m := range hrefRE.FindAllStringSubmatch(htmlBody, -1) {
		add(m[1] + m[2] + m[3])
	}
	for _, m := range textURLRE.FindAllString(text, -1) {
		add(m)
	}
	return out
}

// webLink takes an absolute http or https URL with a host and no user, and nothing else.
func webLink(raw string) bool {
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}
