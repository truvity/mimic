package mimic_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/mimic"
	"github.com/truvity/mimic/mimictest"
)

// ChromiumEnv names the Chromium that TestTheExtensionInHeadlessChromium starts. It must be Chromium, not branded
// Chrome: Chrome ignores --load-extension since version 137. `just browser` sets it.
const ChromiumEnv = "MIMIC_CHROMIUM"

// rpPage is the relying party of the browser test, served by the test on mimic's own origin, so that its calls of
// mimic's API are same-origin. It waits until the extension has taken over navigator.credentials (the worker registers
// its scripts once it has read the allow-list, which may be after the first load), hands over the CI token, plugs in
// the keychain of the tenant that the host is bound to, registers and signs in, then plugs in a keychain of a tenant
// that the host is not bound to and registers again. It posts what it saw and opens a page off the allow-list.
const rpPage = `<!doctype html>
<meta charset="utf-8">
<title>relying party</title>
<script>
const native = (f) => /\[native code\]/.test(Function.prototype.toString.call(f));
const post = (path, body) => fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
(async () => {
  const tries = Number(new URLSearchParams(location.search).get("try") || 0);
  if (native(navigator.credentials.create)) {
    if (tries < 60) {
      setTimeout(() => location.replace("/rp/?try=" + (tries + 1)), 250);
      return;
    }
    await post("/rp/result", {step: "run", error: "the extension did not take over navigator.credentials on an allowed page"});
    return;
  }
  const out = {step: "run", tries};
  try {
    const cfg = await (await fetch("/rp/config")).json();
    out.session = (await fetch("/session", {method: "POST", headers: {Authorization: "Bearer " + cfg.token}})).status;
    const plug = async (tenant) => (await post(tenant + "/passkeys/" + cfg.identity + "/plug", {})).status;
    const challenge = new Uint8Array(32).fill(7);
    const options = (user) => ({publicKey: {
      rp: {name: "RP"},
      user: {id: new TextEncoder().encode(user), name: user, displayName: user},
      challenge,
      pubKeyCredParams: [{type: "public-key", alg: -7}],
    }});
    out.plug_bound = await plug(cfg.bound);
    const made = await navigator.credentials.create(options("user-1"));
    out.made_is_credential = made instanceof PublicKeyCredential;
    out.create = made.toJSON();
    const got = await navigator.credentials.get({publicKey: {challenge, rpId: location.hostname,
      allowCredentials: [{type: "public-key", id: made.rawId}]}});
    out.got_is_credential = got instanceof PublicKeyCredential;
    out.get = got.toJSON();
    out.plug_unbound = await plug(cfg.unbound);
    try {
      await navigator.credentials.create(options("user-2"));
      out.unbound = "made";
    } catch (e) {
      out.unbound = e.name + ": " + e.message;
    }
    await post("/rp/result", out);
    location.href = cfg.off;
  } catch (e) {
    out.error = String((e && e.stack) || e);
    await post("/rp/result", out);
  }
})();
</script>
`

// offPage is a page of an origin off the allow-list: the extension leaves its WebAuthn to the browser.
const offPage = `<!doctype html>
<meta charset="utf-8">
<title>off the allow-list</title>
<script>
const native = (f) => /\[native code\]/.test(Function.prototype.toString.call(f));
fetch("/rp/result", {method: "POST", headers: {"Content-Type": "application/json"},
  body: JSON.stringify({step: "off", native: native(navigator.credentials.create) && native(navigator.credentials.get)})});
</script>
`

// The extension, as mimic serves it for a person's install, in headless Chromium against a local mimic: it carries a
// registration and a sign-in that a relying party checks, leaves a page off the allow-list to the browser, and passes
// on mimic's refusal of a keychain of a tenant that the host is not bound to. It runs when ChromiumEnv names a
// Chromium; CI's browser job sets it.
func TestTheExtensionInHeadlessChromium(t *testing.T) {
	chromium := os.Getenv(ChromiumEnv)
	if chromium == "" {
		t.Skip(ChromiumEnv + " is not set: the extension did not run in a browser (`just browser` runs it)")
	}
	const (
		bound    = "/google/example-b"
		unbound  = "/entra/example-a"
		identity = "alice"
		sub      = "ci-browser"
	)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	origin := fmt.Sprintf("http://localhost:%d", port)
	sluis := mimictest.NewSluis(t)
	cfg := mimictest.Config(t, origin, sluis.Issuer)
	cfg.Passkeys = &mimic.Passkeys{Hosts: []mimic.PasskeyHost{{Host: "localhost", WholeHost: true, Tenants: []string{strings.TrimPrefix(bound, "/")}}}}
	var logs syncBuffer
	m, err := mimic.New(cfg, mimic.Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatalf("mimic.New: %v", err)
	}
	groups := []string{mimic.DefaultActAs("example-a"), mimic.DefaultActAs("example-b")}
	token := sluis.Token(sub, groups, mimictest.SluisClientID, "at+jwt", nil)

	results := make(chan map[string]any, 4)
	mux := http.NewServeMux()
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, body)
		}
	}
	mux.HandleFunc("GET /rp/{$}", page(rpPage))
	mux.HandleFunc("GET /rp/off", page(offPage))
	mux.HandleFunc("GET /rp/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": token, "bound": bound, "unbound": unbound, "identity": identity,
			"off": fmt.Sprintf("http://127.0.0.1:%d/rp/off", port)})
	})
	mux.HandleFunc("POST /rp/result", func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&v); err != nil {
			http.Error(w, "a JSON object", http.StatusBadRequest)
			return
		}
		results <- v
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/", m)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ext := extensionOf(t, origin)
	profile := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	// --no-sandbox: a CI runner's kernel may refuse the sandbox's user namespaces, and this browser opens the test's
	// own pages on loopback only.
	args := []string{"--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--user-data-dir=" + profile, "--disable-extensions-except=" + ext, "--load-extension=" + ext, origin + "/rp/"}
	cmd := exec.CommandContext(ctx, chromium, args...) //nolint:gosec // the Chromium that the person or CI names, with the test's own arguments
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", chromium, err)
	}
	// Registered after t.TempDir, so it runs first: the browser is gone before its profile is removed.
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	failed := func(format string, a ...any) {
		t.Helper()
		t.Fatalf(format+"\n--- the browser's output:\n%s\n--- mimic's log:\n%s", append(a, lastBytes(out.String(), 8<<10), logs.String())...)
	}

	got := map[string]map[string]any{}
	deadline := time.After(90 * time.Second)
	for got["run"] == nil || (got["run"]["error"] == nil && got["off"] == nil) {
		select {
		case v := <-results:
			step, _ := v["step"].(string)
			got[step] = v
		case <-deadline:
			failed("no result from the browser in 90s; so far: %v", got)
		}
	}
	run := got["run"]
	if run["error"] != nil {
		failed("the relying party's page: %v", run["error"])
	}

	// The registration and the sign-in, read as the relying party reads them: the origin in the client data is the
	// page's, the relying party id is its host, and the signature verifies with the registered key.
	if run["session"] != float64(http.StatusNoContent) || run["plug_bound"] != float64(http.StatusOK) || run["plug_unbound"] != float64(http.StatusOK) {
		failed("the hand-off and the plugs: %v %v %v", run["session"], run["plug_bound"], run["plug_unbound"])
	}
	if run["made_is_credential"] != true || run["got_is_credential"] != true {
		failed("the page got no PublicKeyCredential: %v %v", run["made_is_credential"], run["got_is_credential"])
	}
	mk := checkAttestation(t, run["create"].(map[string]any), "localhost", origin)
	if _, counter := checkAssertion(t, run["get"].(map[string]any), mk, "localhost", origin, "user-1"); counter != 1 {
		failed("the sign-in's counter is %d, want 1", counter)
	}
	// A keychain of a tenant that the host is not bound to: mimic refuses, and the page gets the DOMException.
	if u, _ := run["unbound"].(string); !strings.HasPrefix(u, "NotAllowedError: ") || !strings.Contains(u, "not bound") {
		failed("a create with the keychain of %s: %q, want NotAllowedError, not bound", unbound, run["unbound"])
	}
	// A page off the allow-list keeps the browser's own WebAuthn.
	if got["off"]["native"] != true {
		failed("the page off the allow-list: navigator.credentials is not the browser's own")
	}

	// mimic's side: one passkey in the bound tenant's keychain, signed once; none in the other; the refusal audited.
	jar, _ := cookiejar.New(nil)
	b := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, origin+"/session", nil)
	req.Header.Set("Authorization", "Bearer "+sluis.Token("ci-check", groups, mimictest.SluisClientID, "at+jwt", nil))
	res, err := b.Do(req)
	if err != nil || res.StatusCode != http.StatusNoContent {
		failed("the test's own hand-off: %v %v", res, err)
	}
	_ = res.Body.Close()
	if st, kc := send(t, b, http.MethodGet, origin+bound+"/passkeys/"+identity, nil); st != http.StatusOK || len(kc["credentials"].([]any)) != 1 ||
		kc["credentials"].([]any)[0].(map[string]any)["counter"] != float64(1) || kc["credentials"].([]any)[0].(map[string]any)["rp_id"] != "localhost" {
		failed("the bound tenant's keychain: %d %v", st, kc)
	}
	if st, kc := send(t, b, http.MethodGet, origin+unbound+"/passkeys/"+identity, nil); st != http.StatusOK || len(kc["credentials"].([]any)) != 0 {
		failed("the unbound tenant's keychain: %d %v", st, kc)
	}
	log := logs.String()
	for _, want := range []string{
		`msg="mimic: passkey made" tenant=` + bound,
		`msg="mimic: passkey signed" tenant=` + bound,
		`msg="mimic: refused, the keychain's tenant is not bound to this host" tenant=` + unbound,
		"sluis_sub=" + sub + " via=ci",
	} {
		if !strings.Contains(log, want) {
			failed("mimic's log lacks %q", want)
		}
	}
	t.Logf("the extension took over after %v reload(s)", run["tries"])
}

// extensionOf unzips the extension that mimic at origin serves for a person's install: its config.json names this
// mimic. The browser loads the folder as an unpacked extension.
func extensionOf(t *testing.T, origin string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, origin+"/passkeys/extension.zip", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("the extension's zip: %d %v", res.StatusCode, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, f := range zr.File {
		if f.Name != filepath.Base(f.Name) || strings.Contains(f.Name, `\`) || f.Name == ".." || f.Name == "." {
			t.Fatalf("the extension's zip holds a path, %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f.Name), b, 0o600); err != nil { //nolint:gosec // f.Name is a bare file name, checked above
			t.Fatal(err)
		}
	}
	return dir
}

// lastBytes keeps the last n bytes of a long output.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}
