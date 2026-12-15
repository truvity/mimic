// mimic's connector: the extension's policy, in one place. The worker (background.js) loads it with importScripts, the
// options page loads it as a script, and the tests load it as a module. It holds no state.
//
// It mirrors, line for line in effect, the Go side's passkeyHostSuffixes, isTestHost and checkPasskeyHost in config.go;
// both are tested against the same table, testdata/passkey-policy.json, so that they cannot drift apart.

// HOST_SUFFIXES is the one list of the domains whose hosts the extension takes over WebAuthn on, besides localhost and
// the `-test` hosts: the hub hosts of development. A host is on it when it is the suffix itself or a host under it.
// The extension asks the person to grant each host (optional_host_permissions) and refuses a host outside the list
// whatever mimic's allow-list says: the extension is installed in people's own browsers, and a config slip of a
// mimic must not make it take over WebAuthn on a real site.
const HOST_SUFFIXES = ["devel.truvity.xyz"];

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

// isTestHost says whether h is localhost or a `-test` host: one whose label ends in `-test`, such as
// idp.devel-test.example.com.
function isTestHost(h) {
  if (h === "localhost") return true;
  return h.split(".").some((l) => l.endsWith("-test") && l.length > "-test".length);
}

// hostOK says whether h is an exact lower-case host name of two labels or more (or localhost) on the suffix list.
function hostOK(h) {
  if (typeof h !== "string") return false;
  if (h === "localhost") return true;
  const labels = h.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL_RE.test(l))) return false;
  return isTestHost(h) || HOST_SUFFIXES.some((s) => h === s || h.endsWith("." + s));
}

// originsOf is the match patterns to ask the person for, to take over a host.
function originsOf(host) {
  if (host === "localhost") return ["http://localhost/*", "https://localhost/*"];
  return [`https://${host}/*`];
}

if (typeof module !== "undefined") module.exports = { HOST_SUFFIXES, isTestHost, hostOK, originsOf };
