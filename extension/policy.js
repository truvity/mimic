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

// pathOK says whether x is a path of an entry: it starts and ends with /, and holds no empty, `.` or `..` segment.
function pathOK(x) {
  return typeof x === "string" && /^\/([A-Za-z0-9._~-]+\/)+$/.test(x) && !x.includes("/../") && !x.includes("/./");
}

// entryOK says whether an entry of mimic's allow-list is one the extension may take: a host of the list, and its pages
// named in one way. `whole_host` is for localhost and `-test` hosts only; an entry with neither it nor paths is
// refused, so that an empty list never means the whole host (the Go side's Passkeys.check says the same).
function entryOK(h) {
  if (!h || !hostOK(h.host)) return false;
  const paths = h.paths || [];
  if (!Array.isArray(paths) || !paths.every(pathOK) || new Set(paths).size !== paths.length) return false;
  if (h.whole_host === true) return paths.length === 0 && isTestHost(h.host);
  return paths.length > 0;
}

// originsOf is the match patterns to ask the person for, to take over a host.
function originsOf(host) {
  if (host === "localhost") return ["http://localhost/*", "https://localhost/*"];
  return [`https://${host}/*`];
}

if (typeof module !== "undefined") module.exports = { HOST_SUFFIXES, isTestHost, hostOK, pathOK, entryOK, originsOf };
