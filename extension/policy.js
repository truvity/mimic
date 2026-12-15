// mimic's connector: the extension's policy, in one place. The worker (background.js) loads it with importScripts, the
// options page loads it as a script, and the tests load it as a module. It holds no state.
//
// It mirrors, line for line in effect, the Go side's passkeyHostSuffixes, isTestHost and checkPasskeyHost in config.go;
// both are tested against the same table, testdata/passkey-policy.json, so that they cannot drift apart.

// The suffix list: the hosts the extension takes over WebAuthn on. A host is on it when it is
//   - localhost;
//   - a `-test` host: a host of TEST_DOMAINS with a label that ends in `-test`, such as idp.devel-test.truvity.xyz; or
//   - a host of HOST_SUFFIXES, the hub hosts of development: the suffix itself, or a host under it.
// The extension asks the person to grant each host (optional_host_permissions) and refuses a host outside the list
// whatever mimic's allow-list says: the extension is installed in people's own browsers, and a config slip of a
// mimic must not make it take over WebAuthn on a real site. A `-test` label alone is no marker, since anyone can
// register x-test.attacker.com: the label counts only under the group's own domains.
const HOST_SUFFIXES = ["devel.truvity.xyz"];
const TEST_DOMAINS = ["truvity.xyz", "truvity.com"];

const underDomain = (h, d) => h === d || h.endsWith("." + d);

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

// isTestHost says whether h is localhost or a `-test` host: one of TEST_DOMAINS with a label that ends in `-test`, such
// as idp.devel-test.truvity.xyz.
function isTestHost(h) {
  if (h === "localhost") return true;
  if (!TEST_DOMAINS.some((d) => underDomain(h, d))) return false;
  return h.split(".").some((l) => l.endsWith("-test") && l.length > "-test".length);
}

// hostOK says whether h is an exact lower-case host name of two labels or more (or localhost) on the suffix list.
function hostOK(h) {
  if (typeof h !== "string") return false;
  if (h === "localhost") return true;
  const labels = h.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL_RE.test(l))) return false;
  return isTestHost(h) || HOST_SUFFIXES.some((s) => underDomain(h, s));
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

// pathRefused says why a page path is refused whatever the allow-list says, or "" when it is not. The path is the raw
// one, as the URL was written: no encoded dot (%2e) or slash (%2f) or backslash (%5c, a literal backslash), no `;` (a path parameter,
// which some servers strip), and no `.` or `..` segment. Each of these lets a path that starts under a listed prefix
// reach another one on a server that decodes or normalizes it. Go's pathRefused in passkey.go says the same.
//
// This is a filter on the page URL that the browser reports, not a boundary: a script on a listed page can still act
// inside it. What it keeps out is the honest mistake and the obvious bypass, such as /realms/hub/%2e%2e/staff/login.
function pathRefused(raw) {
  const lower = raw.toLowerCase();
  for (const bad of ["%2e", "%2f", "%5c", "\\", ";"]) {
    if (lower.includes(bad)) return `a path with ${JSON.stringify(bad)}`;
  }
  if (raw.split("/").some((seg) => seg === "." || seg === "..")) return "a path with a dot segment";
  return "";
}

// rawPathOf is the path of a URL as it was written, before the URL parser collapses its dot segments.
function rawPathOf(s) {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*([^?#]*)/.exec(s);
  return m ? m[1] || "/" : null;
}

// pageAllowed applies the allow-list to the page that sent a call, as mimic does again on its side: https, or http on
// localhost; a port on localhost only; no user info; the path guard; and the entry's paths, or its whole host.
function pageAllowed(entries, pageURL) {
  let u;
  try {
    u = new URL(pageURL);
  } catch (e) {
    return false;
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && u.hostname === "localhost")) return false;
  if (u.username || u.password || (u.port && u.hostname !== "localhost")) return false;
  const raw = rawPathOf(pageURL);
  if (raw === null || pathRefused(raw) || pathRefused(u.pathname)) return false;
  const h = entries.find((x) => x.host === u.hostname);
  if (!h || !entryOK(h)) return false;
  return h.whole_host === true || h.paths.some((x) => raw.startsWith(x));
}

// originsOf is the match patterns to ask the person for, to take over a host.
function originsOf(host) {
  if (host === "localhost") return ["http://localhost/*", "https://localhost/*"];
  return [`https://${host}/*`];
}

// matchesOf is the match patterns of the content scripts for an entry: the pages of its listed paths, or its whole host.
// The scripts are registered on these and on nothing wider, so a page off the paths has no takeover at all.
function matchesOf(h) {
  const schemes = h.host === "localhost" ? ["http", "https"] : ["https"];
  const paths = h.whole_host === true ? ["/"] : h.paths;
  return schemes.flatMap((sc) => paths.map((x) => `${sc}://${h.host}${x}*`));
}

if (typeof module !== "undefined") module.exports = { HOST_SUFFIXES, TEST_DOMAINS, isTestHost, hostOK, pathOK, entryOK, pathRefused, rawPathOf, pageAllowed, originsOf, matchesOf };
