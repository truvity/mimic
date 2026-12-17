const input = document.getElementById("mimic");
const status = document.getElementById("status");
const list = document.getElementById("hosts");
chrome.storage.local.get("mimic").then((s) => { input.value = s.mimic || ""; });

const describe = (h) => h.host + (h.whole_host ? " (every page)" : " " + (h.paths || []).join(" "));

// show lists the allow-list: each host the extension may take over, with the button that grants it, and each host that
// the policy refused.
function show(r) {
  list.replaceChildren();
  if (!r || !r.ok) {
    status.textContent = `Not read: ${r ? r.why : "no answer"}`;
    return;
  }
  status.textContent = r.hosts.length ? "mimic's allow-list:" : "mimic's allow-list holds no host this extension may take over.";
  for (const h of r.hosts) {
    const li = document.createElement("li");
    if (h.host === "localhost") {
      // localhost is a required permission: nothing to grant or take back.
      li.append(describe(h));
      list.append(li);
      continue;
    }
    li.append(describe(h) + (h.granted ? ": granted " : ": not granted "));
    const b = document.createElement("button");
    b.textContent = h.granted ? "Take back" : "Grant";
    // permissions.request needs the click itself, so it is called here and not after the allow-list is read.
    b.addEventListener("click", async () => {
      const origins = originsOf(h.host);
      if (h.granted) await chrome.permissions.remove({ origins });
      else await chrome.permissions.request({ origins });
      read();
    });
    li.append(b);
    list.append(li);
  }
  for (const host of r.refused || []) {
    const li = document.createElement("li");
    li.textContent = `${host}: refused: not a host or an entry the extension may take`;
    list.append(li);
  }
}

async function read() {
  show(await chrome.runtime.sendMessage({ refresh: true }));
}

document.getElementById("save").addEventListener("click", async () => {
  const value = input.value.trim();
  // The worker reads mimic's allow-list and carries the calls with the person's mimic session, so it needs mimic's own
  // origin. permissions.request needs the click itself: it is the first thing the click does.
  let origin = "";
  try {
    const u = new URL(value);
    if (u.hostname !== "localhost") origin = `${u.origin}/*`;
  } catch (e) {
    // not a URL: the refresh below says so
  }
  if (origin) await chrome.permissions.request({ origins: [origin] });
  await chrome.storage.local.set({ mimic: value });
  await read();
});
