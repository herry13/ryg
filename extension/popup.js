// Opening the popup (click or Command+Shift+L) is the user action. Nothing is filled before a
// button is pressed, and the host answers only for the exact origin saved in an item.
const HOST = "com.herry13.ryg";
const ask = (m) => chrome.runtime.sendNativeMessage(HOST, { v: 1, ...m });
const say = (t) => (document.getElementById("msg").textContent = t);

const originOf = (u) => {
  try {
    const x = new URL(u);
    return x.protocol === "https:" || x.protocol === "http:" ? x.origin : null;
  } catch {
    return null;
  }
};

// Runs inside the page (top frame only). Self-contained: it cannot use anything above.
function fillForm(user, pass) {
  const shown = (e) => {
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden";
  };
  const set = (e, v) => {
    // the native setter, so frameworks that track `value` see the change
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    e.dispatchEvent(new Event("input", { bubbles: true }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pw = [...document.querySelectorAll('input[type="password"]')].find(shown);
  if (!pw) return false;
  const inputs = [...(pw.form || document).querySelectorAll("input")].filter(shown);
  const before = inputs.slice(0, inputs.indexOf(pw)).reverse();
  const u = before.find((e) => ["text", "email", "tel"].includes(e.type));
  if (u && user) set(u, user);
  set(pw, pass);
  return true;
}

async function fill(tab, name) {
  say("Filling…");
  const r = await ask({ cmd: "get", name, url: tab.url });
  if (!r.ok) return say(r.error);
  // the tab may have navigated while the popup was open
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== originOf(tab.url)) return say("The page changed, nothing filled.");
  const [res] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: fillForm,
    args: [r.user, r.password],
  });
  say(res.result ? "Filled." : "No login form found on this page.");
  if (res.result) setTimeout(window.close, 600);
}

async function main() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !originOf(tab.url)) return say("Open an http(s) page first.");
  let r;
  try {
    r = await ask({ cmd: "find", url: tab.url });
  } catch (e) {
    return say(`Host not reachable (${e.message}). Run: ryg host install --extension-id ${chrome.runtime.id}`);
  }
  if (!r.ok) return say(r.error === "locked" ? "Locked. Run: ryg unlock" : r.error);
  if (!r.items.length) return say(`No saved login for ${originOf(tab.url)}`);
  say("Choose a login:");
  for (const it of r.items) {
    const b = document.createElement("button");
    b.textContent = `${it.name} (${it.user})`;
    b.onclick = () => fill(tab, it.name).catch((e) => say(e.message));
    document.getElementById("list").append(b);
  }
}

main();
