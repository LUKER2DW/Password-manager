// The extension's own window.
//
// The extension keeps no passwords: it asks the desktop app through the native host. A
// password passes through here only on its way into the page the person is looking at, or
// while they asked to see it (and then for 15 seconds at most); copying is done by the app
// itself, so a copied password never reaches the browser.
//
// What it does keep is a connection key, agreed with the app when the person connects it and
// allowed there. Every request and every answer is sealed with keys derived from it; the
// browser holds it as a key object that scripts (this one included) can use but not read.
//
// And the window opens for the person only: the app lists nothing, shows and copies nothing
// here, until the person is verified in it (Windows Hello, or the item lock's PIN or
// password; popup/window.js). The generator needs no vault and works either way.
//
// The places, down the rail on the left: the site in front (site.js), every login and the
// starred ones (vault.js), the one-time codes (codes.js), the generator (generator.js); one
// login (entry.js), a new login (new-login.js), the settings (prefs.js), connecting
// (pairing.js). The rules they share and test on their own are the small modules beside them.

import { ask, originOf, pendingSave, selectConnection, setWindowConnection } from "./app.js";
import { browserName, waitingConnection } from "./link.js";
import { showCodes } from "./popup/codes.js";
import { showEntry } from "./popup/entry.js";
import { showGenerator } from "./popup/generator.js";
import { drawIcons, icon, ICONS } from "./popup/icons.js";
import { showNewLogin } from "./popup/new-login.js";
import { connect, offerPairing, stopWatching, waitForApp } from "./popup/pairing.js";
import { showPrefs } from "./popup/prefs.js";
import { showSite } from "./popup/site.js";
import { here, routes } from "./popup/state.js";
import { $, explain, PLACES, say, t, toast } from "./popup/ui.js";
import { showUpdate } from "./popup/update.js";
import { showFavorites, showVault } from "./popup/vault.js";
import { claimWindow, dropWindow, showVerify } from "./popup/window.js";

Object.assign(routes, {
  site: () => gated(showSite),
  vault: () => gated(showVault),
  fav: () => gated(showFavorites),
  codes: () => gated(showCodes),
  gen: showGenerator,
  entry: showEntry,
  newLogin: showNewLogin,
  connect,
  verify: () => showVerify(() => open({ reuse: true })),
  refresh: () => open(),
  reload: () => load(),
});

/** A place that shows the vault: only once the person was verified in this window. */
function gated(show) {
  if (!here.vault && here.vaultProblem === "unverified") return routes.verify();
  return show();
}

/** Asks the app for this page's logins and for the vault's list (with this window's token). */
async function load() {
  const tab = here.tab;
  // Sealed like the rest: the app tells the vault's name to the connected extension only.
  const status = await ask({ type: "status" });
  if (status.code === "locked") status.locked = true;
  here.status = status;
  // Only this page's logins, unless the app lets the window list the whole vault (S18).
  const vault = await ask({ type: "vault", url: tab?.url });
  here.vault = vault.type === "vault" && Array.isArray(vault.items) ? vault : undefined;
  here.vaultProblem = vault.code;
  if (!here.vault) {
    // Nothing of the vault before the person is verified here: not this page's logins either.
    if (vault.code === "unverified") await dropWindow();
    here.site = undefined;
    drawFoot();
    return vault;
  }
  const site = tab?.url ? await ask({ type: "logins", url: tab.url }) : { type: "error", code: "not_a_website" };
  here.site = site.type === "logins" && Array.isArray(site.items) ? site : undefined;
  here.siteProblem = site.code;
  const origin = originOf(tab?.url);
  here.httpOrigin = origin?.startsWith("http://") ? origin : undefined;
  here.httpChoice = here.httpOrigin ? (await chrome.storage.local.get(`vault-http:${here.httpOrigin}`).catch(() => ({})))[`vault-http:${here.httpOrigin}`]?.choice : undefined;
  const pending = tab?.id ? await pendingSave(tab.id) : undefined;
  here.pending = pending?.connection === here.connection ? pending : undefined;
  // Said once: kept for this window while it is open (a reload keeps what it was told).
  if (tab?.id && !here.warnings) {
    try {
      here.warnings = await chrome.runtime.sendMessage({ kind: "tab-warnings", tabId: tab.id });
    } catch {
      here.warnings = undefined;
    }
  }
  drawFoot();
  return vault;
}

/** The vault the window is connected to, and its lock, beside the place's name. */
function drawFoot() {
  const status = here.status || {};
  const locked = Boolean(status.locked);
  // Locked, a login may still be filled where the app fills with Windows Hello while locked.
  const helloFills = locked && Boolean(here.site?.hello || here.vault?.hello);
  const lockText = locked ? t(helloFills ? "connectedLockedHello" : "connectedLocked") : t("connected");
  const name = typeof status.name === "string" ? status.name : "";
  $("foot-text").textContent = name || lockText;
  $("head-vault").title = name ? `${t("connectedTo", name)} · ${lockText}` : lockText;
  const mark = $("vault-mark");
  if (Object.hasOwn(ICONS, status.vault_icon)) mark.replaceChildren(icon(status.vault_icon));
  else mark.textContent = Array.from(name)[0]?.toUpperCase() || "";
  mark.hidden = !mark.firstChild;
  const browser = { chrome: "Chrome", edge: "Edge", firefox: "Firefox", brave: "Brave", opera: "Opera", vivaldi: "Vivaldi" }[here.browser];
  const code = typeof status.connection_code === "string" && /^[a-f0-9]{8}$/.test(status.connection_code)
    ? status.connection_code : "";
  $("head-connection").textContent = [browser, code].filter(Boolean).join(" · ");
  $("head-connection").hidden = !$("head-connection").textContent || status.type !== "status";
  $("head-vault").classList.toggle("locked", locked);
  $("foot-lock").hidden = locked || !here.canLock;
}

/** Locks the vault in the app, as its own "Lock now" does. */
async function lockNow() {
  const button = $("foot-lock");
  button.disabled = true;
  const reply = await ask({ type: "lock" });
  button.disabled = false;
  if (reply.type === "locked_now") {
    await dropWindow();
    toast(t("lockedNowToast"));
    return open();
  }
  if (reply.code === "bad_request") {
    // An app older than this button: it goes, nothing else changes.
    here.canLock = false;
    return drawFoot();
  }
  explain(reply.code);
}

let wired = false;

/** The window's fixed words and buttons, once. */
function wire() {
  if (wired) return;
  wired = true;
  drawIcons();
  // The PIN and new-login forms never navigate, whatever is clicked before their handlers are
  // in place.
  for (const form of ["check", "new-login", "verify-form"]) $(form).addEventListener("submit", (event) => event.preventDefault());
  $("tabs").setAttribute("aria-label", t("actionTitle"));
  for (const place of PLACES) {
    const button = $(`tab-${place}`);
    $(`tab-${place}-text`).textContent = t(`rail_${place}`);
    button.title = t(`place_${place}`);
    button.onclick = () => routes[place]();
  }
  $("foot-lock-text").textContent = t("lockButton");
  $("foot-lock").title = t("lockTitle");
  $("foot-lock").onclick = lockNow;
  $("foot-prefs-text").textContent = t("rail_prefs");
  $("foot-prefs").title = t("prefsTitle");
  $("foot-prefs").onclick = () => showPrefs();
  // Typing a letter anywhere outside a field searches the vault; `/` goes to the search.
  document.addEventListener("keydown", (event) => {
    const target = event.target;
    if (event.ctrlKey || event.metaKey || event.altKey || target?.closest?.("input, textarea, select")) return;
    if (!here.vault || !$("check").hidden || !$("verify").hidden) return;
    const typed = event.key.length === 1 && /\S/.test(event.key);
    if (event.key !== "/" && !typed) return;
    if (here.place !== "vault" || $("vault").hidden) routes.vault();
    const search = $("search");
    search.focus();
    if (event.key === "/") event.preventDefault();
  });
}

/** Connected or not, verified or not, locked or open: asks the app and shows the right place. */
async function open({ reuse = false } = {}) {
  stopWatching();
  say(t("checking"));
  if (!reuse) {
    const waiting = await waitingConnection();
    if (waiting) return waitForApp(waiting);
    const next = await selectConnection();
    if (here.connection !== next.connection) {
      here.warnings = undefined;
      here.vault = undefined;
      here.site = undefined;
      here.pending = undefined;
    }
    here.connection = next.connection;
    setWindowConnection(here.connection);
    if (!here.connection) return next.status.code === "not_paired" ? offerPairing() : explain(next.status.code);
    here.status = next.status;
  }
  await claimWindow();
  const vault = await load();
  if (!here.vault) {
    if (vault.code === "unverified") return routes.verify();
    return explain(vault.code);
  }
  // On a page with nothing to fill, the vault itself is the useful place to land.
  if (here.site?.items.length || here.pending || here.httpOrigin) showSite();
  else showVault();
}

async function start() {
  wire();
  showUpdate();
  const [tab, platform, browser] = await Promise.all([
    chrome.tabs.query({ active: true, currentWindow: true }).then(([front]) => front),
    chrome.runtime.getPlatformInfo().catch(() => undefined),
    browserName(),
  ]);
  here.tab = tab;
  here.os = platform?.os;
  here.browser = browser;
  await open();
}

start();
