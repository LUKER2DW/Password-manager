// The background worker: what the in-page suggestion and the save offer need from the app.
//
// The browser starts it when a message arrives and stops it when idle; it keeps nothing
// between runs except a login waiting to be saved (in memory, see app.js).
//
// Rules it enforces, whatever a page does:
// - the page a request is about is the tab's own top-level address, as the browser reports
//   it, never one named in a message;
// - a password goes from the app into the page through `fillLogin` only, and only into the
//   site the login is saved for (the app checks, and `fillLogin` checks again);
// - the small frame shown in a page (inline.html) gets names and usernames, never a
//   password;
// - a page's passkey request is answered only after the person chose in the extension's own
//   window, or in the frame under a field for the page's own request for a field's
//   suggestions, and only for the tab's own origin (passkey-worker.js);
// - a password a page was given (pasted into a password field, or sent from a sign-in form)
//   goes to the app only to be compared with the other sites' (`elsewhere`), and is not kept:
//   what comes back, and what the frame shows, is the name of the site it belongs to;
// - while the person says an AI agent or a program uses this browser (agent.js), the frame's
//   requests get nothing and the page is answered as one where no card is drawn: only the
//   extension's window offers logins then, and the sign-ins an agent asked for and the person
//   approved in the app (agent-jobs.js).

import {
  ask,
  dropPendingSave,
  dropPendingSaves,
  markOffer,
  originOf,
  pendingSave,
  selectConnection,
  setPendingSave,
  updateRequest,
  agentChosen,
  agentDetected,
  vaultSaves,
  vaultWarns,
} from "./app.js";
import { fillAddress } from "./address-fill.js";
import { watchAgentJobs } from "./agent-jobs.js";
import { approveCardFrame, fillCardInTab } from "./cards.js";
import { fillCode, fillLogin } from "./fill.js";
import { fallbacks, patternTest, rulesFor } from "./generator.js";
import {
  connectPasskeyPopup,
  fromPasskeyWindow,
  passkeyCancelled,
  passkeyFromFrame,
  passkeyFromPage,
  passkeyFromWindow,
  passkeySignal,
  passkeySuggestions,
  passkeysForField,
  passkeyFromCard,
  cardUnavailable,
} from "./passkey-worker.js";
import { applyUpdate, checkForUpdate } from "./update.js";
import { fromWindow, openWindow, watchWindow } from "./window-worker.js";

/**
 * Whether `url` is the extension's frame in pages (inline.html). Its address in a page is the
 * browser's for this session (`use_dynamic_url`), which is what `chrome.runtime.getURL` gives;
 * Chrome serves it from the extension's own address, so that is what the browser reports as
 * the sender. Either one; nothing else (a page can't have an extension's address).
 */
export function isFrameUrl(url) {
  try {
    const at = new URL(url);
    if (at.pathname !== "/inline.html") return false;
    const own = new URL(chrome.runtime.getURL("popup.html"));
    const session = new URL(chrome.runtime.getURL("inline.html"));
    return at.protocol === own.protocol && (at.host === own.host || at.host === session.host);
  } catch {
    return false;
  }
}

/** The frame's messages that only say how it sits, answered even while an agent drives the browser. */
const LAYOUT = new Set(["frame-size", "frame-dismiss"]);

// ---- Chrome's own password saving ----
//
// While the person leaves it to Vault (the default), Chrome's "Offer to save passwords and
// passkeys" is off, and Chrome's settings say that this extension controls it, with a way to
// take it back. Turning it off here gives the setting back, and Vault then keeps and offers
// nothing typed into sign-in forms (`vaultSaves` in app.js): what the page sends is not read,
// an offer already waiting is dropped, and Save refuses. The `privacy` permission is used for
// this one setting only.

/** Applies the setting to Chrome's own, when this extension may control it. */
export async function applySaving() {
  const saving = chrome.privacy.services.passwordSavingEnabled;
  const details = await saving.get({});
  if (!["controllable_by_this_extension", "controlled_by_this_extension"].includes(details.levelOfControl)) {
    return details.levelOfControl;
  }
  if (await vaultSaves()) await saving.set({ value: false });
  else await saving.clear({});
  return details.levelOfControl;
}

chrome.runtime.onInstalled.addListener(() => applySaving().catch(() => {}));
chrome.runtime.onStartup.addListener(() => applySaving().catch(() => {}));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !("vaultSaves" in changes) || changes.vaultSaves.newValue === true) return;
  // Turned off: what was typed and still waits goes too.
  usernames.clear();
  dropPendingSaves().catch(() => {});
});

// Answers for "does this page have logins?", kept a few seconds per tab so that clicking
// between two fields does not ask the app twice.
const known = new Map();
const KNOWN_FOR_MS = 8000;
// The username typed on the first page of a two-step sign-in, per tab.
const usernames = new Map();
// What the focused new-password field allows, and the password suggested for it, per tab.
const fresh = new Map();
// The warnings the frame in a tab shows, per tab: a password pasted there (`pasted`) or sent
// from there (`sent`) that belongs to another site, by that site's name only.
const warnings = new Map();

/**
 * The person's rule for the page's site (F16), from the app's answer about its logins: what
 * the card under fields and the save card leave out. The app refuses the same requests anyway.
 */
export function siteRule(listed) {
  const rule = listed?.rule;
  return {
    neverSave: rule?.never_save === true,
    noCard: rule?.no_card === true,
    neverFill: rule?.never_fill === true,
    noPasskeys: rule?.no_passkeys === true,
  };
}

/** The saved site a page only looks like, from the app's answer about its logins. */
function lookalikeOf(listed) {
  const found = listed?.type === "logins" && listed.items?.length === 0 ? listed.lookalike : undefined;
  return found && typeof found.site === "string" && typeof found.page === "string" ? found : undefined;
}

/**
 * Where the browser can't vouch for the frame in a page (Firefox, content.js), a warning is not
 * drawn there: the toolbar button shows "!" for the tab, and the extension's window says what it
 * is about (`tab-warnings`).
 */
const marked = new Set();
function markWarning(tabId) {
  marked.add(tabId);
  try {
    chrome.action.setBadgeText({ tabId, text: "!" }).catch(() => {});
  } catch {
    // No toolbar button to mark.
  }
}

/** Keeps a warning of the tab for its frame or window: names of sites only, for its page. */
function keepWarning(tab, about, found) {
  warnings.set(tab.id, { ...warnings.get(tab.id), [about]: { ...found, origin: originOf(tab.url) } });
}

/** What the app's answer to `elsewhere` warns about, checked; `undefined` for nothing. */
function warningOf(reply) {
  if (reply?.type !== "elsewhere") return undefined;
  if (reply.kit === true) return { kit: true };
  if (typeof reply.site !== "string" || !reply.site || reply.site.length > 253) return undefined;
  const page = typeof reply.page === "string" ? reply.page.slice(0, 253) : "";
  return { site: reply.site, page, lookalike: reply.lookalike === true };
}

/**
 * Asks the app whether `password`, which the page in `tab` was just given, is the password of
 * another site's login (or a key of the emergency kit), and keeps what to warn about for the
 * tab's frame: the site's name, never the password. Nothing is asked while the app's warnings
 * are off.
 */
async function elsewhere(tab, password, about, selection) {
  if (!(await vaultWarns())) return undefined;
  const { connection, status } = selection ?? await selectConnection();
  if (!connection || status.warns === false || !(await vaultWarns())) return undefined;
  const found = warningOf(await ask({ type: "elsewhere", url: tab.url, password }, { connection }));
  if (found) keepWarning(tab, found.kit ? "kit" : about, found);
  return found;
}

async function listingFor(tab, type, cache, connection) {
  if (connection === undefined) {
    const next = await selectConnection();
    if (!next.connection) return next.status;
    connection = next.connection;
  }
  const cached = cache.get(tab.id);
  if (cached?.connection === connection && cached.url === tab.url && Date.now() - cached.at < KNOWN_FOR_MS) return cached.reply;
  const reply = { ...await ask({ type, url: tab.url }, { connection }), connection };
  if (reply.type === type) cache.set(tab.id, { url: tab.url, at: Date.now(), connection, reply });
  return reply;
}

const loginsFor = (tab, connection) => listingFor(tab, "logins", known, connection);

function tell(tabId, message) {
  // The page may be navigating away: nobody to hear it, nothing to do.
  chrome.tabs.sendMessage(tabId, message, { frameId: 0 }).catch(() => {});
}

/** Stores what the person must finish in the extension's window, and opens it. */
async function continueInPopup() {
  try {
    await chrome.action.openPopup();
    return true;
  } catch {
    return false;
  }
}

/**
 * A strong password for a new-password field, made by the app's generator with what the
 * field allows. When the field has a pattern the first one misses, narrower options are
 * asked for (a few times at most).
 */
async function suggestFor(tab, rules, connection) {
  // A field that doesn't say what the site accepts: the app's built-in list may (F19,
  // password-manager-resources).
  if (!rules.passwordRules) {
    const quirk = await ask({ type: "password_rules", url: tab.url }, { connection });
    if (quirk?.type === "password_rules" && typeof quirk.rules === "string" && quirk.rules.length <= 512) {
      rules = { ...rules, passwordRules: quirk.rules };
    }
  }
  const fits = patternTest(rules.pattern);
  for (const options of fallbacks(rulesFor(rules))) {
    for (let i = 0; i < (fits ? 3 : 1); i++) {
      const made = await ask({ type: "generate", ...options, url: tab.url }, { connection });
      if (made.type !== "generated") return undefined;
      if (!fits || fits(made.password)) return made;
    }
    if (!fits) break;
  }
  return undefined;
}

async function fillFromFrame(tab, id, offer, connection) {
  const listed = await loginsFor(tab, connection);
  const entry = listed.type === "logins" ? listed.items.find((item) => item.id === id) : undefined;
  if (!entry) return { done: false };
  const reply = await ask({ type: "fill", url: tab.url, id, hello: entry.locked && listed.hello }, { connection });
  if (reply.type !== "fill") {
    // Windows Hello is not set up, or was closed: the PIN is typed in the extension's own
    // window, never inside a page.
    const popup = (reply.code === "item_locked" || reply.code === "untrusted_certificate") && (await continueInPopup());
    return { done: false, popup };
  }
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return { done: false };
  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id, frameIds: [0] },
      func: fillLogin,
      // The card's offer: only the field it was shown under, and that field's form, get it.
      args: [reply.origin, reply.username, reply.password, offer],
    });
    return { done: ["both", "password", "username"].includes(result?.result) };
  } catch {
    return { done: false };
  }
}

/** Types the current one-time code of login `id` into the page's code field. */
async function codeFromFrame(tab, id, offer, connection) {
  const listed = await loginsFor(tab, connection);
  const entry =
    listed.type === "logins" ? listed.items.find((item) => item.id === id && item.has_code) : undefined;
  if (!entry) return { done: false };
  const reply = await ask({ type: "code", url: tab.url, id, hello: entry.locked && listed.hello }, { connection });
  if (reply.type !== "code") {
    // The PIN, or "Fill anyway" on a site whose certificate Windows refused: decided in the
    // extension's own window, never inside a page.
    const popup = (reply.code === "item_locked" || reply.code === "untrusted_certificate") && (await continueInPopup());
    return { done: false, popup };
  }
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return { done: false };
  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id, frameIds: [0] },
      func: fillCode,
      args: [reply.origin, reply.code, offer],
    });
    return { done: result?.result === "filled" };
  } catch {
    return { done: false };
  }
}

// The vault's cards for a tab, kept as briefly as its logins.
const cardsKnown = new Map();
const cardsFor = (tab, connection) => listingFor(tab, "cards", cardsKnown, connection);

// The vault's identities for a tab, kept as briefly as its logins.
const identitiesKnown = new Map();
const identitiesFor = (tab, connection) => listingFor(tab, "identities", identitiesKnown, connection);

/** Types identity `id` (picked under an address field) into the page's own address fields. */
async function identityFromFrame(tab, id, connection) {
  const identities = await identitiesFor(tab, connection);
  const entry = identities.type === "identities" ? identities.items.find((item) => item.id === id) : undefined;
  if (!entry) return { done: false };
  const reply = await ask({ type: "identity_fill", url: tab.url, id, hello: Boolean(entry.locked && identities.hello) }, { connection });
  if (reply.type !== "identity_fill") {
    const popup = reply.code === "item_locked" && (await continueInPopup());
    return { done: false, popup };
  }
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return { done: false };
  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id, frameIds: [0] },
      func: fillAddress,
      args: [reply.origin, reply],
    });
    return { done: result?.result === "filled" };
  } catch {
    return { done: false };
  }
}

// A card picked under a field whose payment fields sit, in part, in frames of other sites not
// approved yet: which card, on which page, and those sites (the card asks about them).
const cardWaits = new Map();

/** Fills card `id` (picked in the card under a payment field) into the tab's payment fields. */
async function cardFromFrame(tab, id, connection, offerId) {
  const cards = await cardsFor(tab, connection);
  const entry = cards.type === "cards" ? cards.items.find((item) => item.id === id) : undefined;
  if (!entry) return { done: false };
  const listed = await loginsFor(tab, connection);
  const rule = listed?.rule ?? {};
  const outcome = await fillCardInTab(tab, id, rule, (request) =>
    ask({ ...request, hello: Boolean(entry.locked && cards.hello) }, { connection }), "", false, offerId,
  );
  if (outcome.waiting?.length) cardWaits.set(tab.id, { id, connection, origin: originOf(tab.url), waiting: outcome.waiting });
  else cardWaits.delete(tab.id);
  // The PIN, a card's security code (typed to confirm it, never in a page) or a certificate
  // Windows doesn't trust: asked in the extension's window.
  const asks = ["item_locked", "security_code_needed", "untrusted_certificate"];
  if (asks.includes(outcome.reply?.code)) return { done: false, popup: await continueInPopup() };
  return { done: outcome.done, waiting: outcome.waiting };
}

// What the app said of each offer's password (F18): how many other logins have it, and how
// often it turned up in breaches (asked only while the leak watch is on in the app). Counts
// only, by offer id; nothing of the password.
const weighed = new Map();
const WEIGH_TRIES = 4;
const WEIGH_AGAIN_MS = 1500;

/** Asks the app about the new password of offer `offer`, again while the breach service is asked. */
async function weighOffer(offer, url, password, connection) {
  for (let i = 0; i < WEIGH_TRIES; i++) {
    const reply = await ask({ type: "weigh", url, password }, { connection });
    if (reply?.type !== "weighed") {
      weighed.delete(offer);
      return;
    }
    const reused = Math.max(0, Math.min(Number(reply.reused) || 0, 9999));
    const waiting = reply.leaked === null;
    const leaked = waiting || reply.leaked === undefined ? undefined : Math.max(0, Number(reply.leaked) || 0);
    weighed.set(offer, { reused, leaked, weighing: waiting && i < WEIGH_TRIES - 1 });
    if (!waiting) return;
    await new Promise((done) => setTimeout(done, WEIGH_AGAIN_MS));
  }
  const last = weighed.get(offer);
  if (last) last.weighing = false;
}

async function submitted(tab, message) {
  if (!(await vaultSaves()) && !(await vaultWarns())) return;
  const password = typeof message.password === "string" ? message.password : "";
  let username = typeof message.username === "string" ? message.username : "";
  if (!password || password.length > 1024 || username.length > 1024) return;
  const selection = await selectConnection();
  const { connection, status } = selection;
  if (!connection) return;
  // Another site's password sent here, or a key of the kit: said in the corner, and nothing is
  // offered for it (saving another site's password for this one would only spread it).
  const found = await elsewhere(tab, password, "sent", selection);
  if (found) {
    tell(tab.id, { kind: "warn", about: found.kit ? "kit" : "sent" });
    if (message.framed === false) markWarning(tab.id);
    return;
  }
  // Saving left to the browser: nothing typed is kept or offered.
  if (!(await vaultSaves())) return;
  const step = usernames.get(tab.id);
  if (!username && step && step.origin === originOf(tab.url)) username = step.username;
  known.delete(tab.id);
  if (await agentChosen() && status.desktop_save_review !== undefined) {
    if (status.desktop_save_review && status.saves !== false) {
      await ask({
        type: "stage_agent_save",
        offer: crypto.randomUUID().replaceAll("-", ""),
        tab: tab.id,
        url: tab.url,
        username,
        password,
      }, { connection });
    }
    return;
  }
  const listed = await loginsFor(tab, connection);
  // Saving logins from the browser is turned off in the app, or by the person's rule for
  // this site: nothing is offered.
  if (listed.saves === false || siteRule(listed).neverSave) return;
  // Not connected or not https: nothing is offered (and nothing is kept). Locked is fine: the
  // app keeps the login sealed and adds it at the next unlock.
  const page = originOf(tab.url);
  const origin =
    listed.type === "logins" ? listed.origin : listed.code === "locked" && page.startsWith("https://") ? page : "";
  if (!origin) return;
  const saved = listed.type === "logins" && listed.items.find((item) => item.username === username);
  let update;
  if (saved) {
    // Already saved: offered again only as an update, when the app says the password typed is
    // another one (or can't tell, for a locked login).
    //
    // The page can see whether the card appears, so for an open login it learns whether the
    // password in its fields was the saved one. That is kept on purpose rather than made
    // indistinguishable (a card after every sign-in, or one that always asks): the card is
    // shown only on the site the login is saved for, which Vault fills that very password
    // into when asked and whose own sign-in already answers "right or wrong" for any guess,
    // faster and without anyone's help. Here each guess needs the person's own click or
    // Enter in that form (content.js takes a submit only right after one, since a submit a
    // page script asks for is trusted too), and a login behind the item lock is never
    // compared (the app answers "can't tell", and the card always comes).
    const reply = await ask({ type: "changed", url: tab.url, username, password }, { connection });
    if (reply.type !== "changed" || reply.changed === false) return;
    // The stamp names the version of the login the app compared: the update the card offers
    // is for that version only (`updateRequest`).
    const stamp = typeof reply.stamp === "string" && reply.stamp.length <= 128 ? reply.stamp : "";
    update = { id: reply.id, locked: reply.changed === null || saved.locked, stamp };
  }
  // Each offer has an id: the card says which login it shows, and Save acts on that one only,
  // never on a later offer of the same tab (another sign-in, another page) it didn't show.
  // A page that only looks like a saved site: the card says so before Save.
  const lookalike = lookalikeOf(listed)?.site;
  const offer = crypto.randomUUID();
  // Not for an update of the same login: its own old password is not "another login's".
  if (!update) weighOffer(offer, tab.url, password, connection);
  await setPendingSave(tab.id, {
    id: offer,
    url: tab.url,
    origin,
    username,
    password,
    update,
    lookalike,
    connection,
  });
  tell(tab.id, { kind: "offer-save" });
}

/**
 * Saves (or updates) the login of offer `offer`, the one the card shows. The card may sit on
 * another site than the one the login was typed on (a sign-in that leads to another host): it
 * names that site, and the login is saved for the address it was typed on (`pending.url`),
 * whatever the tab shows now. `stale` when the offer is no longer the tab's (replaced by a
 * newer one, run out, dropped): the card then shows what waits now, or says nothing was saved.
 */
async function saveFromFrame(tab, offer) {
  // Saving left to the browser meanwhile: the offer is gone (`pendingSave` drops it too).
  if (!(await vaultSaves())) return { done: false, stale: true };
  const pending = await pendingSave(tab.id);
  if (!pending || typeof offer !== "string" || pending.id !== offer) return { done: false, stale: true };
  const connection = pending.connection ?? null;
  if (pending.update) {
    const listed = await loginsFor(tab, connection);
    const hello = pending.update.locked && listed.type === "logins" && listed.hello;
    const reply = await ask({ ...updateRequest(pending), hello }, { connection });
    if (reply.type === "updated") {
      // Only this offer is done with: one that came meanwhile stays.
      await dropPendingSave(tab.id, pending.id);
      known.delete(tab.id);
      return { done: true, queued: false };
    }
    if (reply.code === "changed_since") {
      // The login was changed since the card was offered: nothing was replaced, and this
      // offer can't be taken again.
      await dropPendingSave(tab.id, pending.id);
      known.delete(tab.id);
      return { done: false, changed: true };
    }
    const popup = reply.code === "item_locked" && (await continueInPopup());
    return { done: false, popup };
  }
  const reply = await ask({
    type: "save",
    url: pending.url,
    username: pending.username,
    password: pending.password,
  }, { connection });
  if (reply.type === "saved") {
    await dropPendingSave(tab.id, pending.id);
    known.delete(tab.id);
    // Queued: the vault is locked; the frame says so before it closes.
    return { done: true, queued: Boolean(reply.queued) };
  }
  const popup = reply.code === "item_locked" && (await continueInPopup());
  return { done: false, popup };
}

/** The warnings of tab `tabId` for its page in front, for the extension's window; then dropped. */
async function takeWarnings(tabId) {
  const kept = warnings.get(tabId);
  warnings.delete(tabId);
  let url = "";
  try {
    url = (await chrome.tabs.get(tabId))?.url ?? "";
  } catch {
    return {};
  }
  // The mark goes (back to a login waiting to be saved, if one does).
  if (marked.delete(tabId)) markOffer(tabId, Boolean(await pendingSave(tabId)));
  const here = originOf(url);
  const shown = {};
  for (const about of ["pasted", "sent", "kit"]) {
    const found = kept?.[about];
    if (found && found.origin === here) {
      shown[about] = found.kit
        ? { kit: true, typed: Boolean(found.typed) }
        : { site: found.site, page: found.page, lookalike: found.lookalike };
    }
  }
  return shown;
}

async function handle(message, sender) {
  const tab = sender.tab;
  if (sender.id !== chrome.runtime.id || typeof message?.kind !== "string") return undefined;
  if (message.kind === "agent-mode-status") return { active: agentDetected() };
  // The extension's window: take the new version that waits (update.js).
  if (message.kind === "apply-update") {
    return !tab && typeof sender.url === "string" && sender.url.startsWith(chrome.runtime.getURL("popup.html"))
      ? applyUpdate()
      : undefined;
  }
  // The extension's window, opened for the person: Windows Hello or the item lock's answer,
  // asked of the app here so the token outlives a popup the Hello prompt closed
  // (window-worker.js).
  if (message.kind === "open-window") {
    return fromWindow(sender, chrome.runtime.getURL("popup.html")) ? openWindow(message, ask) : undefined;
  }
  // The extension's window, about the tab in front: its warnings (names of sites only), each
  // said once, and the toolbar's mark for them taken off.
  if (message.kind === "tab-warnings") {
    return !tab && typeof sender.url === "string" && sender.url.startsWith(chrome.runtime.getURL("popup.html"))
      ? takeWarnings(Number(message.tabId))
      : undefined;
  }
  if (fromPasskeyWindow(sender)) {
    return message.kind.startsWith("passkey-") ? passkeyFromWindow(message, sender) : undefined;
  }
  if (!tab?.id) return undefined;
  const fromFrame = isFrameUrl(sender.url);
  // An agent or a program uses this browser, the person said: no card in pages acts (content.js
  // draws none; one drawn by a copy of it from before an update gets nothing here), and the
  // page is answered as one where no card can be drawn.
  if (await agentChosen()) {
    if (fromFrame && !LAYOUT.has(message.kind)) return undefined;
    if (!fromFrame) message = { ...message, framed: false };
  }
  // A key of the emergency kit refused in a document of the tab, any frame of it (kit.js): the
  // page's own frame says why. Nothing of the key comes with it.
  if (message.kind === "kit-refused" && !fromFrame) {
    const about = message.how === "typed" ? "kit-typed" : "kit";
    keepWarning(tab, "kit", { kit: true, typed: about === "kit-typed" });
    tell(tab.id, { kind: "warn", about });
    if (message.framed === false) markWarning(tab.id);
    return undefined;
  }
  const fromPage = !fromFrame && sender.frameId === 0;
  // The browser says which document sent it: a sandboxed one ("null") or one whose origin
  // isn't the tab's is not the site, and gets nothing (content.js already stays silent there).
  if (fromPage && typeof sender.origin === "string" && sender.origin !== originOf(tab.url)) {
    return undefined;
  }

  if (fromPage) {
    switch (message.kind) {
      case "http-warning":
        if (originOf(tab.url)?.startsWith("http://")) markWarning(tab.id);
        return undefined;
      case "field-focused": {
        const listed = await loginsFor(tab);
        const connection = listed.connection ?? null;
        // Where no card can be clicked (content.js): only whether the page looks like a
        // saved site it isn't.
        if (message.framed === false) {
          const looks = Boolean(lookalikeOf(listed));
          if (looks) markWarning(tab.id);
          return { show: looks ? "lookalike" : false };
        }
        // The person's rule for this site: no card under its fields at all (a warning about a
        // lookalike still comes, it fills nothing), and none to fill from when it never fills.
        const ruled = siteRule(listed);
        if (ruled.noCard || (ruled.neverFill && !message.fresh)) {
          return { show: lookalikeOf(listed) ? "lookalike" : false };
        }
        if (message.personal) {
          const list = await ask({
            type: message.personal.group === "address" ? "identities" : "personal_items",
            url: tab.url, field: message.personal.field,
          }, { connection });
          return { show: list.type === "identities" && list.items.length > 0 };
        }
        if (message.address) {
          // An address field: the vault's identities, when it has any.
          const identities = await identitiesFor(tab, connection);
          return { show: identities.type === "identities" && identities.items.length > 0 };
        }
        if (message.card) {
          // A payment field: the vault's cards, when it has any (no card is read for this).
          const cards = await cardsFor(tab, connection);
          return { show: cards.type === "cards" && cards.items.length > 0 };
        }
        if (message.code) {
          return { show: listed.type === "logins" && listed.items.some((item) => item.has_code) };
        }
        if (message.fresh) {
          const rules = message.rules && typeof message.rules === "object" ? message.rules : {};
          fresh.set(tab.id, {
            offer: message.offer,
            documentId: sender.documentId,
            origin: originOf(tab.url),
            connection,
            rules: {
              maxLength: Number(rules.maxLength) || undefined,
              minLength: Number(rules.minLength) || undefined,
              pattern: typeof rules.pattern === "string" ? rules.pattern : undefined,
              passwordRules: typeof rules.passwordRules === "string" ? rules.passwordRules : undefined,
            },
          });
          // The app makes the password: offered whenever it answers, locked or not (its
          // generator needs no vault).
          return { show: listed.type === "logins" || listed.code === "locked" };
        }
        // The site's passkeys too, when this document waits for a field's suggestions.
        const passkeys = typeof message.offer === "string" && Number.isSafeInteger(message.fieldRequest)
          ? await passkeysForField(tab, sender.documentId, message.passkey, message.offer, message.fieldRequest) : 0;
        if ((listed.type === "logins" && listed.items.length > 0) || passkeys > 0) return { show: true };
        // Nothing to offer, on a page that only looks like a saved site: a warning instead.
        return { show: lookalikeOf(listed) ? "lookalike" : false };
      }
      case "pasted": {
        // A password pasted into a password field of the page: compared by the app, not kept.
        const password = typeof message.password === "string" ? message.password : "";
        if (!password || password.length > 1024) return { warn: false };
        const found = await elsewhere(tab, password, "pasted");
        // A key of the kit that kit.js let through (an older copy of it): said in the corner.
        if (found?.kit) tell(tab.id, { kind: "warn", about: "kit" });
        if (found && message.framed === false) markWarning(tab.id);
        return { warn: Boolean(found && !found.kit) };
      }
      case "username-step":
        if (!(await vaultSaves())) return undefined;
        if (typeof message.username === "string" && message.username.length <= 1024) {
          usernames.set(tab.id, { origin: originOf(tab.url), username: message.username });
        }
        return undefined;
      case "submitted":
        await submitted(tab, message);
        return undefined;
      case "pending":
        return { offer: Boolean(await pendingSave(tab.id)) };
      case "offer-waiting":
        // A browser that shows no card in pages (content.js): the toolbar button says that a
        // login waits to be saved, and the extension's window offers it.
        if (await pendingSave(tab.id)) markOffer(tab.id, true);
        return undefined;
      case "passkey":
        // The document that asked (the browser's id for it): answered for that document only.
        return passkeyFromPage(tab, String(message.id), message.request, sender.documentId, message.framed === true);
      case "passkey-card-unavailable":
        cardUnavailable(tab, sender.documentId, message.offer);
        return undefined;
      case "passkey-cancel":
        passkeyCancelled(tab.id, String(message.id));
        return undefined;
      case "passkey-signal":
        await passkeySignal(tab, message.signal);
        return undefined;
      default:
        return undefined;
    }
  }
  if (!fromFrame) return undefined;
  switch (message.kind) {
    case "frame-logins": {
      const listed = await loginsFor(tab);
      // The site's passkeys, when the page waits for a field's suggestions: who they are
      // for, never a key.
      const passkeys = message.offer ? passkeySuggestions(tab, message.offer) : undefined;
      if (listed.type !== "logins") return passkeys ? { origin: passkeys.origin, items: [], passkeys } : { items: [] };
      return {
        origin: listed.origin,
        connection: listed.connection,
        hello: listed.hello,
        check: listed.check,
        items: listed.items.map(({ id, title, username, locked, has_code }) => ({
          id,
          title,
          username,
          locked,
          has_code,
        })),
        passkeys,
      };
    }
    case "frame-cards": {
      // Who and which card, never a number: for the card under a payment field.
      const cards = await cardsFor(tab);
      if (cards.type !== "cards") return { items: [] };
      return {
        origin: cards.origin,
        connection: cards.connection,
        hello: cards.hello,
        check: cards.check,
        items: cards.items.map(({ id, hint, brand, locked }) => ({
          id,
          hint,
          brand,
          locked,
        })),
      };
    }
    case "frame-personal-list":
    case "frame-personal-fill": {
      const [probe] = await chrome.scripting.executeScript({target: {tabId: tab.id, frameIds: [0]},
        func: (id) => globalThis.VaultOffer?.id === id ? globalThis.VaultOffer.personal : null,
        args: [message.offer]});
      const chosen = probe?.result;
      if (!chosen || chosen.group !== message.group) return { items: [] };
      const connection = message.kind === "frame-personal-list"
        ? (await selectConnection()).connection ?? null : message.connection ?? null;
      const address = chosen.group === "address";
      const listed = await ask({type: address ? "identities" : "personal_items", url: tab.url, field: chosen.field}, {connection});
      if (listed.type !== "identities") return { items: [] };
      if (message.kind === "frame-personal-list") return { ...listed, connection, field: chosen.field };
      const entry = listed.items.find((e) => e.id === message.id);
      if (!entry) return;
      const reply = await ask({type: address ? "identity_fill" : "personal_fill", url: tab.url, field: chosen.field,
        id: entry.id, hello: Boolean(entry.locked && listed.hello)}, {connection});
      if (reply.type === "personal_fill" && reply.origin === originOf(tab.url)) {
        await chrome.scripting.executeScript({target: {tabId: tab.id, frameIds: [0]},
          func: (id, origin, token, field, value) => globalThis.VaultOffer?.id === id &&
            globalThis.VaultPersonal?.fill(origin, token, field, value),
          args: [message.offer, reply.origin, chosen.token, chosen.field, reply.value]});
      } else if (reply.code === "item_locked") {
        await continueInPopup();
      }
      tell(tab.id, { kind: "close", which: "logins" });
      return;
    }
    case "frame-identities": {
      // Whose and a line to tell them apart: never a document number.
      const identities = await identitiesFor(tab);
      if (identities.type !== "identities") return { items: [] };
      return {
        origin: identities.origin,
        connection: identities.connection,
        hello: identities.hello,
        check: identities.check,
        items: identities.items.map(({ id, title, name, summary, locked }) => ({ id, title, name, summary, locked })),
      };
    }
    case "frame-identity": {
      const outcome = await identityFromFrame(tab, String(message.id), message.connection ?? null);
      tell(tab.id, { kind: "close", which: "logins" });
      return outcome;
    }
    case "frame-card": {
      const outcome = await cardFromFrame(tab, String(message.id), message.connection ?? null, message.offer);
      // Payment fields left in a frame of another site wait for the person's approval: the
      // card stays to ask for it.
      if (!outcome.waiting?.length || outcome.done) tell(tab.id, { kind: "close", which: "logins" });
      return outcome;
    }
    case "frame-card-approve": {
      // "Fill there too" in the card, with its click check: kept by the app with the site's
      // rules (Settings shows it), then the card is filled again.
      const site = String(message.site ?? "");
      const pending = cardWaits.get(tab.id);
      if (!pending || pending.connection !== message.connection || pending.origin !== originOf(tab.url) || !pending.waiting.includes(site)) return { done: false };
      if (!(await approveCardFrame(tab, site, pending.connection))) return { done: false };
      known.delete(tab.id);
      const outcome = await cardFromFrame(tab, pending.id, pending.connection);
      if (outcome.done) tell(tab.id, { kind: "close", which: "logins" });
      return outcome;
    }
    case "frame-close-passkey":
      tell(tab.id, { kind: "close-passkey", offer: message.offer });
      return undefined;
    case "frame-passkey-card":
      return passkeyFromCard(message, sender);
    case "frame-passkey": {
      if (!message.fieldOffer || !message.offer ||
          message.offer !== passkeySuggestions(tab, message.fieldOffer)?.offer) return { done: false };
      const outcome = await passkeyFromFrame(tab, { id: String(message.id), credential: String(message.credential) });
      tell(tab.id, { kind: "close", which: "logins", offer: message.fieldOffer });
      return outcome;
    }
    case "frame-fill": {
      const outcome = await fillFromFrame(tab, String(message.id), String(message.offer ?? ""), message.connection ?? null);
      tell(tab.id, { kind: "close", which: "logins" });
      return outcome;
    }
    case "frame-code": {
      const outcome = await codeFromFrame(tab, String(message.id), String(message.offer ?? ""), message.connection ?? null);
      tell(tab.id, { kind: "close", which: "logins" });
      return outcome;
    }
    case "frame-suggest": {
      const entry = fresh.get(tab.id);
      // The field it was asked for is on the site still in front.
      if (!entry || !entry.offer || entry.offer !== message.offer || entry.origin !== originOf(tab.url)) return {};
      const made = await suggestFor(tab, entry.rules, entry.connection);
      if (!made || fresh.get(tab.id) !== entry) return {};
      entry.password = made.password;
      entry.id = made.id;
      entry.pick = crypto.randomUUID();
      return { password: made.password, bits: made.bits, pick: entry.pick };
    }
    case "frame-use-password": {
      const entry = fresh.get(tab.id);
      if (!entry?.password || !entry.offer || entry.offer !== message.offer || entry.pick !== message.pick || entry.origin !== originOf(tab.url)) return { done: false };
      const status = await ask({ type: "status" }, { connection: entry.connection });
      if (status.type !== "status" || fresh.get(tab.id) !== entry || !entry.documentId) return { done: false };
      const filled = await chrome.tabs.sendMessage(tab.id, { kind: "put-password", password: entry.password, offer: entry.offer },
        { documentId: entry.documentId }).catch(() => undefined);
      if (!filled?.done) return { done: false };
      if (fresh.get(tab.id) === entry) fresh.delete(tab.id);
      // The app adds it to its history of generated passwords.
      await ask({ type: "keep", id: entry.id }, { connection: entry.connection });
      return { done: true };
    }
    case "frame-save-info": {
      const pending = await pendingSave(tab.id);
      return pending
        ? {
            id: pending.id,
            origin: pending.origin,
            username: pending.username,
            update: Boolean(pending.update),
            lookalike: typeof pending.lookalike === "string" ? pending.lookalike : undefined,
            // The new password is another login's, or known leaked (F18).
            weighed: weighed.get(pending.id),
          }
        : {};
    }
    case "frame-warning": {
      // What a warning frame shows: names of sites, never a password.
      const about = String(message.about ?? "");
      if (about === "http" && originOf(tab.url)?.startsWith("http://")) return { page: originOf(tab.url) };
      if (about === "kit" || about === "kit-typed") return { kit: true };
      if (about === "lookalike") {
        const found = lookalikeOf(await loginsFor(tab));
        return found ? { site: found.site, page: found.page, lookalike: true } : {};
      }
      const found = warnings.get(tab.id)?.[about];
      // Kept for the page it was given on only.
      if (!found || found.origin !== originOf(tab.url)) return {};
      return { site: found.site, page: found.page, lookalike: found.lookalike };
    }
    case "frame-warn-clear":
      // "Remove it": the pasted password goes out of the field the warning is under.
      tell(tab.id, { kind: "clear-pasted" });
      return undefined;
    case "frame-save": {
      const outcome = await saveFromFrame(tab, message.offer);
      // A stale offer or a changed login: the card says so itself (or shows the newer offer).
      if ((outcome.done && !outcome.queued) || outcome.popup) tell(tab.id, { kind: "close", which: "save" });
      return outcome;
    }
    case "frame-manage": {
      // The extension's own window, on the logins of this site.
      tell(tab.id, { kind: "close", which: "logins" });
      await continueInPopup();
      return undefined;
    }
    case "frame-dismiss":
      // A warning in the corner sits where the save card does, and offers nothing to drop.
      if (message.which === "warn-corner") {
        tell(tab.id, { kind: "close", which: "save" });
        return undefined;
      }
      if (message.which === "save") {
        // "Not now" drops the offer the card shows, never a newer one: with a newer one
        // waiting, the card shows that one instead of closing.
        const pending = await pendingSave(tab.id);
        if (pending && pending.id !== String(message.offer ?? "")) return { redraw: true };
        if (pending) await dropPendingSave(tab.id, pending.id);
      }
      if (message.which === "save") tell(tab.id, { kind: "close", which: "save" });
      else tell(tab.id, { kind: "close", which: "logins", offer: message.offer });
      return undefined;
    case "frame-size":
      tell(tab.id, {
        kind: "size",
        which: ["passkey", "save"].includes(message.which) ? message.which : "logins",
        offer: message.offer,
        height: Math.max(40, Math.min(Number(message.height) || 0, 360)),
      });
      return undefined;
    default:
      return undefined;
  }
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  handle(message, sender).then(respond, () => respond(undefined));
  return true;
});

// The session storage holds the logins waiting to be saved and the window's token: closed to
// content scripts, as the browser has it by default, and said here so that it stays so.
try {
  chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })?.catch?.(() => {});
} catch {
  // A browser without the call keeps the session storage to the extension's own pages anyway.
}

// The extension's window says which token it claimed; when it closes, a token that ends with
// its window ends (window-worker.js). Any other port is closed at once.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "vault-passkey") return connectPasskeyPopup(port);
  if (port.name !== "vault-window" || !fromWindow(port.sender, chrome.runtime.getURL("popup.html"))) {
    port.disconnect();
    return;
  }
  watchWindow(port, ask);
});

// Each start of the worker: is the app carrying a newer version of the extension? (At most
// every few minutes; update.js.)
checkForUpdate().catch(() => {});

// An AI agent's sign-ins approved in the app, while the person says an agent uses this
// browser (agent-jobs.js).
watchAgentJobs();

chrome.tabs.onRemoved.addListener((tabId) => {
  known.delete(tabId);
  cardsKnown.delete(tabId);
  identitiesKnown.delete(tabId);
  cardWaits.delete(tabId);
  usernames.delete(tabId);
  fresh.delete(tabId);
  warnings.delete(tabId);
  marked.delete(tabId);
  setPendingSave(tabId, undefined);
});
