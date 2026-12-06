// Passkey requests from pages (passkeys-page.js, relayed by passkeys.js), answered by the
// background worker for the tab's own address.
//
// Rules it keeps, whatever a page does:
// - the page a request is about is the tab's top-level address as the browser reports it;
//   which site (relying party id) that page may speak for is checked by the app;
// - the person decides in a verified in-page card or in the extension's toolbar popup
//   (passkey.html). Only the card or popup opened for a request can act on it;
// - the app makes or signs only while the very document that asked (same tab, same document,
//   same origin) still waits for that request and Vault still answers passkeys; the same is
//   checked again before the answer goes back (`work`);
// - one request per tab at a time, and a closed window is a "no" (until the person chose and
//   the app is at work, see `work`).
//
// A request for the suggestions of a field (`mediation: "conditional"`) opens no window: when
// Vault has passkeys for the site, the page is told it waits (`waits`), and the request waits
// in the document that asked (passkeys.js). When a sign-in field is focused, the frame under
// it (inline.html, the extension's own page, which counts only clicks the browser vouches were
// on it in full view) lists them (`passkeysForField`); the person's pick there is signed by the
// same `work` as a pick in the window, and the answer goes to that document alone
// (`deliver`). A login behind the item lock that Windows Hello doesn't open takes the person
// to the window, where the PIN is typed; closing it leaves the request waiting, as closing
// the browser's own suggestions does. A later request of the tab, the page aborting or going
// away, or passkeys turned off end it.
//
// When Vault has nothing to offer (passkeys left to the browser in the extension's settings,
// the app not running, no passkey for the site; for a field's suggestions, a locked vault
// too), the page is told to use the browser's own handler, as if Vault weren't there.

import { ask, originOf, selectConnection } from "./app.js";
import { validVaultId } from "./link.js";
import { signalRequest } from "./signals.js";

const PAGE = chrome.runtime.getURL("passkey.html");
const DEFAULT_POPUP = "popup.html";
/**
 * Requests, by the token of the window that asks. A request is in here before the app is
 * asked anything about it, so a second request of the tab, the page cancelling, a
 * navigation, the tab closing or the setting turned off all find it from the start.
 */
const asking = new Map();

/** Whether a message comes from the extension's passkey window. */
export function fromPasskeyWindow(sender) {
  if (sender.frameId > 0 || typeof sender.url !== "string") return false;
  return sender.url.split(/[?#]/, 1)[0] === PAGE;
}

/** Whether Vault answers passkey requests (the extension's setting; on unless turned off). */
export async function vaultPasskeys() {
  const { vaultPasskeys: on = true } = await chrome.storage.local.get("vaultPasskeys");
  return on;
}

const text = (value, max) => (typeof value === "string" && value.length <= max ? value : null);
const ids = (value) =>
  Array.isArray(value) ? value.filter((id) => typeof id === "string" && id.length <= 1400).slice(0, 64) : [];

/** WebAuthn's `userVerification`, with anything missing or unknown read as "preferred". */
const VERIFICATION = ["required", "preferred", "discouraged"];
const verification = (value) => (VERIFICATION.includes(value) ? value : "preferred");

/** The request as plain, bounded data, or `null` when it isn't one. */
export function cleaned(request) {
  if (!request || typeof request !== "object") return null;
  const rpId = text(request.rpId ?? "", 253);
  const challenge = text(request.challenge, 1400);
  if (rpId === null || !challenge) return null;
  const userVerification = verification(request.userVerification);
  if (request.kind === "get") {
    const get = { kind: "get", rpId, challenge, allow: ids(request.allow), userVerification };
    return request.conditional === true ? { ...get, conditional: true } : get;
  }
  if (request.kind !== "create") return null;
  const userId = text(request.userId, 100);
  const userName = text(request.userName ?? "", 256);
  const displayName = text(request.displayName ?? "", 256);
  if (!userId || userName === null || displayName === null) return null;
  return {
    kind: "create",
    rpId,
    rpName: text(request.rpName ?? "", 256) ?? "",
    userId,
    userName,
    displayName,
    challenge,
    algorithms: Array.isArray(request.algorithms) ? request.algorithms.filter(Number.isSafeInteger).slice(0, 16) : [],
    exclude: ids(request.exclude),
    userVerification,
  };
}

/**
 * What the app says before the person is asked: the passkeys for the site (for a new one,
 * whether the page may make one there), or that the vault is locked. `answer` when the page
 * goes on without asking anyone.
 */
async function look(asked, url, connection) {
  const listed = await ask({
    type: "passkeys",
    url,
    rp_id: asked.rpId,
    allow: asked.kind === "get" ? asked.allow : [],
  }, { connection });
  if (listed.type === "passkeys") {
    if (asked.kind === "get" && listed.items.length === 0) return { answer: { fallback: true } };
    return { listed };
  }
  if (listed.code === "wrong_site") return { answer: { error: "SecurityError" } };
  // Locked: the window says so and can try again. A field's suggestions have no window, and
  // Vault can't tell whether it has a passkey there: the browser's own suggestions stay.
  if (listed.code === "locked") return asked.conditional ? { answer: { fallback: true } } : { locked: true };
  return { answer: { fallback: true } };
}

/**
 * A page's request: answered when the person has chosen in the extension's window.
 * `documentId` is the browser's id for the document that asked (`sender.documentId`).
 */
/** Signals taken per tab in the last minute: a page can't keep the app busy with them. */
const signalled = new Map();
const SIGNALS_PER_MINUTE = 10;

export async function passkeySignal(tab, signal) {
  if (!(await vaultPasskeys())) return;
  const url = tab.url;
  if (typeof url !== "string" || !url.startsWith("https://")) return;
  const now = Date.now();
  const recent = (signalled.get(tab.id) ?? []).filter((at) => now - at < 60_000);
  if (recent.length >= SIGNALS_PER_MINUTE) return;
  signalled.set(tab.id, [...recent, now]);
  const request = signalRequest(url, signal);
  if (request) await ask(request);
}

export async function passkeyFromPage(tab, id, request, documentId, framed = false) {
  if (!(await vaultPasskeys())) return { fallback: true };
  const asked = cleaned(request);
  const url = tab.url;
  if (!asked || typeof url !== "string" || !url.startsWith("https://")) return { fallback: true };
  if (typeof documentId !== "string" || !documentId) return { fallback: true };
  // A later request of the tab ends the one waiting for a field's suggestions, as in the
  // browser (unless the app is already signing for it: then this one is refused below).
  endSuggestions(tab.id, (wait) => !wait.working);
  for (const wait of asking.values()) {
    if (wait.tabId === tab.id && !wait.settled) return { error: "NotAllowedError" };
  }
  // Taken before the app is asked (nothing is awaited between the check above and this).
  const token = crypto.randomUUID();
  let resolve;
  const answer = new Promise((done) => {
    resolve = done;
  });
  const wait = {
    id: String(id),
    asked,
    url,
    origin: originOf(url),
    tabId: tab.id,
    documentId,
    resolve,
    state: undefined,
    settled: false,
    working: false,
  };
  asking.set(token, wait);
  prepare(tab, token, wait, framed).catch(() => finish(token, { fallback: true }));
  return answer;
}

/** Asks the app what it has for the request, then opens the window (or answers at once). */
async function prepare(tab, token, wait, framed) {
  const { connection } = await selectConnection();
  if (asking.get(token) !== wait) return;
  if (!connection) return finish(token, { fallback: true });
  wait.connection = connection;
  const state = await look(wait.asked, wait.url, connection);
  // Cancelled, navigated away, closed or turned off meanwhile: the page has its answer.
  if (asking.get(token) !== wait) return;
  if (state.answer) {
    finish(token, state.answer);
  } else if (wait.asked.conditional) {
    wait.state = state;
    waitsInDocument(wait);
  } else {
    wait.state = state;
    if (!framed) return openPasskeyPopup(tab, token);
    // The public frame id never grants access to the private confirmation window.
    wait.card = crypto.randomUUID();
    const fallback = () => {
      if (asking.get(token) !== wait || !wait.card || wait.cardReady) return;
      closeCard(wait);
      openPasskeyPopup(tab, token);
    };
    // A site can ask at document_start while the shared card UI is still loading.
    wait.cardTimer = setTimeout(fallback, 5000);
    chrome.tabs.sendMessage(tab.id, { kind: "offer-passkey", offer: wait.card },
      { documentId: wait.documentId }).then(reply => {
      if (!reply?.shown) return fallback();
      if (asking.get(token) !== wait || !wait.card || wait.cardReady) return;
      clearTimeout(wait.cardTimer);
      wait.cardTimer = setTimeout(fallback, 2500);
    }, fallback);
  }
}

export function cardUnavailable(tab, documentId, offer) {
  if (!offer) return;
  for (const [token, wait] of asking) {
    if (wait.tabId !== tab.id || wait.documentId !== documentId || wait.card !== offer) continue;
    closeCard(wait);
    if (!wait.working) openPasskeyPopup(tab, token);
  }
}

function closeCard(wait) {
  if (!wait.card) return;
  clearTimeout(wait.cardTimer);
  chrome.tabs.sendMessage(wait.tabId, { kind: "close-passkey", offer: wait.card },
    { documentId: wait.documentId }).catch(() => {});
  wait.card = undefined;
  wait.cardDocument = undefined;
  wait.cardReady = false;
}

/** Only the extension card in the requesting tab can act, and only for the choice it shows. */
export async function passkeyFromCard(message, sender) {
  const tab = sender.tab;
  if (!tab || !sender.documentId || !(sender.frameId > 0) || !message.offer) return { gone: true };
  const pending = [...asking].find(([, wait]) =>
    wait.card === message.offer && wait.tabId === tab.id && wait.origin === originOf(tab.url));
  if (!pending) return { gone: true };
  const [token, wait] = pending;
  if (wait.cardDocument && wait.cardDocument !== sender.documentId) return { gone: true };
  if (message.action === "info") {
    wait.cardDocument = sender.documentId;
    return shown(wait);
  }
  if (!wait.cardDocument) return { gone: true };
  if (message.action === "visible") {
    wait.cardReady = true;
    clearTimeout(wait.cardTimer);
    return {};
  }
  if (message.action === "ping") return {};
  if (!wait.cardReady) return { gone: true };
  if (!["save", "use", "other", "no", "retry"].includes(message.action)) return { gone: true };
  const reply = await promptAction(token, wait, {
    kind: "passkey-" + message.action,
    id: message.id,
    credential: message.credential,
    hello: wait.state.listed?.hello === true,
  });
  if (reply?.code === "locked" && asking.get(token) === wait) {
    wait.state = { locked: true };
    return shown(wait);
  }
  if (["item_locked", "wrong_check"].includes(reply?.code) && asking.get(token) === wait) {
    closeCard(wait);
    await openPasskeyPopup(tab, token);
    return { gone: true };
  }
  return reply;
}

// ---- a field's suggestions ----

/**
 * The page is told its request for a field's suggestions waits. From then on its answer goes
 * to the document that asked, by the browser's id for it, and to no other (`deliver`).
 */
function waitsInDocument(wait) {
  const respond = wait.resolve;
  wait.resolve = (answer) => deliver(wait, answer);
  respond({ waits: true, connection: wait.connection });
}

function deliver(wait, answer) {
  chrome.tabs
    .sendMessage(wait.tabId, { kind: "passkey-answer", id: wait.id, answer }, { documentId: wait.documentId })
    .catch(() => {});
}

/** The tab's requests for a field's suggestions, with their tokens. */
function suggestionsOf(tabId) {
  return [...asking].filter(([, wait]) => wait.tabId === tabId && wait.asked.conditional && !wait.settled);
}

/** Ends the tab's requests for a field's suggestions that `which` picks (AbortError). */
function endSuggestions(tabId, which) {
  for (const [token, wait] of suggestionsOf(tabId)) {
    if (which(wait)) finish(token, { error: "AbortError" });
  }
}

/**
 * A sign-in field was focused in document `documentId` of `tab`, which holds `waiting`, the
 * request for a field's suggestions it waits on (passkeys.js), if any. The number of passkeys
 * the frame under the field may list: Vault's for that site, as the app lists them now (the
 * vault may have been unlocked or locked since the request).
 *
 * This worker may have been stopped since the request came (the browser stops it when idle),
 * and then knows nothing of it: the document tells it again here, and it is taken as a new
 * one, checked as the first was. Requests of the tab's other documents are gone.
 */
export async function passkeysForField(tab, documentId, waiting, fieldOffer, fieldRequest = 0) {
  endSuggestions(tab.id, (wait) => !wait.working && wait.documentId !== documentId);
  if (!waiting || typeof waiting.id !== "string" || waiting.id.length > 64 || !validVaultId(waiting.connection)) return 0;
  if (typeof documentId !== "string" || !documentId || !(await vaultPasskeys())) return 0;
  let [token, wait] = suggestionsOf(tab.id).find(([, one]) => one.documentId === documentId && one.id === waiting.id) ?? [];
  if (!wait) {
    const asked = cleaned(waiting.request);
    const url = tab.url;
    if (!asked?.conditional || typeof url !== "string" || !url.startsWith("https://")) return 0;
    for (const other of asking.values()) {
      if (other.tabId === tab.id && !other.settled) return 0;
    }
    token = crypto.randomUUID();
    wait = {
      id: waiting.id,
      connection: waiting.connection,
      asked,
      url,
      origin: originOf(url),
      tabId: tab.id,
      documentId,
      resolve: () => {},
      state: {},
      settled: false,
      working: false,
    };
    wait.resolve = (answer) => deliver(wait, answer);
    asking.set(token, wait);
  }
  if (wait.connection !== waiting.connection) return 0;
  // Listing logins can complete out of order when focus moves while the app is answering.
  if (fieldRequest < (wait.fieldRequest ?? 0)) return 0;
  wait.fieldRequest = fieldRequest;
  wait.fieldOffer = fieldOffer;
  if (wait.working) return wait.state?.listed?.items.length ?? 0;
  const listed = await ask({ type: "passkeys", url: wait.url, rp_id: wait.asked.rpId, allow: wait.asked.allow }, { connection: wait.connection });
  if (asking.get(token) !== wait || wait.fieldRequest !== fieldRequest) return 0;
  wait.state = listed.type === "passkeys" ? { listed } : {};
  return wait.state.listed?.items.length ?? 0;
}

/**
 * What the frame under a field shows of the site's passkeys, for the request of a field's
 * suggestions that waits in `tab`: who they are for, never a key. `undefined` when none.
 */
export function passkeySuggestions(tab, fieldOffer) {
  const [offer, wait] = suggestionsOf(tab.id).find(([, one]) =>
    fieldOffer === undefined || fieldOffer === one.fieldOffer) ?? [];
  const listed = wait?.state?.listed;
  if (!listed?.items.length || originOf(tab.url) !== wait.origin) return undefined;
  return {
    offer,
    origin: listed.origin,
    site: listed.rp_id,
    check: listed.check,
    hello: Boolean(listed.hello),
    items: listed.items.map(({ id, credential, title, user_name, display_name, locked }) => ({
      id,
      credential,
      title,
      userName: user_name,
      displayName: display_name,
      locked,
    })),
  };
}

/**
 * The person picked passkey `credential` of login `id` in the frame under a field of `tab`
 * (a click the frame counted: see inline.js). Signed as a pick in the window is (`work`), for
 * the request waiting in the tab. A login behind the item lock that Windows Hello doesn't open
 * (or the person closed its prompt) is taken on by the passkey window, where the PIN or the
 * item password is typed (`popup`).
 */
export async function passkeyFromFrame(tab, message) {
  const [token, wait] = suggestionsOf(tab.id)[0] ?? [];
  if (!wait || originOf(tab.url) !== wait.origin) return { done: false };
  const listed = wait.state?.listed;
  const entry = (listed?.items ?? []).find((item) => item.id === message.id && item.credential === message.credential);
  if (!entry) return { done: false };
  const outcome = await work(token, wait, {
    type: "passkey_get",
    url: wait.url,
    rp_id: wait.asked.rpId,
    id: entry.id,
    credential: entry.credential,
    challenge: wait.asked.challenge,
    user_verification: wait.asked.userVerification,
    // Windows Hello at once for a locked login, and for any login when the site wants the
    // person verified (picking in the frame shows presence only).
    hello: (entry.locked || wait.asked.userVerification !== "discouraged") && Boolean(listed.hello),
  });
  if (outcome.done) return { done: true };
  const typed = outcome.code === "item_locked" || outcome.code === "wrong_check";
  if (typed && asking.get(token) === wait && !wait.settled) {
    await openPasskeyPopup(tab, token);
    return { done: false, popup: true };
  }
  return { done: false };
}

async function openPasskeyPopup(tab, token) {
  const wait = asking.get(token);
  if (!wait || wait.settled || wait.popup) return;
  wait.popup = true;
  try {
    await chrome.action.setPopup({ tabId: tab.id, popup: `passkey.html?ask=${token}&tab=${tab.id}` });
    const current = await chrome.tabs.get(tab.id);
    if (!wait.popup || asking.get(token) !== wait) return;
    // An inactive tab keeps its own toolbar popup until the person returns to it.
    if (current.active !== false) await chrome.action.openPopup({ windowId: current.windowId });
  } catch {
    if (asking.get(token) === wait && !wait.popupPort) finish(token, { fallback: true });
  }
}

/** The toolbar popup keeps a port so dismissal ends an unanswered explicit request. */
export function connectPasskeyPopup(port) {
  const sender = port.sender;
  const token = windowToken(sender);
  const wait = asking.get(token);
  if (!sender || !fromPasskeyWindow(sender) || !sender.documentId || !wait?.popup || wait.popupPort) {
    if (!wait && sender && fromPasskeyWindow(sender)) restoreStalePopup(sender.url).catch(() => {});
    port.disconnect();
    return;
  }
  wait.popupPort = port;
  port.onDisconnect.addListener(() => {
    if (wait.popupPort !== port) return;
    if (wait.working || wait.asked.conditional || wait.settled) closePopup(wait);
    else finish(token, { error: "NotAllowedError" });
  });
}

async function restoreStalePopup(url) {
  const tab = new URL(url).searchParams.get("tab");
  if (!tab || !Number.isSafeInteger(Number(tab))) return;
  const tabId = Number(tab);
  const current = await chrome.action.getPopup({ tabId });
  const claimed = [...asking.values()].some((wait) => wait.tabId === tabId && wait.popup);
  if (!claimed && current && new URL(current, PAGE).href === url) {
    await chrome.action.setPopup({ tabId, popup: DEFAULT_POPUP });
  }
}

/**
 * Gives the page its answer (once) and drops the request, closing its window unless
 * `keepWindow`. While the app is at work on the request, only the page is answered: the
 * request stays for `work`, which ends it when the app is done.
 */
function finish(token, answer, keepWindow = false) {
  const wait = asking.get(token);
  if (!wait) return;
  if (!wait.settled) {
    wait.settled = true;
    wait.resolve(answer);
  }
  if (wait.working) return;
  if (!keepWindow) {
    closeCard(wait);
    closePopup(wait);
  }
  clearTimeout(wait.cardTimer);
  asking.delete(token);
}

/** Restores the tab's ordinary toolbar popup and closes its passkey view. */
function closePopup(wait) {
  if (!wait.popup) return;
  wait.popup = false;
  const port = wait.popupPort;
  wait.popupPort = undefined;
  chrome.action.setPopup({ tabId: wait.tabId, popup: DEFAULT_POPUP }).catch(() => {});
  try {
    port?.postMessage({ kind: "passkey-close" });
  } catch {
    // The person has already closed it.
  }
}

/** The page aborted its request (its AbortSignal). */
export function passkeyCancelled(tabId, id) {
  for (const [token, wait] of asking) {
    if (wait.tabId === tabId && wait.id === id) finish(token, { error: "AbortError" });
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  for (const [token, wait] of asking) {
    if (wait.tabId === tabId) finish(token, { error: "NotAllowedError" });
  }
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (!change.url) return;
  for (const [token, wait] of asking) {
    if (wait.tabId === tabId && originOf(change.url) !== wait.origin) finish(token, { error: "NotAllowedError" });
  }
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !("vaultPasskeys" in changes) || changes.vaultPasskeys.newValue !== false) return;
  // Turned off: the browser's own handler takes what waits, as it takes every later request.
  // One the app is already at work on finds out when the app is done (`work`).
  for (const [token, wait] of asking) {
    if (!wait.working) finish(token, { fallback: true });
  }
});

// ---- the window ----

/**
 * What the window shows. `site` is the relying party the passkey belongs to, `host` the page
 * that asks: a page under example.com may use example.com's passkeys, and the window names
 * both when they differ, so a subdomain can't pass for its parent. The site is named only
 * as the app checked it: while the vault is locked the app hasn't, and the window names the
 * page alone (never the `rpId` the page wrote, which could be anyone's name, or any words).
 */
function shown(wait) {
  const listed = wait.state.listed;
  const page = new URL(wait.url);
  const site = (typeof listed?.rp_id === "string" && listed.rp_id) || page.host;
  return {
    kind: wait.asked.kind,
    site,
    host: page.host,
    origin: wait.origin,
    locked: Boolean(wait.state.locked),
    check: listed?.check ?? "app",
    hello: Boolean(listed?.hello),
    items:
      wait.asked.kind === "get"
        ? (listed?.items ?? []).map(({ id, credential, title, user_name, display_name, locked }) => ({
            id,
            credential,
            title,
            userName: user_name,
            displayName: display_name,
            locked,
          }))
        : [],
    userName: wait.asked.userName ?? "",
    displayName: wait.asked.displayName ?? "",
  };
}

const typed = (value) => (typeof value === "string" && value.length > 0 && value.length <= 256 ? value : undefined);

/**
 * `undefined` while the request is still wanted, otherwise what the page is to get: Vault
 * still answers passkeys, the tab still shows the origin it was asked for, and the very
 * document that asked still waits for this request. That last one is asked of the document
 * itself (passkeys.js, by the browser's document id): one that navigated, reloaded, closed
 * or went into the back/forward cache doesn't answer, and one whose page cancelled the
 * request says it no longer waits.
 */
async function unwanted(wait, before) {
  if (wait.settled) return { error: "NotAllowedError" };
  // Turned off before anything was made: the browser's handler takes it.
  if (!(await vaultPasskeys())) return before ? { fallback: true } : { error: "NotAllowedError" };
  const tab = await chrome.tabs.get(wait.tabId).catch(() => undefined);
  if (!tab || originOf(tab.url) !== wait.origin) return { error: "NotAllowedError" };
  const there = await chrome.tabs
    .sendMessage(wait.tabId, { kind: "passkey-waiting", id: wait.id }, { documentId: wait.documentId })
    .catch(() => undefined);
  if (there?.waiting !== true) return { error: "NotAllowedError" };
  // Nothing ended it while these were asked.
  return wait.settled ? { error: "NotAllowedError" } : undefined;
}

/**
 * Has the app sign or make a passkey for the person's choice, and answers the page with it.
 * The request must still be wanted (`unwanted`) before the app is asked and again before its
 * answer goes to the page: in between the app may take a while (a PIN, Windows Hello), and
 * the page may cancel, navigate or close, or the setting be turned off.
 *
 * What goes wrong in between is decided so that nothing is left half done unseen:
 * - before the app is asked: nothing is made or signed, and the page is answered as for any
 *   refusal (or sent to the browser's handler, when passkeys were turned off);
 * - after the app signed: the signature is dropped, nothing is kept of it;
 * - after the app made a passkey: the vault keeps it (the app wrote it, and the extension
 *   can't take it back), but the site never got it. The page gets "not allowed", and the
 *   window stays open to tell the person, so it isn't left unused in the vault unknown. When
 *   it replaced a passkey kept before for the same site and account (the app does, like a
 *   security key), that earlier one is gone from the vault while the site may still expect
 *   it: the window says that too, and that the person signs in another way to make one again.
 * Closing the window while the app is at work doesn't undo the choice already made there:
 * the answer still goes to the page if it still waits, which for a new passkey is the only
 * way it isn't left unused.
 */
async function work(token, wait, request) {
  if (wait.working) return { code: "busy" };
  wait.working = true;
  let reply;
  let refusal;
  try {
    refusal = await unwanted(wait, true);
    if (!refusal) {
      reply = await ask(request, { connection: wait.connection });
      if (reply.type === "assertion" || reply.type === "attestation") {
        refusal = reply.origin === wait.origin ? await unwanted(wait, false) : { error: "NotAllowedError" };
      }
    }
  } finally {
    wait.working = false;
  }
  if (refusal) {
    if (reply?.type === "attestation") {
      finish(token, refusal, true);
      // When it took the place of the passkey kept before for this account (as a security
      // key does), that one is gone too: the window says so, since the site still expects it.
      return reply.replaced === true ? { code: "made_not_sent", replaced: true } : { code: "made_not_sent" };
    }
    finish(token, refusal);
    return { code: "page_changed" };
  }
  if (reply.type === "assertion") {
    finish(token, { assertion: reply });
    return { done: true };
  }
  if (reply.type === "attestation") {
    finish(token, { attestation: reply });
    return { done: true };
  }
  const making = request.type === "passkey_create";
  let ended;
  if (reply.code === "wrong_site") ended = { error: "SecurityError" };
  else if (making && reply.code === "exists") ended = { error: "InvalidStateError" };
  // No ES256 for a new one, or a check the site requires and the app has no way to make: the
  // browser's own handler takes the request.
  else if (reply.code === "unsupported") ended = { fallback: true };
  // Ended meanwhile, or its window closed: nobody is left to choose again. (A field's
  // suggestions need no window: the person may pick again under the field.)
  else if (wait.settled || (!wait.popup && !wait.card && !wait.asked.conditional)) ended = { error: "NotAllowedError" };
  if (ended) {
    finish(token, ended);
    return { gone: true };
  }
  // The item lock, a locked vault, an app that went away: the window says so.
  return { code: reply.code || "failed", check: reply.check, left: reply.left };
}

/** The request token of the window a message comes from (its `?ask=`), or "". */
function windowToken(sender) {
  try {
    return new URL(sender?.url).searchParams.get("ask") || "";
  } catch {
    return "";
  }
}

/** A message from the passkey window (`token` names its request). */
export async function passkeyFromWindow(message, sender) {
  const token = String(message.token ?? "");
  const wait = asking.get(token);
  // Only the window opened for this request speaks for it.
  if (!fromPasskeyWindow(sender) || !wait?.popupPort || wait.popupPort.sender.documentId !== sender.documentId ||
      windowToken(sender) !== token) return { gone: true };
  return promptAction(token, wait, message);
}

async function promptAction(token, wait, message) {
  switch (message.kind) {
    case "passkey-window":
      return shown(wait);
    case "passkey-ping":
      return {};
    case "passkey-retry": {
      // Asked as for any window: a vault still locked says so there.
      const state = await look({ ...wait.asked, conditional: false }, wait.url, wait.connection);
      if (state.answer) {
        // A field's suggestions go on waiting (with nothing to list now, the frame shows none).
        if (wait.asked.conditional) closePopup(wait);
        else finish(token, state.answer);
        return { gone: true };
      }
      wait.state = state;
      return shown(wait);
    }
    case "passkey-use": {
      if (wait.asked.kind !== "get") return { code: "bad_request" };
      const entry = (wait.state.listed?.items ?? []).find(
        (item) => item.id === message.id && item.credential === message.credential,
      );
      if (!entry) return { code: "no_match" };
      return work(token, wait, {
        type: "passkey_get",
        url: wait.url,
        rp_id: wait.asked.rpId,
        id: entry.id,
        credential: entry.credential,
        challenge: wait.asked.challenge,
        user_verification: wait.asked.userVerification,
        check: typed(message.check),
        hello: message.hello === true,
      });
    }
    case "passkey-save": {
      if (wait.asked.kind !== "create") return { code: "bad_request" };
      const asked = wait.asked;
      return work(token, wait, {
        type: "passkey_create",
        url: wait.url,
        rp_id: asked.rpId,
        user_id: asked.userId,
        user_name: asked.userName,
        display_name: asked.displayName,
        challenge: asked.challenge,
        exclude: asked.exclude,
        algorithms: asked.algorithms,
        user_verification: asked.userVerification,
        check: typed(message.check),
        hello: message.hello === true,
      });
    }
    case "passkey-other":
    case "passkey-no":
      // While the app is at work, the choice made stands: what came of it is told when it ends.
      if (wait.working) return { code: "busy" };
      if (message.kind === "passkey-no" && wait.asked.conditional) {
        // Only the window closes: the request goes on waiting for a pick under a field.
        closePopup(wait);
        return { gone: true };
      }
      finish(token, message.kind === "passkey-other" ? { fallback: true } : { error: "NotAllowedError" });
      return { gone: true };
    default:
      return undefined;
  }
}
