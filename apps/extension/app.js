// Talking to the desktop app: one question, one answer, through the native host.
//
// Used by the extension's window and by its background worker. Every question except the
// first "connect" is sealed with the connection key, and so is every answer (see link.js).
// Each one names this extension's version: the app answers only one it accepts.

import { confirmConnection, connections, extensionVersion, opened, seal, validVaultId, waitingConnection } from "./link.js";

const HOST = "vault.desktop.browser_host";

/** Sends one raw message to the app. Failures come back as an error reply, never thrown. */
export async function send(message) {
  try {
    const reply = await chrome.runtime.sendNativeMessage(HOST, message);
    return reply && typeof reply.type === "string" ? reply : { type: "error", code: "bad_request" };
  } catch {
    // The host could not be started: the app is closed or its browser link is off.
    return { type: "error", code: "not_running" };
  }
}

const NOT_PAIRED = { type: "error", code: "not_paired" };
const BAD_ANSWER = { type: "error", code: "bad_answer" };
const active = new WeakMap();
const discovering = new WeakMap();
const loaded = new Map();
let windowConnection;

async function exchange(key, request, via, token) {
  const text = { version: extensionVersion(), request };
  if (token) text.window = token;
  const sent = await seal(key, text);
  return opened(key, sent, await via(sent.message));
}

/** Checks the identity associated with a key, with a request containing no secrets. */
function statusMatches(candidate, reply) {
  const id = reply.vault_id;
  if (id === undefined) return candidate.vaultId === undefined;
  return validVaultId(id) && (candidate.vaultId === undefined || candidate.vaultId === id);
}

async function discover(via, retry = true) {
  const cached = active.get(via);
  const candidates = await connections();
  if (cached) candidates.sort((a, b) => Number(b.ref === cached.ref) - Number(a.ref === cached.ref));
  for (const candidate of candidates) {
    const reply = await exchange(candidate.key, { type: "status" }, via);
    if (reply.code === "not_paired") continue;
    if (reply.type !== "status") return { status: heard(reply) };
    if (!statusMatches(candidate, reply)) return { status: BAD_ANSWER };
    const found = await confirmConnection(candidate, reply.vault_id);
    if (!found) return retry ? discover(via, false) : { status: NOT_PAIRED };
    loaded.set(found.ref, found);
    active.set(via, found);
    return { connection: found.ref, status: heard(reply) };
  }
  return { status: NOT_PAIRED };
}

/** Finds the active vault with sealed status probes only, starting with the last key that answered. */
export function selectConnection({ via = send } = {}) {
  const finding = discovering.get(via);
  if (finding) return finding;
  const running = discover(via).then((selection) => {
    if (!selection.connection) active.delete(via);
    return selection;
  }).finally(() => discovering.delete(via));
  discovering.set(via, running);
  return running;
}

/** A rejected or unfinished pairing may not change any of the vault's confirmed keys. */
export async function confirmWaiting(ref) {
  const waiting = await waitingConnection();
  if (!waiting || waiting.ref !== ref) return NOT_PAIRED;
  const reply = await exchange(waiting.key, { type: "status" }, send);
  if (reply.type !== "status") return reply;
  if (!statusMatches(waiting, reply)) return BAD_ANSWER;
  const accepted = await confirmConnection(waiting, reply.vault_id, true);
  if (!accepted) return NOT_PAIRED;
  loaded.set(accepted.ref, accepted);
  active.set(send, accepted);
  return heard(reply);
}

/** Pins every request made by the popup to the connection it selected when it opened. */
export function setWindowConnection(connection) {
  windowConnection = connection ?? null;
}

/**
 * Sends an operation once with its own connection. If the app no longer accepts that key,
 * fresh work can discover again. The refused operation is never sent to another vault.
 */
export async function ask(request, { window: token = windowToken, via = send, connection = windowConnection } = {}) {
  let selected;
  if (connection !== undefined) {
    if (!validVaultId(connection)) return NOT_PAIRED;
    selected = loaded.get(connection) ?? (await connections()).find((one) => one.ref === connection);
  } else {
    if (request.type === "status") return (await selectConnection({ via })).status;
    selected = active.get(via);
    if (!selected) {
      const found = await selectConnection({ via });
      if (!found.connection) return found.status;
      selected = loaded.get(found.connection);
    }
  }
  if (!selected) return NOT_PAIRED;
  const reply = await exchange(selected.key, request, via, token);
  if (reply.code === "not_paired" && active.get(via)?.ref === selected.ref) active.delete(via);
  if (request.type === "status" && reply.type === "status" && !statusMatches(selected, reply)) return BAD_ANSWER;
  return heard(reply);
}

/** The token of the extension's window, in this window's memory only (popup/window.js). */
let windowToken;

/** Sets (or, with nothing, forgets) the token this window names in its requests. */
export function setWindow(token) {
  windowToken = typeof token === "string" && /^[0-9a-f]{32}$/.test(token) ? token : undefined;
}

// The version of the extension the app has in use, named in its answers to `status` and
// `logins` (an answer opened, so the app's own): told to update.js, which reloads into a newer
// one at the extension's next request.
let versionListener = () => {};

/** `listener(version)` hears the version of the extension the app has in use. */
export function onExtensionVersion(listener) {
  versionListener = listener;
}

function heard(reply) {
  noteWarnings(reply);
  if (typeof reply?.extension_version === "string") {
    try {
      versionListener(reply.extension_version);
    } catch {
      // Nothing to do with the answer itself.
    }
  }
  return reply;
}

/** The origin of an address, or "" when it has none worth comparing. */
export function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return "";
  }
}

// A login typed into a page and not saved yet waits here, per tab, for the person's answer.
// `chrome.storage.session` lives in memory only, is never written to disk, and is closed to
// content scripts; an offer not answered within two minutes is dropped.
//
// The extension's setting "Vault offers to save passwords, not the browser" decides whether
// anything typed is kept at all. Turned off, Vault keeps and offers nothing typed into
// sign-in forms (the browser's own saving takes over): the background worker reads nothing
// a page sends, an offer already waiting is dropped, and none is handed out or saved.

const PENDING = "pendingSaves";
const PENDING_FOR_MS = 2 * 60 * 1000;

/** Whether Vault keeps and offers to save what is typed into sign-in forms (on unless turned off). */
export async function vaultSaves() {
  const { vaultSaves: on = true } = await chrome.storage.local.get("vaultSaves");
  return on === true;
}

// The app's warnings about other sites (Settings → Browser extension): a password pasted or
// sent on a page that isn't its login's site, a page that only looks like a saved site. The
// app decides, and says `"warns": false` in its answers about a page's logins and its status
// while they are off; that is written down here as `vaultWarns`, so content.js reads nothing
// typed for them and the worker sends nothing to compare. Not said yet counts as on (the
// app's default): the app then refuses to compare, and nothing is shown.

let detectedAgent = false;

export function updateDetectedAgent(active) {
  if (detectedAgent === active) return false;
  detectedAgent = active;
  return true;
}

export function agentDetected() {
  return detectedAgent;
}

/** Whether the person asked to keep agent mode on for this browser. */
export async function manualAgentChosen() {
  try {
    const { vaultAgent: on = false } = await chrome.storage.local.get("vaultAgent");
    return on === true;
  } catch {
    return false;
  }
}

/** A fresh paired-session signal or the person's persistent choice. */
export async function agentChosen() {
  return detectedAgent || await manualAgentChosen();
}

/** Whether the app's warnings about other sites are on, as its last answer said. */
export async function vaultWarns() {
  try {
    const { vaultWarns: on = true } = await chrome.storage.local.get("vaultWarns");
    return on === true;
  } catch {
    return true;
  }
}

/** Writes down what an answer about a page's logins, or the status, says of the warnings. */
async function noteWarnings(reply) {
  if (reply?.type !== "logins" && reply?.type !== "status") return;
  const on = reply.warns !== false;
  try {
    if ((await vaultWarns()) !== on) await chrome.storage.local.set({ vaultWarns: on });
  } catch {
    // No storage here (a test, the extension going away): nothing to note.
  }
}

// The waiting logins are one stored map, read and written by the worker and the extension's
// window: every change runs alone (a lock both share), so one based on an old copy can't
// bring back an offer just dropped or lose another tab's.
let queue = Promise.resolve();
function alone(work) {
  const locks = globalThis.navigator?.locks;
  if (locks?.request) return locks.request(PENDING, () => work());
  // No Web Locks here (not in an extension): one at a time in this context.
  const run = queue.then(work, work);
  queue = run.catch(() => {});
  return run;
}

async function stored() {
  return (await chrome.storage.session.get(PENDING))[PENDING] || {};
}

/**
 * The mark on the toolbar button for a login waiting to be saved in tab `tabId`: set where the
 * browser shows no card in pages (content.js, background.js), taken off with the offer.
 */
export function markOffer(tabId, on) {
  try {
    chrome.action.setBadgeText({ tabId: Number(tabId), text: on ? "1" : "" }).catch(() => {});
  } catch {
    // No toolbar button to mark (or no such tab any more).
  }
}

// The helpers below run inside `alone` only.

async function clearAll() {
  const all = await stored();
  if (Object.keys(all).length === 0) return;
  await chrome.storage.session.set({ [PENDING]: {} });
  for (const tab of Object.keys(all)) {
    chrome.tabs.sendMessage(Number(tab), { kind: "close", which: "save" }, { frameId: 0 }).catch(() => {});
    markOffer(tab, false);
  }
}

async function current() {
  if (!(await vaultSaves())) {
    await clearAll();
    return {};
  }
  const all = await stored();
  const now = Date.now();
  let dropped = false;
  for (const tab of Object.keys(all)) {
    if (now - all[tab].at > PENDING_FOR_MS) {
      delete all[tab];
      markOffer(tab, false);
      dropped = true;
    }
  }
  if (dropped) await chrome.storage.session.set({ [PENDING]: all });
  return all;
}

/** Drops every login waiting to be saved, and closes the cards that offer them. */
export function dropPendingSaves() {
  return alone(clearAll);
}

/** Whether a login waits to be saved in any tab (an update that reloads the extension waits too). */
export async function savesWaiting() {
  return Object.keys(await stored()).length > 0;
}

/** The login waiting to be saved for this tab, or `undefined` (always, while saving is off). */
export function pendingSave(tabId) {
  return alone(async () => (await current())[tabId]);
}

/** Keeps (or, with `undefined`, drops) the login waiting for this tab; kept only while saving is on. */
export function setPendingSave(tabId, pending) {
  return alone(async () => {
    const all = await current();
    if (pending && !(await vaultSaves())) return;
    if (pending) all[tabId] = { ...pending, at: Date.now() };
    else {
      delete all[tabId];
      markOffer(tabId, false);
    }
    await chrome.storage.session.set({ [PENDING]: all });
    // Turned off while this was written: nothing typed stays.
    if (pending && !(await vaultSaves())) await clearAll();
  });
}

/**
 * Drops the login waiting for this tab only if it still is offer `id` (the one a card or the
 * window acted on), never a newer one that came meanwhile. Whether it was dropped.
 */
export function dropPendingSave(tabId, id) {
  return alone(async () => {
    const all = await current();
    if (typeof id !== "string" || all[tabId]?.id !== id) return false;
    delete all[tabId];
    markOffer(tabId, false);
    await chrome.storage.session.set({ [PENDING]: all });
    return true;
  });
}

/**
 * The request that updates the saved password of a waiting offer. With the stamp the app gave
 * when it compared (newer apps), it is bound to that version of the login and its username:
 * the app refuses (`changed_since`) a login changed since. An older app gave none, and gets
 * the request it knows.
 */
export function updateRequest(pending) {
  const request = { type: "update", url: pending.url, id: pending.update.id, password: pending.password };
  if (pending.update.stamp) Object.assign(request, { username: pending.username, stamp: pending.update.stamp });
  return request;
}
