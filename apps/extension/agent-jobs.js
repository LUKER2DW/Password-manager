// An AI agent's sign-ins (crates/browser/src/agents.rs), done by this extension.
//
// The agent asks the desktop app through `vault-mcp`; the person approves each sign-in in the
// app (the site, the login, Windows Hello). The approved fill is a job this worker picks up:
// while the person says an AI agent uses this browser (the extension's window, `vaultAgent`,
// agent.js), it asks the app every second over one native port kept open meanwhile, which
// also keeps this worker running.
//
// Rules, whatever the agent or a page does:
// - the tab is found here, among the browser's own tabs, on the job's origin only (the tab
//   the agent named must be on it too); several and none named: nothing is guessed;
// - the login or code is asked for with the tab's own address, and the app gives it only for
//   that origin, once per job; it is typed by `fillLogin` / `fillCode` (fill.js), which check
//   the origin again in the page. A change of password (the person's list of passwords to
//   change) is typed by `fillChange`: the current and the new password, the new one saved as
//   pending in the app before it was handed out;
// - a form that sends to the job's origin is sent at once (`sendFilled`). What was filled is
//   cleared once the page has it, and a password field turned into a text field is cleared at once;
// - nothing secret goes back: the app hears how it went (`agent_done`), by name.
//
// Nothing is drawn in pages: agent.js keeps the cards out while an agent drives the browser.

import { agentChosen, agentDetected, ask, manualAgentChosen, originOf, pendingSave, selectConnection, updateDetectedAgent } from "./app.js";
import { bindAgentDocument, clearAgentFill, fillChange, fillCode, fillLogin, sendFilled } from "./fill.js";

const HOST = "vault.desktop.browser_host";
/** How often the app is asked while an agent is connected; and while none is. */
const EVERY_MS = 1000;
const IDLE_MS = 5000;

// ---- the native port, one question at a time ----

let port;
const waiting = [];
const fills = new Map();
let activeSession;

async function clearTabFill(tabId) {
  const fill = fills.get(tabId);
  if (!fill) return;
  fills.delete(tabId);
  try {
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: clearAgentFill,
      args: [fill.origin, fill.id],
    });
  } catch {
    // The document may have closed. Its own cleanup timer is the fallback.
  }
}

async function useSession(session) {
  if (session === activeSession) return;
  activeSession = session;
  await Promise.all(Array.from(fills.keys(), clearTabFill));
}

async function publishAgentMode(active) {
  if (!updateDetectedAgent(active)) return;
  const tabs = await chrome.tabs.query({}).catch(() => []);
  await Promise.all(tabs.map(tab =>
    chrome.tabs.sendMessage(tab.id, { kind: "agent-mode-changed", active }).catch(() => {})));
}

function closePort() {
  const closing = port;
  port = undefined;
  void useSession(undefined);
  try {
    closing?.disconnect();
  } catch {
    // Already gone.
  }
  for (const resolve of waiting.splice(0)) resolve({ type: "error", code: "not_running" });
}

/** Sends one raw message over the port and resolves with the app's answer (in order). */
function viaPort(message) {
  return new Promise((resolve) => {
    try {
      if (!port) {
        const opened = chrome.runtime.connectNative(HOST);
        port = opened;
        opened.onMessage.addListener((reply) => {
          if (port !== opened) return;
          const next = waiting.shift();
          next?.(reply && typeof reply.type === "string" ? reply : { type: "error", code: "bad_request" });
        });
        opened.onDisconnect.addListener(() => {
          if (port === opened) closePort();
        });
      }
      waiting.push(resolve);
      port.postMessage(message);
    } catch {
      closePort();
      resolve({ type: "error", code: "not_running" });
    }
  });
}

// ---- what the app hands out, read strictly ----

/** The job in an `agent_job` answer, when it is one: `{ id, origin, what, tab }`. */
export function jobOf(raw) {
  if (!raw || typeof raw !== "object") return undefined;
  const { id, origin, what, tab } = raw;
  if (typeof id !== "string" || !/^[0-9a-f]{32}$/.test(id)) return undefined;
  if (typeof origin !== "string" || !origin.startsWith("https://") || originOf(origin) !== origin) return undefined;
  if (!["login", "code", "review_save", "change", "generate"].includes(what)) return undefined;
  if (tab !== null && tab !== undefined && !Number.isInteger(tab)) return undefined;
  return { id, origin, what, tab: Number.isInteger(tab) ? tab : undefined };
}

/**
 * The tab a job is for, among `tabs` (the browser's): the one the agent named when it is on
 * the job's origin, else the only tab on that origin, else the only active one of several.
 * Otherwise why not, as the app's outcome names it.
 */
export function pickTab(tabs, job) {
  if (job.tab !== undefined) {
    const named = tabs.find((tab) => tab.id === job.tab);
    if (!named) return "no_tab";
    return originOf(named.url) === job.origin ? named : "wrong_page";
  }
  const there = tabs.filter((tab) => originOf(tab.url) === job.origin);
  if (there.length === 1) return there[0];
  if (there.length === 0) return "no_tab";
  const active = there.filter((tab) => tab.active);
  return active.length === 1 ? active[0] : "choose_tab";
}

/** What `fillLogin` / `fillCode` said, as the app's outcome; `undefined` when filled. */
export function fillProblem(what, result) {
  const filled = what === "code" ? ["filled"] : ["change", "generate"].includes(what) ? ["both", "new_only"] : ["both", "password", "username"];
  if (filled.includes(result)) return undefined;
  switch (result) {
    case "wrong_page":
    case "wrong_account":
    case "choose_field":
    case "insecure_form":
    case "no_change_form":
    case "password_rules":
      return result;
    case "none":
      return "no_fields";
    default:
      return "failed";
  }
}

// ---- doing a job ----

/** Older desktop apps may ask to open a tab's offer for manual review. */
export async function reviewSave(job, tab, connection) {
  const pending = await pendingSave(tab.id);
  if (originOf(pending?.url) !== job.origin || pending.connection !== connection) return "no_save_offer";
  const current = await chrome.tabs.get(tab.id);
  if (originOf(current.url) !== job.origin) return "wrong_page";
  if ((await pendingSave(tab.id))?.id !== pending.id) return "no_save_offer";
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (front?.id !== tab.id) return "activate_tab";
  if (originOf(front.url) !== job.origin || (await pendingSave(tab.id))?.id !== pending.id) {
    return "no_save_offer";
  }
  try {
    await chrome.action.openPopup({ windowId: front.windowId });
    return "review_opened";
  } catch {
    return "review_unavailable";
  }
}

async function runJob(job, connection, session) {
  const send = (request) => ask(request, { via: viaPort, connection });
  const done = (outcome) => {
    if (activeSession === session) return send({ type: "agent_done", job: job.id, outcome });
  };
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({});
  } catch {
    // No tabs to look at: none of the site.
  }
  const tab = pickTab(tabs, job);
  if (typeof tab === "string") return done(tab);
  if (job.what === "review_save") {
    return done(await reviewSave(job, tab, connection).catch(() => "failed"));
  }
  await clearTabFill(tab.id);
  if (activeSession !== session) return;
  let target = { tabId: tab.id, frameIds: [0] };
  let document;
  try {
    const [bound] = await chrome.scripting.executeScript({
      target, func: bindAgentDocument, args: [job.origin],
    });
    document = bound?.result;
    if (typeof bound?.documentId === "string" && bound.documentId) {
      target = { tabId: tab.id, documentIds: [bound.documentId] };
    }
  } catch {
    return done("wrong_page");
  }
  if (typeof document !== "string" || activeSession !== session) return done("wrong_page");
  const fillPermit = { document, until: Date.now() + 5000 };
  let reply = await send({ type: "agent_fill", job: job.id, url: tab.url, document });
  const generate = job.what === "generate";
  const kind = job.what === "code" ? "code" : job.what === "change" || generate ? "change" : "fill";
  if (reply.type !== kind) return done("refused");
  const origin = reply.origin;
  if (origin !== job.origin) return done("wrong_page");
  const args = kind === "code"
    ? [origin, reply.code, null, job.id, fillPermit]
    : kind === "change"
      ? [origin, reply.current, reply.new, job.id, typeof reply.username === "string" ? reply.username : "", generate, fillPermit]
      : [origin, reply.username, reply.password, null, job.id, fillPermit];
  // The answer holds the secret: only `args` keeps it, until it is typed.
  reply = undefined;
  let result;
  try {
    if (activeSession !== session) return done("wrong_page");
    fills.set(tab.id, { id: job.id, origin });
    const [typed] = await chrome.scripting.executeScript({
      target,
      func: kind === "code" ? fillCode : kind === "change" ? fillChange : fillLogin,
      args,
    });
    result = typed?.result;
  } catch {
    await clearTabFill(tab.id);
    return done("wrong_page");
  } finally {
    args.fill("");
  }
  const problem = fillProblem(job.what, result);
  if (problem) {
    await clearTabFill(tab.id);
    return done(problem);
  }
  if (activeSession !== session) {
    // Disconnection can race the injection. Clear this job even if the worker already
    // removed it from the map while the browser was still typing.
    fills.set(tab.id, { id: job.id, origin });
    await clearTabFill(tab.id);
    return;
  }
  let sent;
  try {
    const submitPermit = { document, until: Date.now() + 5000 };
    const allowed = await send({ type: "agent_continue", job: job.id, url: tab.url, document });
    if (activeSession !== session || allowed?.type !== "agent_continue") {
      await clearTabFill(tab.id);
      return done("refused");
    }
    const [answer] = await chrome.scripting.executeScript({
      target,
      func: sendFilled,
      args: [origin, job.id, !generate, submitPermit],
    });
    sent = answer?.result;
  } catch {
    await clearTabFill(tab.id);
    return done("wrong_page");
  }
  if (["wrong_page", "wrong_account", "insecure_form"].includes(sent)) {
    await clearTabFill(tab.id);
    return done(sent);
  }
  if (result === "username" && sent === "submitted") return done("username_only");
  return done(sent === "submitted" ? "submitted" : "filled");
}

// ---- asking the app, while the person says an agent uses this browser ----

let timer;

function schedule(ms) {
  if (timer !== undefined) return;
  timer = setTimeout(tick, ms);
  timer?.unref?.();
}

async function tick() {
  timer = undefined;
  let delay = IDLE_MS;
  try {
    const manual = await manualAgentChosen();
    const via = manual || agentDetected() ? viaPort : undefined;
    const { connection, status } = await selectConnection({ via });
    const peek = status?.agent_job_peek === true;
    if (!connection || (!manual && !(peek && status.desktop_save_review))) {
      await useSession(undefined);
      await publishAgentMode(false);
      closePort();
      return;
    }
    const reply = await ask(peek ? { type: "agent_job", peek: true } : { type: "agent_job" }, { via, connection });
    if (reply?.type === "agent_job") {
      if (reply.agents === true) delay = EVERY_MS;
      const session = reply.session === undefined
        ? (reply.agents === true ? connection : undefined)
        : (typeof reply.session === "string" ? reply.session : undefined);
      await useSession(session);
      await publishAgentMode(peek && session !== undefined);
      const job = jobOf(reply.job);
      if (job && session !== undefined && activeSession === session && await agentChosen()) {
        if (!peek) {
          await runJob(job, connection, session);
        } else {
          const tab = pickTab(await chrome.tabs.query({}), job);
          if (typeof tab !== "string") {
            const claimed = await ask({ type: "agent_job", take: job.id }, { via: viaPort, connection });
            const chosen = jobOf(claimed.job);
            if (chosen?.id === job.id && claimed.session === session && activeSession === session) {
              await runJob(chosen, connection, session);
            }
          }
        }
      }
    } else {
      await useSession(undefined);
      await publishAgentMode(false);
    }
  } catch {
    await useSession(undefined);
    await publishAgentMode(false);
  } finally {
    schedule(delay);
  }
}

/** Starts asking when the person turns the agent choice on (and at each start of the worker). */
export function watchAgentJobs() {
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !("vaultAgent" in changes)) return;
      if (changes.vaultAgent.newValue !== true && !agentDetected()) closePort();
      schedule(0);
    });
  } catch {
    // No storage events: only the start below.
  }
  chrome.tabs?.onRemoved?.addListener((tabId) => fills.delete(tabId));
  schedule(0);
}
