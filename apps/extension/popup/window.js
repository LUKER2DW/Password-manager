// This window opens only for the person (crates/browser/src/window.rs): before the app lists
// the vault or shows, copies or opens anything here, the person is verified, by Windows Hello
// where the app offers it, else by the item lock's PIN or password typed here. The app then
// hands over a token, which this window names in its requests (app.js `setWindow`) and keeps
// in its memory only; the worker keeps it meanwhile for the window opened next, since a popup
// closes when the Hello prompt takes the focus (window-worker.js).
//
// What a page's own fields get (the card under a field, the save card) needs none of this.

import { setWindow } from "../app.js";
import { here, routes } from "./state.js";
import { $, explain, forPlatform, mark, t, view } from "./ui.js";

const KEY = "vaultWindow";

/** The port the worker watches: when this window closes, a token of one use ends. */
let port;

function watched() {
  if (!port) {
    try {
      port = chrome.runtime.connect({ name: "vault-window" });
    } catch {
      port = undefined;
    }
  }
  return port;
}

/** The token kept for this window, if any, claimed and named from now on. */
export async function claimWindow() {
  let kept;
  try {
    kept = (await chrome.storage.session.get(KEY))[KEY];
  } catch {
    kept = undefined;
  }
  const token = kept?.connection === here.connection && typeof kept?.token === "string" ? kept.token : undefined;
  setWindow(token);
  here.window = token;
  if (token) watched()?.postMessage({ claimed: token });
  return Boolean(token);
}

/** The app refused the token (run out, the vault locked): forgotten here and in the worker. */
export async function dropWindow() {
  const token = here.window;
  setWindow(undefined);
  here.window = undefined;
  try {
    const kept = (await chrome.storage.session.get(KEY))[KEY];
    if (kept?.token === token) await chrome.storage.session.remove(KEY);
  } catch {
    // Nothing kept, or nothing to reach: the app refuses the token anyway.
  }
}

/** Asks the worker to have the app verify the person; the token stays with the worker. */
async function openWith(details) {
  try {
    return (await chrome.runtime.sendMessage({ kind: "open-window", connection: here.connection, ...details })) ?? { type: "error", code: "failed" };
  } catch {
    return { type: "error", code: "failed" };
  }
}

/** Whether the person turned Windows Hello away in this window already (no second prompt by itself). */
let helloTried = false;

/**
 * The verify view: says what opens the window and asks for it. With Windows Hello, its prompt
 * comes at once (the first time in this window); the button asks again. With the PIN or the
 * item password, a field. `then()` runs once the window is open.
 */
export async function showVerify(then) {
  await dropWindow();
  view("foot", "verify");
  mark("verify", "");
  $("verify-title").textContent = t("verifyTitle");
  $("verify-error").textContent = "";
  const ways = await openWith({});
  if (ways.type === "window_opened") return opened(then);
  if (ways.type !== "verify") {
    if (ways.code === "unsupported") return say(t(forPlatform("verifySetupText")));
    return explain(ways.code);
  }
  const hello = ways.hello === true;
  const typed = ways.check === "pin" || ways.check === "password";
  const pin = ways.check === "pin";
  $("verify-text").textContent = t(
    hello ? (typed ? (pin ? "verifyHelloOrPin" : "verifyHelloOrPassword") : "verifyHello") : pin ? "verifyPin" : "verifyPassword",
  );
  $("verify-hello").hidden = !hello;
  $("verify-hello-text").textContent = t("verifyHelloButton");
  $("verify-form").hidden = !typed;
  const input = $("verify-input");
  input.value = "";
  input.placeholder = t(pin ? "pinLabel" : "passwordLabel");
  input.setAttribute("aria-label", t(pin ? "pinLabel" : "passwordLabel"));
  input.inputMode = pin ? "numeric" : "text";
  input.maxLength = pin ? 8 : 256;
  input.classList.toggle("pin", pin);
  $("verify-go").textContent = t("verifyOpen");
  $("verify-go").classList.toggle("primary", !hello);
  $("verify-go").classList.toggle("plain", hello);
  const askHello = async () => {
    $("verify-hello").disabled = true;
    $("verify-error").textContent = t("verifyWaiting");
    const reply = await openWith({ hello: true });
    $("verify-hello").disabled = false;
    if (reply.type === "window_opened") return opened(then);
    helloTried = true;
    $("verify-error").textContent = reply.type === "verify" ? t("verifyHelloNo") : "";
    if (reply.type === "error") explainOr(reply.code);
  };
  $("verify-hello").onclick = askHello;
  $("verify-form").onsubmit = async (event) => {
    event.preventDefault();
    const check = input.value;
    if (!check) return;
    input.value = "";
    $("verify-go").disabled = true;
    const reply = await openWith({ check });
    $("verify-go").disabled = false;
    if (reply.type === "window_opened") return opened(then);
    if (reply.code === "wrong_check") {
      $("verify-error").textContent = reply.left === 1 ? t("wrongCheckLast") : t("wrongCheck", String(reply.left));
      return input.focus();
    }
    explainOr(reply.code);
  };
  if (hello && !helloTried) return askHello();
  if (typed) input.focus();
  else $("verify-hello").focus();
}

/** A refusal other than a wrong answer: in words, in place of the view. */
function explainOr(code) {
  if (code && code !== "unverified") explain(code);
}

/** Nothing here can verify the person: said, with where to set it up. */
function say(text) {
  $("verify-text").textContent = text;
  $("verify-hello").hidden = true;
  $("verify-form").hidden = true;
}

async function opened(then) {
  await claimWindow();
  then();
}

/** Back to the verify view from anywhere (the app said the token is no good any more). */
export function verifyAgain() {
  return showVerify(() => routes.refresh());
}
