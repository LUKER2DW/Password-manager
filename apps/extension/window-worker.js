// The worker's side of opening the extension's window (crates/browser/src/window.rs): the
// window asks here, not the app directly, because a popup closes as soon as the Windows Hello
// prompt takes the focus, and the app's answer must still be kept for the window opened next.
//
// The token the app hands over is kept in `chrome.storage.session` (memory only, never on
// disk, closed to content scripts) for the next window to claim, and forgotten when the
// window that claimed it closes, if the app said it ends with its window (one use). The app
// itself ends every token when the vault locks, and refuses one it doesn't know: a token kept
// here is never more than the app allows.
//
// Only the extension's own window may ask (`fromWindow`), never a page, a frame or another
// extension.

export const WINDOW_KEY = "vaultWindow";
const TOKEN = /^[0-9a-f]{32}$/;

/** Whether `sender` is the extension's own window (its popup page, in no tab). */
export function fromWindow(sender, popupUrl) {
  return (
    sender?.id === globalThis.chrome?.runtime?.id &&
    !sender.tab &&
    typeof sender.url === "string" &&
    sender.url.startsWith(popupUrl)
  );
}

/**
 * The window's `open-window`: asks the app to verify the person (`hello`: Windows Hello; or the
 * item lock's PIN or password the person typed, `check`), keeps the token it hands over, and
 * answers the window without it. `ask` is app.js's.
 */
export async function openWindow(message, ask, storage = chrome.storage.session) {
  const request = { type: "open_window", hello: message?.hello === true };
  if (typeof message?.check === "string" && message.check.length > 0 && message.check.length <= 256) {
    request.check = message.check;
  }
  const connection = message?.connection ?? null;
  const reply = await ask(request, { connection });
  if (reply?.type !== "window_opened") return reply;
  if (typeof reply.window !== "string" || !TOKEN.test(reply.window)) return { type: "error", code: "bad_answer" };
  const keep = Math.max(0, Number(reply.keep_seconds) || 0);
  await storage.set({ [WINDOW_KEY]: { token: reply.window, keep, connection } });
  return { type: "window_opened", keep_seconds: keep };
}

/**
 * A window's port (`vault-window`): it says which token it claimed; when it closes, a token
 * that ends with its window is forgotten here and in the app.
 */
export function watchWindow(port, ask, storage = chrome.storage.session) {
  let claimed;
  port.onMessage.addListener((message) => {
    if (typeof message?.claimed === "string" && TOKEN.test(message.claimed)) claimed = message.claimed;
  });
  port.onDisconnect.addListener(() => {
    if (claimed) closeWindow(claimed, ask, storage).catch(() => {});
  });
}

/** The window holding `token` closed. */
export async function closeWindow(token, ask, storage = chrome.storage.session) {
  const kept = (await storage.get(WINDOW_KEY))[WINDOW_KEY];
  if (kept?.token !== token || kept.keep > 0) return false;
  await storage.remove(WINDOW_KEY);
  await ask({ type: "close_window" }, { window: token, connection: kept.connection ?? null });
  return true;
}
