// A password or code shown in this window is kept on screen no longer than it is looked at:
// it goes after its time (a password SHOW_FOR_MS at most; a code when the codes the app gave
// run out), when the window shows something else, and when the window closes or is hidden. Nothing shown is ever written anywhere (no
// `chrome.storage`): it lives in the page's text, and that text is emptied.

import { SHOW_FOR_MS } from "./countdown.js";

const shown = new Set();

function drop(secret) {
  if (!shown.delete(secret)) return;
  clearTimeout(secret.timer);
  try {
    secret.hide();
  } catch {
    // Hiding one never stops the others from hiding.
  }
}

/**
 * Something shown; `hide` takes it off the screen. It goes by itself after `ms` (no later than
 * SHOW_FOR_MS unless `capped` is false: a one-time code, which follows its own clock). Returns
 * the function that hides it sooner (the eye clicked again).
 */
export function keepShown(hide, ms = SHOW_FOR_MS, { capped = true } = {}) {
  const secret = { hide, timer: 0 };
  const wait = Math.max(0, capped ? Math.min(ms, SHOW_FOR_MS) : Math.min(ms, 2 ** 31 - 1));
  secret.timer = setTimeout(() => drop(secret), wait);
  shown.add(secret);
  return () => drop(secret);
}

/** Whether anything is on screen now. */
export function anyShown() {
  return shown.size > 0;
}

/** Takes everything shown off the screen (another view, the window closing). */
export function hideSecrets() {
  for (const secret of [...shown]) drop(secret);
}

addEventListener("pagehide", hideSecrets);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") hideSecrets();
});
