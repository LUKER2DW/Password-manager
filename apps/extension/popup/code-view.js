// A login's one-time code on screen, as its password is: dots and an eye. The eye asks the app
// for the current code (the PIN, or Windows Hello where the app offers it, unless one right
// answer still lasts: Settings → Item lock in the app decides, never this window). The code
// then shows in two halves, with the seconds it has left written beside it and a thin bar under
// it draining with its period, and stays shown as it changes (the app handed over the codes of
// the next few minutes with it, never the key), until the person hides it: its eye, another
// view, the window closing, or the vault locking (asked of the app every few seconds while a
// code is shown). Once the codes given run out it goes back to dots.
// Used by a login's page (entry.js) and by the Codes place (codes.js).

import { ask } from "../app.js";
import { spacedCode } from "./cells.js";
import { codeTimeline, idleTime } from "./countdown.js";
import { guarded } from "./guard.js";
import { anyShown, hideSecrets, keepShown } from "./secrets.js";
import { here, routes } from "./state.js";
import { explainRefusal, eye, t } from "./ui.js";

const CODE_DOTS = "••• •••";
const SVG = "http://www.w3.org/2000/svg";
/** How often the app is asked whether the vault is still open while a code is shown. */
const WATCH_MS = 8_000;

/** What hides each shown code sooner (its eye clicked again), by its eye. */
const hiders = new WeakMap();

/** The seconds beside a code and its pie (as in the app), for a code drawn by script. */
export function codeClockElement() {
  const clock = document.createElement("span");
  clock.className = "code-clock";
  clock.setAttribute("role", "timer");
  clock.hidden = true;
  const seconds = document.createElement("span");
  seconds.className = "secs";
  clock.append(seconds, pieElement());
  return clock;
}

/** The pie: a ring that empties with the code's period. */
function pieElement() {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("class", "pie");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("aria-hidden", "true");
  const ring = document.createElementNS(SVG, "circle");
  ring.setAttribute("class", "ring");
  const left = document.createElementNS(SVG, "circle");
  left.setAttribute("class", "left");
  for (const circle of [ring, left]) {
    circle.setAttribute("cx", "10");
    circle.setAttribute("cy", "10");
    circle.setAttribute("r", "8");
  }
  svg.append(ring, left);
  return svg;
}

/** The clock's seconds, pie and bar at `seconds` left, `fraction` of the period (1 → 0). */
function setClock(parts, seconds, fraction) {
  const secs = parts.clock.querySelector(".secs") ?? parts.clock;
  secs.textContent = t("secondsBeside", seconds);
  parts.clock.setAttribute("aria-label", t("secondsShort", seconds));
  parts.clock.classList.toggle("ending", seconds <= 5);
  const left = parts.clock.querySelector(".pie .left");
  // The ring's length is 2π·8 ≈ 50.27: what is left of it, drawn from the top.
  if (left) left.style.strokeDasharray = `${(50.27 * fraction).toFixed(2)} 60`;
  if (parts.bar) {
    parts.bar.hidden = false;
    parts.bar.firstElementChild.style.transform = `scaleX(${fraction.toFixed(3)})`;
    parts.bar.classList.toggle("ending", seconds <= 5);
  }
}

/** The bar under a shown code that drains with its period. */
export function codeBarElement() {
  const bar = document.createElement("span");
  bar.className = "code-bar";
  bar.setAttribute("aria-hidden", "true");
  bar.hidden = true;
  bar.append(document.createElement("i"));
  return bar;
}

/** The eye button, as the password's. */
export function eyeElement() {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "eye";
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const open = document.createElementNS(SVG, "g");
  open.setAttribute("class", "open");
  const lid = document.createElementNS(SVG, "path");
  lid.setAttribute(
    "d",
    "M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0",
  );
  const pupil = document.createElementNS(SVG, "circle");
  for (const [name, value] of [
    ["cx", "12"],
    ["cy", "12"],
    ["r", "3"],
  ]) {
    pupil.setAttribute(name, value);
  }
  open.append(lid, pupil);
  const shut = document.createElementNS(SVG, "path");
  shut.setAttribute("class", "shut");
  shut.setAttribute("d", "M3 10.5c4.8 5.6 13.2 5.6 18 0M7 14.2l-1.6 2.6M12 15.6v3M17 14.2l1.6 2.6");
  svg.append(open, shut);
  button.append(svg);
  return button;
}

/** Dots, the eye shut (or no eye, when the app can't show codes here). */
function reset(parts) {
  if (!parts) return;
  parts.digits.textContent = CODE_DOTS;
  parts.digits.classList.remove("shown");
  parts.clock.hidden = !parts.period;
  if (parts.bar) parts.bar.hidden = !parts.period;
  if (parts.period) {
    const idle = idleTime(parts.period, Date.now());
    setClock(parts, idle.seconds, idle.fraction);
  }
  parts.eye.hidden = !here.showsCodes;
  eye(parts.eye, false);
}

// ---- while a code is shown, the vault may lock in the app: asked every few seconds ----

let watching = 0;

function watchLock() {
  if (watching) return;
  watching = setInterval(async () => {
    if (!anyShown()) {
      clearInterval(watching);
      watching = 0;
      return;
    }
    const status = await ask({ type: "status" });
    if (status?.locked === true || status?.code === "locked" || status?.code === "not_paired") {
      clearInterval(watching);
      watching = 0;
      hideSecrets();
      routes.refresh();
    }
  }, WATCH_MS);
}

function show(parts, reply) {
  // One shown at a time per eye: what showed before goes first (its clock stops writing).
  hiders.get(parts.eye)?.();
  const line = codeTimeline(reply, Date.now());
  parts.digits.classList.add("shown");
  parts.clock.hidden = line.counter;
  if (parts.bar) parts.bar.hidden = line.counter;
  eye(parts.eye, true);
  let hide = () => {};
  const tick = () => {
    const now = line.at(Date.now());
    if (now.expired) return hide();
    parts.digits.textContent = spacedCode(now.code);
    if (now.seconds === undefined) return;
    // Always the seconds in words beside the code, its pie, and the bar under it.
    setClock(parts, now.seconds, now.fraction);
  };
  tick();
  const timer = line.counter ? 0 : setInterval(tick, 250);
  hide = keepShown(
    () => {
      clearInterval(timer);
      hiders.delete(parts.eye);
      // Hidden (or the window moved on): back to dots, and showing it again asks again.
      reset(parts);
    },
    line.until - Date.now(),
    { capped: false },
  );
  hiders.set(parts.eye, hide);
  watchLock();
}

/**
 * Puts `entry`'s code behind dots and an eye. `find()` gives its elements (`digits`, `clock`,
 * `bar`, `eye`) as they are now: a PIN form may replace the view, and `again()` draws it anew.
 * `isHere()` says whether the person is still where the code was asked for; `shown()`
 * whether that view is on screen (not the PIN form).
 */
export function codeControl(entry, listing, { find, again, isHere, shown }) {
  // The period, when the app said it (`code_period`; 0 for a counter-based code: no clock).
  const period = Number(entry.code_period) > 0 ? Number(entry.code_period) : 0;
  const found = () => {
    const parts = find();
    if (parts) parts.period = period;
    return parts;
  };
  const parts = found();
  reset(parts);
  // While dots: the time left still moves, until the row leaves the window.
  if (period && parts) {
    const idle = setInterval(() => {
      const now = found();
      if (!now || !now.digits.isConnected) return clearInterval(idle);
      if (now.digits.classList.contains("shown")) return;
      const time = idleTime(period, Date.now());
      setClock(now, time.seconds, time.fraction);
    }, 500);
  }
  // A click while the code is on its way is ignored: two answers would show it twice, and
  // the first one's clock would keep writing it after the eye hid the second.
  let asking = false;
  parts.eye.onclick = async () => {
    const hide = hiders.get(parts.eye);
    if (hide) return hide();
    if (asking) return;
    asking = true;
    let reply;
    try {
      reply = await guarded(entry, listing, { type: "reveal", id: entry.id, what: "code" }, t("showButton"), again);
    } finally {
      asking = false;
    }
    if (!reply || !isHere()) return;
    if (reply.type !== "code_shown" && (reply.code === "bad_request" || reply.type !== "error")) {
      // An app older than codes shown here doesn't understand the question; whatever else
      // it answered is dropped unread. The eye goes; Copy and Fill stay.
      for (const name of Object.keys(reply)) reply[name] = undefined;
      here.showsCodes = false;
      if (!shown()) again();
      else reset(found());
      return;
    }
    if (reply.type !== "code_shown") return explainRefusal(reply, listing);
    if (!shown()) again();
    const now = found();
    if (now) show(now, reply);
    reply.code = "";
    if (Array.isArray(reply.next)) reply.next.fill("");
  };
}
