// How long a secret stays on screen. A shown password goes back to dots after SHOW_FOR_MS (15
// seconds, as in the desktop app). A one-time code stays until the person hides it (its eye,
// another view, the window closing, the vault locking), changing with the clock: the app hands
// over the codes of the next few minutes with it (`next`), never the key that makes them, and
// once those run out it goes back to dots. Neither comes back by itself: showing again asks
// again (the PIN, or Windows Hello where the app offers it), so it is the person's click.
//
// No DOM and no `chrome` here: tested on its own (test/popup.test.mjs).

export const SHOW_FOR_MS = 15_000;

/**
 * The time a code has left while it is still dots: the same for everyone (the clock and the
 * code's period, never its key), so it shows before the code does, as in the app. Its time
 * step is `floor(unix_time / period)`; the seconds are rounded up, as the app shows them.
 */
export function idleTime(period, now) {
  const span = Math.max(1, Number(period) || 30);
  // In whole milliseconds first: a Unix time in seconds loses its fraction to rounding.
  const into = (((now % (span * 1000)) + span * 1000) % (span * 1000)) / 1000;
  const seconds = Math.max(1, Math.ceil(span - into));
  return { seconds, fraction: Math.min(1, (span - into) / span) };
}

/** Whole seconds left until `until` (rounded up, never below zero). */
export function secondsLeft(until, now) {
  return Math.max(0, Math.ceil((until - now) / 1000));
}

/**
 * When the code the app answered ends, on this computer's clock (the app's too): its `ends`
 * (milliseconds since the Unix epoch) when it says one that fits the answer, else `left`
 * whole seconds counted from `shownAt`, as an older app's answer is timed.
 */
function endOf({ ends, left }, shownAt, span) {
  const first = Math.max(0, Number(left) || 0) * 1000;
  const exact = Number(ends);
  // Within a period of what `left` says (it is that, rounded, less the time the answer took).
  if (Number.isFinite(exact) && exact > 0 && Math.abs(exact - (shownAt + first)) <= span) return exact;
  return shownAt + first;
}

/**
 * The timeline of a code the app answered with `{ code, left, ends, period, next }` at
 * `shownAt` (milliseconds): `code` until it ends (`ends` on the app's clock, the browser's
 * too, so neither rounding nor the answer's way here makes it late; `left` seconds from
 * `shownAt` from an app older than `ends`), then each of `next` for a whole `period`. `until`
 * is when the last one runs out. At any time `now`: the code to show, the seconds it has left
 * (rounded up, as the app shows them) and that as a part of its period (1 → 0, for the bar),
 * and whether all have run out. A counter-based code (`left` 0) stays as it is, with no clock
 * (`seconds` undefined).
 */
export function codeTimeline({ code, left, ends, period, next }, shownAt) {
  const span = Math.max(1, Number(period) || 30) * 1000;
  const later = Array.isArray(next) ? next.filter((one) => typeof one === "string" && one) : [];
  const codes = [String(code ?? "")];
  if (!(Number(left) > 0)) {
    return { until: Infinity, counter: true, at: () => ({ code: codes[0], seconds: undefined, fraction: 1, expired: !codes[0] }) };
  }
  codes.push(...later);
  const firstEnds = endOf({ ends, left }, shownAt, span);
  // Before this, the clock went back: nothing shown is trusted.
  const begins = Math.min(shownAt, firstEnds - span);
  const until = firstEnds + later.length * span;
  return {
    until,
    counter: false,
    at(now) {
      if (now >= until || now < begins) return { code: "", seconds: 0, fraction: 0, expired: true };
      const index = now < firstEnds ? 0 : 1 + Math.floor((now - firstEnds) / span);
      const remaining = Math.max(0, firstEnds + index * span - now);
      return {
        code: codes[index],
        seconds: Math.ceil(remaining / 1000),
        fraction: Math.min(1, remaining / span),
        expired: false,
      };
    },
  };
}
