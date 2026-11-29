// How long a secret stays on screen. A shown password goes back to dots after SHOW_FOR_MS (15
// seconds, as in the desktop app). A one-time code stays until the person hides it (its eye,
// another view, the window closing, the vault locking), changing with the clock: the app hands
// over the codes of the next few minutes with it (`next`), never the key that makes them, and
// once those run out it goes back to dots. Neither comes back by itself: showing again asks
// again (the PIN, or Windows Hello where the app offers it), so it is the person's click.
//
// No DOM and no `chrome` here: tested on its own (test/popup.test.mjs).

export const SHOW_FOR_MS = 15_000;

/** Whole seconds left until `until` (rounded up, never below zero). */
export function secondsLeft(until, now) {
  return Math.max(0, Math.ceil((until - now) / 1000));
}

/**
 * The timeline of a code the app answered with `{ code, left, period, next }` at `shownAt`
 * (milliseconds): `code` for its `left` seconds, then each of `next` for a whole `period`.
 * `until` is when the last one runs out. At any time `now`: the code to show, the seconds it
 * has left and that as a part of its period (1 → 0, for the bar), and whether all have run out.
 * A counter-based code (`left` 0) stays as it is, with no clock (`seconds` undefined).
 */
export function codeTimeline({ code, left, period, next }, shownAt) {
  const span = Math.max(1, Number(period) || 30) * 1000;
  const first = Math.max(0, Number(left) || 0) * 1000;
  const later = Array.isArray(next) ? next.filter((one) => typeof one === "string" && one) : [];
  const codes = [String(code ?? "")];
  if (first === 0) {
    return { until: Infinity, counter: true, at: () => ({ code: codes[0], seconds: undefined, fraction: 1, expired: !codes[0] }) };
  }
  codes.push(...later);
  const until = shownAt + first + later.length * span;
  return {
    until,
    counter: false,
    at(now) {
      const since = now - shownAt;
      if (now >= until || since < 0) return { code: "", seconds: 0, fraction: 0, expired: true };
      const index = since < first ? 0 : 1 + Math.floor((since - first) / span);
      const ends = index === 0 ? shownAt + first : shownAt + first + index * span;
      const remaining = Math.max(0, ends - now);
      return {
        code: codes[index],
        seconds: Math.ceil(remaining / 1000),
        fraction: Math.min(1, remaining / span),
        expired: false,
      };
    },
  };
}
