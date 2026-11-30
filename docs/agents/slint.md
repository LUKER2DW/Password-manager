# Slint pitfalls seen here (desktop and phone UI)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


- A width that depends on the parent's width inside a layout causes binding loops; use
  `min-width` / `preferred-width: 0` with `horizontal-stretch`, or `max-width`.
- `forward-focus` cannot target an element inside an `if`; focus it in `init`.
- Text without `overflow: elide` has a minimum width equal to its text, which can push a
  layout wider than the window.
- Popups need `close-policy` and stay inside the window; leave a margin at the edge.
- A `FocusScope` placed on top of a `TouchArea` takes the first click to grab focus, so the
  button needs two clicks. Give such scopes `focus-on-click: false` and focus them from the
  touch area when needed.
- A `TouchArea` loses `has-hover` to any element drawn on top of it. Something shown on hover
  (the folder pencil) must be a child of that touch area, or it hides itself and flickers.
- Every UI callback goes through the `on!` macro, which also records the place for back and
  forward (`note_place`). Code that changes the page outside a callback (a finished job) calls
  `note_place` or `reset_history` itself.
- Some `.slint` files have mixed line endings: when editing with scripts, match both `\n` and
  `\r\n`.
- A `Flickable` takes any drag that moves 8 px along its axis in the first half second, even
  from a control under the finger. A control dragged sideways (the `Slider`) sets
  `Gesture.holding` while held, and the phone's pages turn their scrolling and swiping off
  while it is set.
- Wrapped text that an `if` or a `for` shows inside a card is measured as one line, so the card
  comes out short and the text runs out of it. Write such blocks out, or show them through the
  phone's `Fold` (a height limit instead of `if`).
- A `Timer` that was never started ignores `restart()`. Set `running: true` first (then
  `restart()` to count again from now), and stop it with `running = false`.
