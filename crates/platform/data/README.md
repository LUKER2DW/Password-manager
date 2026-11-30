# Bundled data

## `brand-marks.txt`

The marks website icons fall back on, offline: when Website icons is on and a well-known site
gives no icon of its own (it turns the request away, or builds its page with scripts), its
brand mark is drawn in its colour instead (`src/website_icons/marks.rs`). One line per site:
its domain (its subdomains share it), a tab, the mark's slug, a tab, its colour (`RRGGBB`) and
a tab and its SVG path on a 24 × 24 grid. Written by `tools/site-lists/brand-marks.ps1`
(run by hand, and by `update.ps1`); the apps never fetch it.

- **Source:** [Simple Icons](https://simpleicons.org/) (`simple-icons` on npm, the version
  named at the file's head), under
  [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/); a mark whose entry
  names another licence is left out. Changed: only the colour and the path are kept, for the
  sites listed in the script.
- The brands belong to their owners; a mark only stands for a site saved in the vault.
