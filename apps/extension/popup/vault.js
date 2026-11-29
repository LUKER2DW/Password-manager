// Every login in the vault, to search and open; the ones starred in the app (Favorites, the
// same list filtered); and the way to add one by hand. Typing anywhere in the window (outside
// a field) starts a search here, as `/` does.

import { listAsks } from "./asks.js";
import { here, routes } from "./state.js";
import { $, asksLine, explain, loginRow, mark, siteName, t, view } from "./ui.js";

const ALL_ASK = {
  hello: "vaultAsksHello",
  pin: "vaultAsksPin",
  password: "vaultAsksPassword",
  setup: "setupShort",
  app: "vaultAsksApp",
};
const SOME_ASK = {
  hello: "someAskHello",
  pin: "someAskPin",
  password: "someAskPassword",
  setup: "setupShort",
  app: "someAskApp",
};

/** What was typed in the search, kept while the window is open (back from a login). */
let searched = "";

/** The starred logins: the same list, only those. */
export function showFavorites() {
  return showVault({ favorites: true });
}

export function showVault({ favorites = false } = {}) {
  mark(favorites ? "fav" : "vault");
  const reply = here.vault;
  if (!reply) return explain(here.vaultProblem || "failed");
  view("tabs", "vault");
  const back = () => showVault({ favorites });
  const items = favorites ? reply.items.filter((entry) => entry.favorite === true) : reply.items;
  const search = $("search");
  const label = t(favorites ? "searchFavorites" : "searchCount", String(items.length));
  search.placeholder = label;
  search.setAttribute("aria-label", label);
  search.value = searched;
  $("add-login").title = t("addLogin");
  $("add-login").setAttribute("aria-label", t("addLogin"));
  $("add-login").onclick = () => routes.newLogin();
  const asks = listAsks(items, reply);
  asksLine($("vault-asks"), asks.kind, asks.all ? ALL_ASK : SOME_ASK);
  const draw = () => {
    searched = search.value;
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    const found = items.filter((entry) => {
      const text = `${entry.title} ${entry.username} ${entry.site}`.toLowerCase();
      return words.every((word) => text.includes(word));
    });
    $("vault-list").replaceChildren(
      ...found.map((entry) =>
        loginRow(entry, reply, {
          detail: entry.username || siteName(entry.site),
          marks: !asks.all,
          star: !favorites && entry.favorite === true,
          onPick: (picked) => routes.entry(picked, reply, back),
        }),
      ),
    );
    const empty = $("vault-empty");
    empty.hidden = found.length > 0;
    const none = items.length === 0;
    $("vault-empty-title").textContent = t(none ? (favorites ? "favoritesEmptyTitle" : "vaultEmpty") : "searchEmpty");
    $("vault-empty-text").textContent = none && favorites ? t("favoritesEmptyText") : "";
  };
  search.oninput = draw;
  search.onkeydown = (event) => {
    // Enter opens the first login found.
    if (event.key === "Enter") $("vault-list").querySelector("button.login")?.click();
  };
  draw();
  search.focus();
}
