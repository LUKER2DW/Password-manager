// The site in front: its logins, to fill, and a login typed into it that isn't saved yet.

import { dropPendingSave, originOf, pendingSave, updateRequest } from "../app.js";
import { fillCode, fillLogin } from "../fill.js";
import { listAsks } from "./asks.js";
import { showCardsHere } from "./cards-view.js";
import { showRules } from "./rules.js";
import { cachedPng } from "./favicons.js";
import { guarded } from "./guard.js";
import { here, routes } from "./state.js";
import {
  $,
  asksLine,
  explain,
  explainRefusal,
  loginRow,
  mark,
  outcome,
  sideButton,
  siteName,
  t,
  toast,
  view,
} from "./ui.js";

/** What the line above a list says, per kind, when every login asks the same. */
const ALL_ASK = {
  hello: "siteAsksHello",
  pin: "siteAsksPin",
  password: "siteAsksPassword",
  setup: "setupShort",
  app: "siteAsksApp",
};
/** And when only some do (those with a padlock). */
const SOME_ASK = {
  hello: "someAskHello",
  pin: "someAskPin",
  password: "someAskPassword",
  setup: "setupShort",
  app: "someAskApp",
};

export function showSite() {
  const reply = here.site ?? (here.httpOrigin ? { origin: here.httpOrigin, items: [] } : undefined);
  if (!reply) {
    mark("site");
    return explain(here.siteProblem || "not_a_website");
  }
  view("tabs", "site");
  // The site's name is what to read before anything is filled: the place's title, with the
  // hand-drawn stroke under it.
  mark("site", siteName(reply.origin));
  $("head-title").title = reply.origin;
  $("head-stroke").toggleAttribute("hidden", false);
  showWarnings();
  showOffer();
  showRules();
  showCardsHere(showSite);
  showUntrusted(reply);
  const denied = here.httpOrigin && here.httpChoice === "deny";
  const empty = reply.items.length === 0 || denied;
  $("site-empty").hidden = !empty;
  $("list").hidden = empty;
  const asks = listAsks(reply.items, reply);
  asksLine($("site-asks"), asks.kind, asks.all ? ALL_ASK : SOME_ASK);
  // A page that only looks like a saved site (the app compares, from the vault's own sites):
  // said in place of "no login", naming both.
  const looks = empty && typeof reply.lookalike?.site === "string" ? reply.lookalike : undefined;
  $("site-empty").classList.toggle("warns", Boolean(looks));
  if (empty) {
    $("site-empty-title").textContent = t(looks ? "lookalikeTitle" : "noLoginsTitle");
    $("site-empty-text").textContent = denied ? t("httpDenied") : looks
      ? t("lookalikeText", looks.page || siteName(reply.origin), looks.site)
      : t("noLoginsText", reply.origin);
    $("list").replaceChildren();
    $("site-search-text").textContent = t("searchAll");
    $("site-search").onclick = () => routes.vault();
    $("site-search").hidden = Boolean(looks);
    return;
  }
  const rows = reply.items.map((entry) => {
    const full = { ...entry, site: reply.origin, has_password: true };
    const extra = [];
    if (entry.has_code) {
      extra.push(
        sideButton(t("fillCodeRow"), {
          text: t("codeShort"),
          onClick: () => {
            disableRows();
            fillTheCode(full, showSite);
          },
        }),
      );
    }
    extra.push(sideButton(t("detailsButton"), { glyph: "next", onClick: () => routes.entry(full, reply, showSite) }));
    return loginRow(entry, reply, {
      detail: entry.username,
      site: reply.origin,
      marks: !asks.all,
      onPick: () => {
        disableRows();
        fill(full, showSite);
      },
      extra,
    });
  });
  $("list").replaceChildren(...rows);
  if (!here.pending) $("list").querySelector("button.login:enabled")?.focus();
}

/**
 * Windows doesn't trust the site's certificate (self-signed, expired, another name): the
 * browser's warning may have been clicked past. Said above the logins; nothing is filled until
 * the person says "Fill anyway" (for this window only).
 */
function showUntrusted(reply) {
  const box = $("site-untrusted");
  const untrusted = reply.untrusted_certificate === true && !here.trustAnyway;
  if (here.httpOrigin) {
    showHttpWarning(box);
    return;
  }
  for (const id of ["site-http-ask", "site-http-deny", "site-http-generator"]) $(id).hidden = true;
  box.hidden = !untrusted;
  if (!untrusted) return;
  $("site-untrusted-title").textContent = t("untrustedTitle");
  $("site-untrusted-text").textContent = t("untrustedText", siteName(reply.origin));
  const anyway = $("site-untrusted-anyway");
  anyway.hidden = false;
  anyway.textContent = t("untrustedAnyway");
  anyway.onclick = () => {
    here.trustAnyway = true;
    showSite();
  };
}

function showHttpWarning(box) {
  const origin = here.httpOrigin;
  box.hidden = false;
  $("site-untrusted-title").textContent = t("httpTitle");
  $("site-untrusted-text").textContent = t("httpText", origin);
  const choice = (id, text, value) => {
    const button = $(id);
    button.hidden = here.site?.origin !== origin;
    button.textContent = t(text);
    button.disabled = here.httpChoice === value;
    button.onclick = async () => {
      const stored = { choice: value };
      const savedIcon = value === "trust" ? await cachedPng(origin, here.tab?.url) : undefined;
      if (savedIcon) stored.icon = savedIcon;
      await chrome.storage.local.set({ [`vault-http:${origin}`]: stored });
      if (here.httpOrigin !== origin) return;
      here.httpChoice = value;
      showSite();
    };
  };
  choice("site-untrusted-anyway", "httpTrust", "trust");
  choice("site-http-ask", "httpAsk", "ask");
  choice("site-http-deny", "httpDeny", "deny");
  const generator = $("site-http-generator");
  generator.hidden = false;
  generator.textContent = t("place_gen");
  generator.onclick = () => routes.gen();
}

function disableRows() {
  for (const button of document.querySelectorAll("#list button")) button.disabled = true;
}

// ---- filling ----

/** Fills `entry` into the page in front; `back` shows where the person was. */
export async function fill(entry, back) {
  const tab = here.tab;
  if (here.httpOrigin) {
    if (here.httpChoice === "deny") return showSite();
    if (here.httpChoice !== "trust" && !window.confirm(t("httpConfirm", here.httpOrigin))) return back();
  }
  if (here.site?.untrusted_certificate === true && !here.trustAnyway) {
    $("site-untrusted-anyway")?.focus();
    return showSite();
  }
  const request = { type: "fill", url: tab.url, id: entry.id };
  if (here.trustAnyway || here.httpOrigin) request.anyway = true;
  const reply = await guarded(entry, here.site, request, t("fillButton"), back);
  if (!reply) return;
  if (reply.code === "untrusted_certificate") {
    here.site = { ...here.site, untrusted_certificate: true };
    return showSite();
  }
  if (reply.type !== "fill") return explainRefusal(reply, here.site);
  // The tab may have navigated while the app answered: look again, and let the page-side
  // function check once more where it really runs.
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return outcome("pageChanged");
  let result = "none";
  try {
    const [ran] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: fillLogin,
      args: here.httpOrigin
        ? [reply.origin, reply.username, reply.password, null, null, null, true]
        : [reply.origin, reply.username, reply.password],
    });
    result = ran?.result ?? "none";
  } catch {
    result = "failed";
  }
  reply.password = "";
  switch (result) {
    case "both":
    case "password":
      return window.close();
    case "username":
      return outcome("filledUsername");
    case "wrong_page":
      return outcome("pageChanged");
    case "choose_field":
      return outcome("chooseField");
    case "insecure_form":
      return outcome("insecureForm");
    case "none":
      return outcome("noFields");
    default:
      return outcome("failed");
  }
}

/** Types the current one-time code of `entry` into the page in front. */
export async function fillTheCode(entry, back) {
  const tab = here.tab;
  // As for a password: on a site whose certificate Windows refused, only after "Fill anyway"
  // (a page in the middle relays a code as it is typed).
  if (here.site?.untrusted_certificate === true && !here.trustAnyway) return showSite();
  const request = { type: "code", url: tab.url, id: entry.id };
  if (here.trustAnyway) request.anyway = true;
  const reply = await guarded(entry, here.site, request, t("fillCode"), back);
  if (!reply) return;
  if (reply.code === "untrusted_certificate") {
    here.site = { ...here.site, untrusted_certificate: true };
    return showSite();
  }
  if (reply.type !== "code") return explainRefusal(reply, here.site);
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return outcome("pageChanged");
  let result = "none";
  try {
    const [ran] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: fillCode,
      args: [reply.origin, reply.code],
    });
    result = ran?.result ?? "none";
  } catch {
    result = "failed";
  }
  reply.code = "";
  if (result === "filled") return window.close();
  if (result === "wrong_page") return outcome("pageChanged");
  if (result === "choose_field") return outcome("chooseCodeField");
  if (result === "insecure_form") return outcome("insecureForm");
  return outcome(result === "none" ? "noCodeField" : "failed");
}

// ---- what the page was warned about ----

/**
 * The words of the warning to show for `warnings` (the worker's `tab-warnings`): a key of the
 * kit first, then a password sent, then one pasted; none for nothing.
 */
export function warningWords(warnings) {
  if (warnings?.kit) return { title: t("kitTitle"), text: t(warnings.kit.typed ? "kitTypedText" : "kitText") };
  for (const about of ["sent", "pasted"]) {
    const found = warnings?.[about];
    if (typeof found?.site !== "string" || !found.site) continue;
    const page = found.page || "";
    const text = about === "sent" ? (found.lookalike ? "sentLookalike" : "sentText") : found.lookalike ? "pastedLookalike" : "pastedText";
    return { title: t(`${about}Title`, found.site), text: t(text, page, found.site) };
  }
  return undefined;
}

function showWarnings() {
  const words = warningWords(here.warnings);
  $("site-warn").hidden = !words;
  if (!words) return;
  $("site-warn-title").textContent = words.title;
  $("site-warn-text").textContent = words.text;
}

// ---- a login typed into this page and not saved yet ----

function showOffer() {
  const pending = here.pending;
  $("offer").hidden = !pending;
  if (!pending) return;
  const update = pending.update;
  $("offer-title").textContent = t(update ? "updateTitle" : "saveTitle");
  $("offer-text").textContent = t(update ? "offerUpdateText" : "offerText", pending.username || t("noUsername"));
  const yes = $("offer-yes");
  const no = $("offer-no");
  yes.textContent = t(update ? "updateYes" : "saveYes");
  yes.disabled = false;
  no.textContent = t("saveNo");
  const done = async () => {
    here.pending = undefined;
    // Only the offer shown here is done with: a newer one of the tab stays.
    if (!(await dropPendingSave(here.tab.id, pending.id))) return;
    chrome.tabs.sendMessage(here.tab.id, { kind: "close", which: "save" }).catch(() => {});
  };
  no.onclick = async () => {
    await done();
    showSite();
  };
  yes.onclick = async () => {
    // Still the offer shown here: not answered in the page meanwhile, not run out, and not
    // dropped because saving was left to the browser.
    if ((await pendingSave(here.tab.id))?.id !== pending.id) {
      here.pending = undefined;
      return showSite();
    }
    yes.disabled = true;
    const title = siteName(originOf(pending.url));
    if (update) {
      // Changing a locked login's password opens it first, as a fill does.
      const entry = { title, username: pending.username, locked: update.locked, site: pending.url };
      const listing = here.site || { hello: false };
      // For the version of the login the app compared, and its username (`updateRequest`).
      const request = updateRequest(pending);
      const reply = await guarded(entry, listing, request, t("updateYes"), showSite, pending.connection);
      yes.disabled = false;
      if (!reply) return;
      // Changed since: nothing was replaced, and this offer can't be taken again.
      if (reply.code === "changed_since") await done();
      if (reply.type !== "updated") return explainRefusal(reply, listing);
      await done();
      toast(t(reply.changed ? "updatedToast" : "alreadySavedToast"));
      await routes.reload();
      showSite();
      return;
    }
    // A new login asks for nothing unless the item lock covers new items; then as a fill.
    const entry = { title, username: pending.username, locked: false, site: pending.url };
    const listing = here.site || { hello: true };
    const request = { type: "save", url: pending.url, username: pending.username, password: pending.password };
    const reply = await guarded(entry, { ...listing, hello: true }, request, t("saveYes"), showSite, pending.connection);
    yes.disabled = false;
    if (!reply) return;
    if (reply.type !== "saved") return explainRefusal(reply, listing);
    await done();
    toast(t(reply.queued ? "savedQueued" : "savedToast"));
    await routes.reload();
    showSite();
  };
  yes.focus();
}
