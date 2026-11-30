// The vault's cards and identities, offered for the payment and address fields of the page in
// front (F5). Identities go into the page's own document only (address-fill.js). Cards are filled by
// cards.js: the page's own fields, and those in frames of another site only once the person
// allowed that site's frames for this one (kept by the app with the site's rules).

import { ask, originOf } from "../app.js";
import { addressFieldsHere, fillAddress } from "../address-fill.js";
import { approveCardFrame, cardFrames, fillCardInTab } from "../cards.js";
import { guarded } from "./guard.js";
import { icon } from "./icons.js";
import { ruleOf } from "./site-rule.js";
import { here } from "./state.js";
import { $, explainRefusal, loginRow, outcome, t } from "./ui.js";

/** Whether the page in front shows address fields (its top document: where addresses go). */
async function pageAsksAddress(tabId) {
  try {
    const [ran] = await chrome.scripting.executeScript({ target: { tabId }, func: addressFieldsHere });
    return (ran?.result ?? 0) > 0;
  } catch {
    return false;
  }
}

/**
 * Lists the cards and identities under the site's logins, only for what the page asks: cards
 * where it shows payment fields (in any of its frames), addresses where it shows address
 * fields. A sign-in page gets neither.
 */
export async function showCardsHere(back) {
  const box = $("site-cards");
  if (!box || !here.site || !here.tab?.url) return;
  box.hidden = true;
  const tab = here.tab;
  const [payment, address, probe] = await Promise.all([
    cardFrames(tab.id), pageAsksAddress(tab.id),
    chrome.scripting.executeScript({target: {tabId: tab.id}, func: () => globalThis.VaultPersonal?.page() || []}).catch(() => []),
  ]);
  const personal = probe[0]?.result || [];
  if (here.tab?.id !== tab.id || here.tab?.url !== tab.url) return;
  const personalRows = await rowsForPersonalFields(tab, personal, back);
  const none = { type: "none", items: [] };
  const [listed, people] = await Promise.all([
    payment.length > 0 ? ask({ type: "cards", url: here.tab.url }) : none,
    address ? ask({ type: "identities", url: here.tab.url }) : none,
  ]);
  const items = listed?.type === "cards" && Array.isArray(listed.items) ? listed.items : [];
  const identities = people?.type === "identities" && Array.isArray(people.items) ? people.items : [];
  if (here.tab?.id !== tab.id || here.tab?.url !== tab.url) return;
  box.hidden = items.length === 0 && identities.length === 0 && personalRows.length === 0;
  if (box.hidden) return;
  $("site-cards-title").textContent = t(personalRows.length ? "personalInfo" : items.length && identities.length ? "cardsAndAddressesTitle" : items.length ? "cardsTitle" : "identitiesTitle");
  const who = identities.map((entry) => {
    const shown = { ...entry, title: entry.name || entry.title, username: entry.summary, site: "" };
    // A person's details: a person's picture, not a letter.
    const picture = document.createElement("span");
    picture.className = "card-mark person";
    picture.append(icon("user"));
    return loginRow(shown, people, {
      detail: entry.summary || entry.title,
      site: "",
      picture,
      onPick: () => fillTheIdentity(shown, people, back),
    });
  });
  // As the app lists them: the card's name, its network's mark, then which card and until when.
  const rows = items.map((entry) => {
    const shown = { ...entry, title: entry.title || entry.hint, username: entry.holder, site: "" };
    const expiry = entry.expiry ? t(entry.expired ? "cardExpired" : "cardExpires", entry.expiry) : "";
    return loginRow(shown, listed, {
      detail: [entry.title ? entry.hint : entry.holder, expiry].filter(Boolean).join(" · "),
      site: "",
      picture: cardMark(entry.brand),
      onPick: () => fillTheCard(shown, listed, back),
    });
  });
  $("site-cards-list").replaceChildren(...rows, ...who, ...personalRows);
}

/** Every field of a group uses the same list of titles. Fetch it once for this page. */
async function rowsForPersonalFields(tab, choices, back) {
  const groups = new Map(choices.map((choice) => [choice.group, choice.field]));
  const listings = new Map(await Promise.all(Array.from(groups, async ([group, field]) => {
    const listed = await ask({ type: "personal_items", url: tab.url, field });
    return [group, listed];
  })));
  return choices.flatMap((choice) => {
    const listed = listings.get(choice.group);
    if (listed?.type !== "identities") return [];
    const action = t(choice.group === "documents" ? "fillDocuments" : "fillBank");
    const detail = action + " · " + t("personal_" + choice.field);
    return listed.items.map((entry) => loginRow(entry, listed, {
      detail,
      site: "",
      onPick: () => fillPersonal(tab, choice, entry, listed, action, back),
    }));
  });
}

/** The token identifies the actual control seen before verification, even after navigation. */
async function fillPersonal(tab, choice, entry, listed, action, back) {
  const request = { type: "personal_fill", url: tab.url, id: entry.id, field: choice.field };
  const reply = await guarded(entry, listed, request, action, back);
  if (!reply) return;
  if (reply.type !== "personal_fill") return explainRefusal(reply, listed);
  if (reply.origin !== originOf(tab.url)) return outcome("pageChanged");
  const [ran] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: (...args) => globalThis.VaultPersonal?.fill(...args),
    args: [reply.origin, choice.token, choice.field, reply.value],
  }).catch(() => []);
  if (ran?.result) return window.close();
  outcome("pageChanged");
}

const SVG = "http://www.w3.org/2000/svg";

/**
 * A card network's mark, drawn as the app draws it (a small card): Mastercard's two circles,
 * the others' names in their colours. A card of no known network gets a plain card.
 */
export function cardMark(brand) {
  const mark = document.createElement("span");
  const key = String(brand || "").toLowerCase().replace(/[^a-z]/g, "");
  mark.className = `card-mark ${key || "plain"}`;
  mark.setAttribute("aria-hidden", "true");
  if (key === "mastercard" || key === "maestro") {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 16");
    for (const [cx, fill] of [
      ["9", key === "maestro" ? "#0099DF" : "#EB001B"],
      ["15", key === "maestro" ? "#EB001B" : "#F79E1B"],
    ]) {
      const circle = document.createElementNS(SVG, "circle");
      circle.setAttribute("cx", cx);
      circle.setAttribute("cy", "8");
      circle.setAttribute("r", "5.2");
      circle.setAttribute("fill", fill);
      circle.setAttribute("fill-opacity", "0.92");
      svg.append(circle);
    }
    mark.append(svg);
    return mark;
  }
  const words = {
    visa: "VISA",
    americanexpress: "AMEX",
    elo: "elo",
    hipercard: "Hiper",
    discover: "DISC",
    dinersclub: "Diners",
    jcb: "JCB",
  };
  mark.textContent = words[key] ?? "";
  return mark;
}

/** Types identity `entry` into the address fields of the page in front (its own origin only). */
async function fillTheIdentity(entry, listed, back) {
  const tab = here.tab;
  const reply = await guarded(entry, listed, { type: "identity_fill", url: tab.url, id: entry.id }, t("fillAddressButton"), back);
  if (!reply) return;
  if (reply.type !== "identity_fill") return explainRefusal(reply, listed);
  const now = await chrome.tabs.get(tab.id);
  if (originOf(now.url) !== reply.origin) return outcome("pageChanged");
  let result = "none";
  try {
    const [ran] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: fillAddress,
      args: [reply.origin, reply],
    });
    result = ran?.result ?? "none";
  } catch {
    result = "failed";
  }
  if (result === "filled") return window.close();
  if (result === "wrong_page") return outcome("pageChanged");
  if (result === "insecure_form") return outcome("insecureForm");
  return outcome(result === "none" ? "addressNoFields" : "failed");
}

/**
 * Asks for the card's security code first, as a browser does before it fills a card: the vault's
 * is never filled. Typed and the same as the saved one, it confirms the card, and only then does
 * the app hand over the card (a card with no saved code takes the one typed).
 */
function fillTheCard(entry, listed, back) {
  const form = $("site-cards-csc");
  const input = $("site-cards-csc-input");
  const problem = $("site-cards-csc-error");
  $("site-cards-csc-text").textContent = t("cardCscAsk", entry.title || entry.hint || "");
  $("site-cards-csc-fill").textContent = t("fillCardButton");
  input.setAttribute("aria-label", t("cardCscLabel"));
  input.placeholder = t("cardCscLabel");
  input.value = "";
  problem.hidden = true;
  form.hidden = false;
  input.focus();
  const go = async (code) => {
    const reply = await fillWithCode(entry, listed, back, code);
    if (reply?.code === "wrong_security_code" || reply?.code === "security_code_needed") {
      problem.textContent = t("cardCscWrong");
      problem.hidden = false;
      input.value = "";
      input.focus();
    }
  };
  form.onsubmit = (event) => {
    event.preventDefault();
    const code = input.value.replace(/\D/g, "");
    input.value = "";
    if (code) go(code);
    else input.focus();
  };
}

async function fillWithCode(entry, listed, back, securityCode) {
  const tab = here.tab;
  const send = (request) => guarded(entry, listed, request, t("fillCardButton"), back);
  const done = await fillCardInTab(tab, entry.id, ruleOf(here.site), send, securityCode, Boolean(here.trustAnyway));
  if (done.reply?.code === "wrong_security_code" || done.reply?.code === "security_code_needed") return done.reply;
  $("site-cards-csc").hidden = true;
  if (done.done && !done.waiting?.length) return window.close();
  if (done.reply && done.reply.type !== "card_fill") return explainRefusal(done.reply, listed);
  if (done.changed) return outcome("pageChanged");
  if (done.waiting?.length) return askApproval(entry, listed, back, done.waiting[0]);
  if (done.done) return window.close();
  return outcome(done.none ? "cardNoFields" : "failed");
}

/** Payment fields in a frame of another site: allow that site's frames here, then fill again. */
function askApproval(entry, listed, back, site) {
  const box = $("site-cards-approve");
  box.hidden = false;
  $("site-cards-approve-text").textContent = t("cardFrameWindowAsk", site);
  const yes = $("site-cards-approve-yes");
  yes.textContent = t("cardFrameWindowYes");
  yes.disabled = false;
  yes.onclick = async () => {
    yes.disabled = true;
    const rule = await approveCardFrame(here.tab, site);
    box.hidden = true;
    if (!rule) return outcome("failed");
    here.site = { ...here.site, rule };
    fillTheCard(entry, listed, back);
  };
}
