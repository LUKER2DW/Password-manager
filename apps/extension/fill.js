// Runs inside the page, once, after the person picked a login in the extension's window.
//
// It is handed to chrome.scripting.executeScript as a function, so it must stand on its own:
// nothing outside its body exists where it runs. It runs in the extension's isolated world
// (the page's scripts can't see its variables) and only in the top frame.

/**
 * Types a login into the page's sign-in fields.
 *
 * Where: with `offerId` (a login picked in the card under a field), into that field and its
 * own form only. content.js keeps the offer in this isolated world (`VaultOffer`), where the
 * page can't reach it; when the card's offer is not the one there, or the page has since
 * removed the field, moved it into another form or changed where its form sends (its
 * `action`, a submit button's `formaction`, or the page's `<base>`), nothing is typed.
 * Without `offerId` (the extension's window), into the focused field's form when the focused
 * field is a sign-in field (a search box or a code field is not), else the page's one
 * sign-in form; with several and none of them focused, nothing is guessed.
 *
 * Fields outside any `<form>` belong together only when they sit next to each other (in one
 * of the field's few nearest containers): the password never goes into a box of another
 * sign-in, nor before the field picked.
 *
 * A form that may send over plain `http:` gets nothing. For an agent job, the action and
 * all submit overrides must use the approved HTTPS origin.
 *
 * @param {string} expectedOrigin the origin the login belongs to
 * @param {string} username
 * @param {string} password
 * @param {string} [offerId] the offer of the card the login was picked in
 * @param {string} [agentJob] the approved fill an AI agent asked for
 * @returns {"both" | "password" | "username" | "none" | "wrong_page" | "choose_field" | "insecure_form"}
 */
/**
 * Identifies the live top-level document in this extension's isolated world.
 * A navigation creates a different world even when its URL is on the same origin.
 */
export function bindAgentDocument(expectedOrigin) {
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) return;
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
  globalThis.VaultAgentDocument = id;
  return id;
}

export function fillLogin(expectedOrigin, username, password, offerId, agentJob, permit, localHttp = false) {
  if (localHttp && offerId == null && agentJob == null && permit == null) {
    offerId = agentJob = permit = undefined;
  }
  if (permit && (permit.document !== globalThis.VaultAgentDocument || Date.now() > permit.until)) return "wrong_page";
  // The tab may have moved on between the click and now: never type into another site,
  // and never into a frame. A sandboxed document (its own origin opaque, "null", while its
  // address still names the site) is not the site either.
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) {
    return "wrong_page";
  }
  if (expectedOrigin.startsWith("http://") && !localHttp) return "insecure_form";

  const usable = (el) => {
    if (el.disabled || el.readOnly || el.matches?.(":disabled")) return false;
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && !["hidden", "collapse"].includes(style.visibility);
  };
  const put = (el, value) => {
    // Through the element's own setter, with the events frameworks listen to.
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const type = (el) => (el.type || "").toLowerCase();
  const hint = (el) => `${el.getAttribute("autocomplete") || ""} ${el.name || ""} ${el.id || ""}`.toLowerCase();
  const textLike = (el) => ["text", "email", "tel", ""].includes(type(el));
  const looksLikeUser = (el) => type(el) === "email" || /user|email|e-mail|login|account|identifier/.test(hint(el));
  const roleOf = (el) => {
    const tokens = (el.getAttribute("autocomplete") || "").trim().toLowerCase().split(/\s+/);
    const role = tokens.at(-1) === "webauthn" ? tokens.at(-2) : tokens.at(-1);
    return role && role !== "on" && role !== "off" ? role : "";
  };
  const isPassword = (el) => {
    if (type(el) !== "password") return false;
    const role = roleOf(el);
    return role ? role === "current-password" : !/new|confirm|repeat|again|register|signup|sign-up/.test(hint(el));
  };
  const CODE = /one-time-code|otp|totp|2fa|mfa|two-?factor|one-?time|verif|authenticat|security.?code|auth.?code/;
  const words = (el) =>
    `${hint(el)} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
  // Keep these priorities consistent with fields.js. This injected function can also run
  // on tabs opened before the extension's content scripts were loaded.
  const userRank = (el) => {
    if (!textLike(el)) return 0;
    const role = roleOf(el);
    if (role === "username") return 3;
    if (role && role !== "email" && role !== "tel") return 0;
    if (looksLikeUser(el)) return 2;
    return !role && CODE.test(words(el)) ? 0 : 1;
  };
  // Where a form sends, as fields.js computes it: its action and each submit button's
  // formaction, resolved against the page's base URL, read through Element.prototype (a
  // field named "action" can't stand in).
  const attribute = (el, name) => window.Element.prototype.getAttribute.call(el, name);
  const resolved = (raw) => {
    try {
      return raw ? new URL(raw, document.baseURI || window.location.href).href : window.location.href;
    } catch {
      return "";
    }
  };
  const submits = (el) =>
    el.tagName === "BUTTON" ? type(el) === "submit" : el.tagName === "INPUT" && ["submit", "image"].includes(type(el));
  const destinationOf = (form) => {
    if (!form) return "";
    if (agentJob !== undefined && attribute(form, "method")?.toLowerCase() !== "post") return "";
    const places = [resolved(attribute(form, "action"))];
    for (const el of document.querySelectorAll("button, input")) {
      if (el.form !== form || !submits(el)) continue;
      const method = attribute(el, "formmethod");
      if ((localHttp || agentJob !== undefined) && method !== null && method.toLowerCase() !== "post") return "";
      const raw = attribute(el, "formaction");
      if (raw !== null) places.push(resolved(raw));
    }
    return places.join("\n");
  };
  const prepare = (field, fields, passwordField) => {
    const form = field.form ?? null;
    const action = destinationOf(form);
    if (localHttp && (!expectedOrigin.startsWith("http://") || offerId || agentJob !== undefined ||
      (form && (attribute(form, "method")?.toLowerCase() !== "post" ||
        action.split("\n").some((place) => !place || new URL(place).origin !== expectedOrigin))))) return false;
    if (!localHttp && form && action.split("\n").some((place) => agentJob === undefined
      ? /^http:/i.test(place)
      : !place.startsWith("https://") || new URL(place).origin !== expectedOrigin)) return false;
    if (agentJob !== undefined) {
      globalThis.VaultAgentFill = { job: agentJob, fields, passwordField, form, action };
    }
    return true;
  };
  const scopeOf = (el) => el.form ?? null;
  // Outside any form, the fields that belong together: in one of the field's few nearest
  // containers, as fields.js reads them.
  const near = (field, other) => {
    let node = field.parentElement;
    for (let level = 0; level < 4 && node && !["BODY", "HTML"].includes(node.tagName); level++) {
      if (node.contains(other)) return true;
      node = node.parentElement;
    }
    return false;
  };

  const inputs = Array.from(document.querySelectorAll("input")).filter(usable);
  let target;
  if (offerId !== undefined && !(offerId === null && agentJob !== undefined)) {
    const offer = globalThis.VaultOffer;
    if (!offer || typeof offerId !== "string" || offer.id !== offerId) return "wrong_page";
    target = offer.field;
    if (!target?.isConnected || !usable(target) || target.form !== offer.form || destinationOf(target.form) !== offer.action) {
      return "wrong_page";
    }
    if (!isPassword(target) && !userRank(target)) return "wrong_page";
  } else {
    // The focused field counts only when it is a sign-in field (where content.js offers the
    // card): a password field, a text field that reads like a username, or one with a password
    // in its form (outside a form: next to it). A search box, a code or a quantity is not.
    const active = document.activeElement;
    if (active?.tagName === "INPUT" && usable(active)) {
      if (isPassword(active)) target = active;
      else if (userRank(active)) {
        const partner = inputs.some(
          (el) => isPassword(el) && (active.form ? el.form === active.form : !el.form && near(active, el)),
        );
        if (partner || userRank(active) > 1) target = active;
      }
    }
  }

  // Fields in several forms, or outside forms but not next to each other: several sign-ins.
  const apart = (fields) => {
    if (new Set(fields.map(scopeOf)).size > 1) return true;
    return fields.filter((el) => !el.form).length > 1;
  };
  let scope;
  if (target) {
    scope = scopeOf(target);
  } else {
    const passwords = inputs.filter(isPassword);
    if (apart(passwords)) return "choose_field";
    // No password on the page (the first step of two): its username fields, likewise.
    if (passwords.length === 0 && apart(inputs.filter((el) => userRank(el) > 1))) {
      return "choose_field";
    }
    scope = passwords.length > 0 ? scopeOf(passwords[0]) : undefined;
  }
  let mine;
  if (scope === undefined) mine = inputs;
  else if (scope !== null) mine = inputs.filter((el) => scopeOf(el) === scope);
  else {
    // Find the smallest group around the chosen field (or the page's only loose password).
    // A larger container can include another sign-in, even on the same page.
    const center = target || inputs.find(isPassword);
    mine = [center];
    for (let node = center.parentElement, depth = 0; depth < 4 && node &&
      !["BODY", "HTML"].includes(node.tagName); node = node.parentElement, depth++) {
      const nearby = inputs.filter((el) => !el.form && node.contains(el));
      const passwords = nearby.filter(isPassword);
      const users = nearby.filter((el) => userRank(el) > 1);
      if (passwords.length > 1 || users.length > 1) break;
      mine = nearby;
      if (passwords.length && users.length) break;
    }
  }

  const after = target ? mine.slice(mine.indexOf(target) + 1) : [];
  const findPassword = (fields) => fields.find((el) => isPassword(el) && roleOf(el) === "current-password")
    ?? fields.find(isPassword);
  // In a form, its password field wherever it is; outside one, only one after the field.
  const passwordField =
    target && isPassword(target)
      ? target
      : findPassword(after) ?? (target && scope === null ? undefined : findPassword(mine));

  if (passwordField) {
    // The field picked, a marked username, or the closest eligible text field.
    const before = mine.slice(0, mine.indexOf(passwordField)).reverse();
    const userField =
      target && target !== passwordField && userRank(target) ? target :
        mine.find((el) => userRank(el) === 3) ?? before.find((el) => userRank(el) === 2) ?? before.find((el) => userRank(el) === 1);
    const fields = userField && username ? [userField, passwordField] : [passwordField];
    if (!prepare(passwordField, fields, passwordField)) return "insecure_form";
    if (userField && username) put(userField, username);
    put(passwordField, password);
    return userField && username ? "both" : "password";
  }

  // Sign-in in two steps: only the username is asked on this page.
  const userField = target && userRank(target) ? target :
    mine.find((el) => userRank(el) === 3) ?? mine.find((el) => userRank(el) === 2);
  if (userField && username) {
    if (mine.some((el) => type(el) === "password" && !isPassword(el))) return "none";
    if (!prepare(userField, [userField])) return "insecure_form";
    put(userField, username);
    if (password && agentJob === undefined && !localHttp && typeof MutationObserver === "function") {
      const form = userField.form ?? null;
      const action = destinationOf(form);
      return new Promise((resolve) => {
        let stopped = false;
        const stop = (result) => {
          if (stopped) return;
          stopped = true;
          observer.disconnect();
          clearTimeout(timer);
          window.removeEventListener("pagehide", abandon);
          password = "";
          resolve(result);
        };
        const abandon = () => stop("username");
        const check = () => {
          if (!userField.isConnected || userField.value !== username || userField.form !== form ||
              window.location.origin !== expectedOrigin || window.origin !== expectedOrigin ||
              destinationOf(form) !== action) return abandon();
          const choices = Array.from(document.querySelectorAll("input")).filter((el) =>
            usable(el) && isPassword(el) && (form ? el.form === form : !el.form && near(userField, el)));
          if (choices.length !== 1 || choices[0].value) return;
          if (!prepare(choices[0], [choices[0]], choices[0])) return stop("insecure_form");
          put(choices[0], password);
          stop("both");
        };
        const observer = new MutationObserver(check);
        const timer = setTimeout(abandon, 8000);
        window.addEventListener("pagehide", abandon, { once: true });
        observer.observe(form ?? userField.parentElement, { childList: true, subtree: true, attributes: true });
        check();
      });
    }
    return "username";
  }
  return "none";
}

/**
 * Types a one-time code into the page's code field: the one marked `one-time-code`, else one
 * named like a code. A code split over one box per digit is spread over the boxes.
 *
 * With `offerId`, only into the field the card was shown under (as `fillLogin`), and the
 * boxes of its own form, and not when the page has changed where that form sends. Without
 * (the extension's window), into the focused code field, else the page's one; with code
 * fields in several forms and none of them focused, nothing is guessed. A form that may send
 * over plain `http:` gets nothing. An agent job also requires every form destination to use
 * the approved HTTPS origin.
 *
 * Handed to chrome.scripting.executeScript like `fillLogin`, so it stands on its own.
 *
 * @param {string} expectedOrigin the origin the login belongs to
 * @param {string} code
 * @param {string} [offerId] the offer of the card the login was picked in
 * @param {string} [agentJob] the approved fill an AI agent asked for
 * @returns {"filled" | "none" | "wrong_page" | "choose_field" | "insecure_form"}
 */
export function fillCode(expectedOrigin, code, offerId, agentJob, permit) {
  if (permit && (permit.document !== globalThis.VaultAgentDocument || Date.now() > permit.until)) return "wrong_page";
  // As fillLogin: the top frame of the site itself, not a sandboxed document at its address.
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) {
    return "wrong_page";
  }
  const type = (el) => (el.type || "").toLowerCase();
  // As fillLogin computes it.
  const attribute = (el, name) => window.Element.prototype.getAttribute.call(el, name);
  const resolved = (raw) => {
    try {
      return raw ? new URL(raw, document.baseURI || window.location.href).href : window.location.href;
    } catch {
      return "";
    }
  };
  const submits = (el) =>
    el.tagName === "BUTTON" ? type(el) === "submit" : el.tagName === "INPUT" && ["submit", "image"].includes(type(el));
  const destinationOf = (form) => {
    if (!form) return "";
    if (agentJob !== undefined && attribute(form, "method")?.toLowerCase() !== "post") return "";
    const places = [resolved(attribute(form, "action"))];
    for (const el of document.querySelectorAll("button, input")) {
      if (el.form !== form || !submits(el)) continue;
      const method = attribute(el, "formmethod");
      if (agentJob !== undefined && method !== null && method.toLowerCase() !== "post") return "";
      const raw = attribute(el, "formaction");
      if (raw !== null) places.push(resolved(raw));
    }
    return places.join("\n");
  };
  const prepare = (field, fields) => {
    const form = field.form ?? null;
    const action = destinationOf(form);
    if (form && action.split("\n").some((place) => agentJob === undefined
      ? /^http:/i.test(place)
      : !place.startsWith("https://") || new URL(place).origin !== expectedOrigin)) return false;
    if (agentJob !== undefined) globalThis.VaultAgentFill = { job: agentJob, fields, form, action };
    return true;
  };
  let target;
  if (offerId !== undefined && !(offerId === null && agentJob !== undefined)) {
    const offer = globalThis.VaultOffer;
    if (!offer || typeof offerId !== "string" || offer.id !== offerId) return "wrong_page";
    target = offer.field;
    if (!target?.isConnected || target.form !== offer.form || destinationOf(target.form) !== offer.action) {
      return "wrong_page";
    }
  }
  const usable = (el) => {
    if (el.disabled || el.readOnly) return false;
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden";
  };
  const put = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const words = (el) =>
    [el.getAttribute("autocomplete"), el.name, el.id, el.getAttribute("placeholder"), el.getAttribute("aria-label")]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
  const CODE = /one-time-code|otp|totp|2fa|mfa|two-?factor|one-?time|verif|authenticat|security.?code|auth.?code/;
  const boxes = Array.from(document.querySelectorAll("input")).filter(
    (el) => ["text", "tel", "number", ""].includes(type(el)) && usable(el),
  );
  if (target && !boxes.includes(target)) return "none";
  const isMarked = (el) => (el.getAttribute("autocomplete") || "").toLowerCase().includes("one-time-code");
  const isCodeBox = (el) => isMarked(el) || CODE.test(words(el));
  if (!target) {
    const active = document.activeElement;
    if (active && boxes.includes(active) && isCodeBox(active)) {
      target = active;
    } else {
      const codes = boxes.filter(isCodeBox);
      if (new Set(codes.map((el) => el.form ?? null)).size > 1) return "choose_field";
      target = codes.find(isMarked) || codes[0];
    }
    // One box per digit: the code starts in the row's first box, wherever the focus is.
    if (target?.maxLength === 1) {
      target = boxes.find((el) => el.maxLength === 1 && el.form === target.form && isCodeBox(el)) || target;
    }
  }
  if (!target) return "none";
  if (target.maxLength === 1) {
    // One box per digit: the boxes that follow it in the same form, as many as there are digits.
    const row = boxes.filter((el) => el.maxLength === 1 && el.form === target.form);
    const start = row.indexOf(target);
    const digits = row.slice(start, start + code.length);
    if (digits.length !== code.length) return "none";
    if (!prepare(target, digits)) return "insecure_form";
    digits.forEach((el, i) => put(el, code[i]));
    return "filled";
  }
  if (!prepare(target, [target])) return "insecure_form";
  put(target, code);
  return "filled";
}

/**
 * Types an AI agent's change of password (the person's list of passwords to change,
 * agent-jobs.js) into the page's change form: the current password into its field, the new one
 * into the new-password field and its confirmation.
 *
 * The form: the focused password field's, else the one form with a field for a new password
 * (`autocomplete="new-password"`, or named new, confirm, repeat…), else the page's one form
 * with password fields; several and none focused: nothing is guessed. Roles: a field marked
 * `current-password` (or named current, old, existing) takes the current password; the
 * others the new one, at most two of them (the new one and its confirmation). With three
 * unmarked fields, the first is the current one; with two and only one marked as new, the
 * other is. A new-password field whose `maxlength` or `minlength` the new password doesn't fit
 * gets nothing, and nothing else is typed either. Every destination of the form must use the
 * approved HTTPS origin. A form that asks for the username again gets the login's, in its one
 * empty username field (never over what the page put there).
 *
 * Handed to chrome.scripting.executeScript like `fillLogin`, so it stands on its own.
 *
 * @param {string} expectedOrigin the origin the login belongs to
 * @param {string} current the login's password now
 * @param {string} next the new password, saved as pending in the app before this runs
 * @param {string} agentJob the approved change
 * @param {string} [username] the login's username
 * @returns {"both" | "new_only" | "no_change_form" | "password_rules" | "wrong_page" | "insecure_form"}
 */
export function fillChange(expectedOrigin, current, next, agentJob, username = "", newOnly = false, permit) {
  if (permit && (permit.document !== globalThis.VaultAgentDocument || Date.now() > permit.until)) return "wrong_page";
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) {
    return "wrong_page";
  }
  const visible = (el) => {
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden";
  };
  const usable = (el) => !el.disabled && !el.readOnly && visible(el);
  const put = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const type = (el) => (el.type || "").toLowerCase();
  const autocomplete = (el) => (el.getAttribute("autocomplete") || "").toLowerCase();
  const words = (el) =>
    `${el.name || ""} ${el.id || ""} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
  const isNew = (el) => autocomplete(el).includes("new-password") || /new|confirm|repeat|again|retype|verif/.test(words(el));
  const isCurrent = (el) =>
    autocomplete(el).includes("current-password") || (!isNew(el) && /current|old|existing/.test(words(el)));
  const attribute = (el, name) => window.Element.prototype.getAttribute.call(el, name);
  const resolved = (raw) => {
    try {
      return raw ? new URL(raw, document.baseURI || window.location.href).href : window.location.href;
    } catch {
      return "";
    }
  };
  const submits = (el) =>
    el.tagName === "BUTTON" ? type(el) === "submit" : el.tagName === "INPUT" && ["submit", "image"].includes(type(el));
  const destinationOf = (form) => {
    if (!form) return "";
    if (attribute(form, "method")?.toLowerCase() !== "post") return "";
    const places = [resolved(attribute(form, "action"))];
    for (const el of document.querySelectorAll("button, input")) {
      if (el.form !== form || !submits(el)) continue;
      const method = attribute(el, "formmethod");
      if (method !== null && method.toLowerCase() !== "post") return "";
      const raw = attribute(el, "formaction");
      if (raw !== null) places.push(resolved(raw));
    }
    return places.join("\n");
  };
  const scopeOf = (el) => el.form ?? null;

  const passwords = Array.from(document.querySelectorAll("input")).filter((el) => usable(el) && type(el) === "password");
  if (passwords.length === 0) return "no_change_form";
  const active = document.activeElement;
  let scope;
  if (active && passwords.includes(active)) {
    scope = scopeOf(active);
  } else {
    const withNew = [...new Set(passwords.filter(isNew).map(scopeOf))];
    const all = [...new Set(passwords.map(scopeOf))];
    if (withNew.length === 1) scope = withNew[0];
    else if (withNew.length === 0 && all.length === 1) scope = all[0];
    else return "no_change_form";
  }
  const mine = passwords.filter((el) => scopeOf(el) === scope);
  let currentField = mine.find(isCurrent);
  let news = mine.filter((el) => el !== currentField && !isCurrent(el));
  if (newOnly) {
    currentField = undefined;
    news = news.filter(isNew);
  } else if (!currentField) {
    const marked = news.filter(isNew);
    if (news.length === 3 || (news.length === 2 && marked.length === 1)) {
      currentField = news.find((el) => !isNew(el)) || news[0];
      news = news.filter((el) => el !== currentField);
    }
  }
  if (news.length === 0 || news.length > 2) return "no_change_form";
  if (news.some((el) => (el.maxLength > 0 && next.length > el.maxLength) || (el.minLength > 0 && next.length < el.minLength))) {
    return "password_rules";
  }
  const action = destinationOf(scope);
  if (scope && action.split("\n").some((place) => !place.startsWith("https://") || new URL(place).origin !== expectedOrigin)) {
    return "insecure_form";
  }
  const named = username && scope
    ? Array.from(document.querySelectorAll("input")).filter((el) =>
      el.form === scope && visible(el) && ["text", "email", ""].includes(type(el)) &&
      (autocomplete(el).includes("username") || autocomplete(el).includes("email") || /user|login|email|account/.test(words(el))))
    : [];
  if (named.some((el) => el.value !== "" && el.value !== username)) return "wrong_account";
  const userField = named.length === 1 && usable(named[0]) && named[0].value === "" ? named[0] : null;
  const fields = [userField, currentField, ...news].filter(Boolean);
  const account = named.filter((el) => el === userField || el.value === username);
  globalThis.VaultAgentFill = { job: agentJob, fields, passwordField: news[0], form: scope, action, account, username };
  if (userField) put(userField, username);
  if (currentField) put(currentField, current);
  for (const el of news) put(el, next);
  return currentField ? "both" : "new_only";
}

/**
 * Sends the form just filled by `fillLogin` or `fillCode` for an AI agent's sign-in
 * (agent-jobs.js): the filled fields and their form come from the fill in the isolated
 * world, even if the page moves focus. The form's destinations must still be on the approved
 * HTTPS origin. Fields outside a form are left for the person to submit. What was filled is
 * cleared once the page has it (a few seconds
 * later), and a password field the page turns into a text field ("show password") is cleared
 * at once: nothing filled stays readable in the page.
 *
 * Handed to chrome.scripting.executeScript like `fillLogin`, so it stands on its own.
 *
 * @param {string} expectedOrigin the origin the login belongs to
 * @param {string} job the approved fill just made in this document
 * @returns {"submitted" | "filled" | "wrong_page"}
 */
export function sendFilled(expectedOrigin, job, submit = true, permit) {
  if (permit && (permit.document !== globalThis.VaultAgentDocument || Date.now() > permit.until)) return "wrong_page";
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) {
    return "wrong_page";
  }
  const fill = globalThis.VaultAgentFill;
  if (!fill || fill.job !== job) return "wrong_page";
  delete globalThis.VaultAgentFill;
  const { fields, passwordField, form: scope, action, account, username } = fill;
  const type = (el) => (el.type || "").toLowerCase();
  const usable = (el) => {
    if (el.disabled) return false;
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden";
  };
  const clear = (el) => {
    if (!el.isConnected || el.value === "") return;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const submits = (el) =>
    el.tagName === "BUTTON" ? type(el) === "submit" : el.tagName === "INPUT" && ["submit", "image"].includes(type(el));
  const attribute = (el, name) => window.Element.prototype.getAttribute.call(el, name);
  const resolved = (raw) => {
    try {
      return raw ? new URL(raw, document.baseURI || window.location.href).href : window.location.href;
    } catch {
      return "";
    }
  };
  const places = scope ? [resolved(attribute(scope, "action"))] : [];
  let post = !scope || attribute(scope, "method")?.toLowerCase() === "post";
  if (scope) {
    for (const el of document.querySelectorAll("button, input")) {
      if (el.form !== scope || !submits(el)) continue;
      const method = attribute(el, "formmethod");
      if (method !== null && method.toLowerCase() !== "post") post = false;
      const raw = attribute(el, "formaction");
      if (raw !== null) places.push(resolved(raw));
    }
  }
  if (account?.some((el) => !el.isConnected || el.form !== scope || el.value !== username)) {
    fields.forEach(clear);
    return "wrong_account";
  }
  if (!post) {
    fields.forEach(clear);
    return "insecure_form";
  }
  if (fields.some((el) => !el.isConnected || (el.form ?? null) !== scope) ||
      places.some((place) => !place.startsWith("https://") || new URL(place).origin !== expectedOrigin) ||
      places.join("\n") !== action || (passwordField && type(passwordField) !== "password")) {
    fields.forEach(clear);
    return "wrong_page";
  }
  // "Show password": a password field that becomes a text field is emptied at once (each of
  // them, for a change of password).
  const secret = fields.filter((el) => el === passwordField || type(el) === "password");
  const toClear = new Set(fields);
  const watches = [];
  const edited = (event) => {
    if (event.isTrusted) toClear.delete(event.currentTarget);
  };
  for (const el of fields) el.addEventListener?.("input", edited);
  if (secret.length > 0 && typeof MutationObserver === "function") {
    for (const el of secret) {
      const watch = new MutationObserver(() => {
        if (toClear.has(el) && type(el) !== "password") clear(el);
      });
      watch.observe(el, { attributes: true, attributeFilter: ["type"] });
      watches.push(watch);
    }
  }
  let timer;
  const cleanup = () => {
    if (globalThis.VaultAgentCleanup?.job === job) delete globalThis.VaultAgentCleanup;
    clearTimeout(timer);
    for (const watch of watches) watch.disconnect();
    for (const el of fields) el.removeEventListener?.("input", edited);
    for (const el of toClear) clear(el);
    toClear.clear();
  };
  globalThis.VaultAgentCleanup = { job, cleanup };
  let sent = false;
  try {
    if (scope && submit) {
      const button = Array.from(scope.elements || []).find((el) => submits(el) && usable(el));
      // A form the browser won't send as it is (a required field still empty, a value it
      // refuses) isn't clicked: it stays filled for the person to finish, and "submitted" is
      // never said of a form that went nowhere.
      const refused = !scope.noValidate && !button?.formNoValidate &&
        typeof scope.checkValidity === "function" && !scope.checkValidity();
      if (refused) {
        // Nothing sent.
      } else if (button) {
        button.click();
        sent = true;
      } else if (typeof scope.requestSubmit === "function") {
        scope.requestSubmit();
        sent = true;
      }
    }
    return sent ? "submitted" : "filled";
  } finally {
    timer = setTimeout(cleanup, sent ? 3000 : 30_000);
  }
}

/** Clear only the matching fill in the approved page, including a fill interrupted before submit. */
export function clearAgentFill(expectedOrigin, job) {
  if (window.top !== window || window.location.origin !== expectedOrigin || window.origin !== expectedOrigin) return;
  const cleanup = globalThis.VaultAgentCleanup;
  if (cleanup?.job === job) cleanup.cleanup();
  const fill = globalThis.VaultAgentFill;
  if (fill?.job !== job) return;
  delete globalThis.VaultAgentFill;
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
  for (const el of fill.fields) {
    if (!el.isConnected || el.value === "") continue;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
}
