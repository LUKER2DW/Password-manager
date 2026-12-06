// Which fields of a page are sign-in fields, and what was typed in them.
//
// A classic script (content scripts cannot be modules), loaded before content.js into the
// same isolated world: page scripts can't see or change these functions.

(() => {
  const type = (el) => (el.type || "").toLowerCase();
  const hint = (el) => `${el.getAttribute("autocomplete") || ""} ${el.name || ""} ${el.id || ""}`.toLowerCase();
  const textLike = (el) => ["text", "email", "tel", ""].includes(type(el));
  const looksLikeUser = (el) =>
    type(el) === "email" || /user|email|e-mail|login|account|identifier/.test(hint(el));
  const readsLikeNewPassword = (el) => /new|confirm|repeat|again|register|signup|sign-up/.test(hint(el));
  const autocomplete = (el) => (el.getAttribute("autocomplete") || "").trim().toLowerCase().split(/\s+/);
  function roleOf(el) {
    const tokens = autocomplete(el);
    const role = tokens.at(-1) === "webauthn" ? tokens.at(-2) : tokens.at(-1);
    return role && role !== "on" && role !== "off" ? role : "";
  }

  // As in fillLogin, a marked username wins over a nearby email or ordinary text field.
  function userRank(el) {
    if (!textLike(el)) return 0;
    const role = roleOf(el);
    if (role === "username") return 3;
    if ((role && role !== "email" && role !== "tel") || isCodeField(el)) return 0;
    return looksLikeUser(el) ? 2 : 1;
  }

  function isCurrentPassword(el) {
    if (type(el) !== "password") return false;
    const role = roleOf(el);
    return role ? role === "current-password" : !readsLikeNewPassword(el);
  }

  function usable(el) {
    if (el.disabled || el.readOnly || el.matches?.(":disabled")) return false;
    const box = el.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0) return false;
    const style = globalThis.getComputedStyle?.(el);
    return style?.visibility !== "hidden" && style?.visibility !== "collapse";
  }

  /** Whether focusing `el` should offer the saved logins. */
  function isSignInField(el, inputs) {
    if (!el || el.tagName !== "INPUT" || !usable(el)) return false;
    if (type(el) === "password") return isCurrentPassword(el) && !isNewPasswordField(el, inputs);
    const rank = userRank(el);
    if (!rank) return false;
    const passwords = inputs.filter((other) => type(other) === "password" && usable(other) &&
      other.form === el.form && (el.form || near(el, other)));
    if (passwords.length > 0 && passwords.every((other) => isNewPasswordField(other, inputs))) return false;
    if (rank > 1) return true;
    return passwords.some(isCurrentPassword);
  }

  /**
   * Whether `el` is where a new password is chosen (sign-up, change of password): marked
   * `new-password`, named like it, or one of two password fields in a form.
   */
  function isNewPasswordField(el, inputs) {
    if (!el || el.tagName !== "INPUT" || type(el) !== "password" || !usable(el)) return false;
    const role = roleOf(el);
    if (role) return role === "new-password";
    if (readsLikeNewPassword(el)) return true;
    const scope = inputs.filter((other) => type(other) === "password" && usable(other)
      && other.form === el.form && (el.form || other === el || near(el, other)));
    if (scope.some((other) => roleOf(other) === "new-password")) return false;
    if (scope.length >= 3) return scope.slice(-2).includes(el);
    return scope.length === 2;
  }

  const CODE = /one-time-code|otp|totp|2fa|mfa|two-?factor|one-?time|verif|authenticat|security.?code|auth.?code/;
  const words = (el) =>
    `${hint(el)} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();

  /** Whether `el` asks for a one-time code (two-step sign-in). */
  function isCodeField(el) {
    if (!el || el.tagName !== "INPUT" || !usable(el)) return false;
    if (!["text", "tel", "number", ""].includes(type(el))) return false;
    const role = roleOf(el);
    if (role) return role === "one-time-code";
    return !looksLikeUser(el) && CODE.test(words(el));
  }

  /**
   * Whether `el` is marked for the browser's passkey suggestions (`autocomplete="username
   * webauthn"`): where the site expects them when it asks for a field's suggestions.
   */
  function isPasskeyField(el) {
    if (!el || el.tagName !== "INPUT" || !usable(el)) return false;
    if (!textLike(el) && type(el) !== "password") return false;
    return autocomplete(el).at(-1) === "webauthn" && !["new-password", "one-time-code"].includes(roleOf(el));
  }

  /** What the site allows in a new password, as the field says it. */
  function fieldRules(el) {
    const text = (value) => (typeof value === "string" && value.length <= 512 ? value : undefined);
    return {
      maxLength: el.maxLength > 0 ? el.maxLength : undefined,
      minLength: el.minLength > 0 ? el.minLength : undefined,
      pattern: text(el.getAttribute("pattern")),
      passwordRules: text(el.getAttribute("passwordrules")),
    };
  }

  /** Whether a click on `control` (a button or an input of a form) submits its form. */
  function submits(control) {
    if (control.tagName === "BUTTON") return type(control) === "submit";
    if (control.tagName === "INPUT") return ["submit", "image"].includes(type(control));
    return false;
  }

  // Attributes read through `Element.prototype`: a field named "action" or "getAttribute"
  // inside a form would otherwise stand in for the real attribute.
  const attribute = (el, name) => Element.prototype.getAttribute.call(el, name);
  /** An address as the browser resolves a form's: against the page's base URL (`<base>`). */
  function resolved(raw) {
    try {
      return raw ? new URL(raw, document.baseURI).href : location.href;
    } catch {
      return "";
    }
  }

  /**
   * Everywhere a form may send what is typed in it ("" outside a form): its `action`, and the
   * `formaction` of each of its submit buttons (also those outside it, tied by `form="…"`),
   * each one resolved against the page's base URL as the browser does. One line each.
   * fill.js computes it the same way.
   */
  function destinationOf(form) {
    if (!form) return "";
    const places = [resolved(attribute(form, "action"))];
    for (const el of document.querySelectorAll("button, input")) {
      if (el.form !== form || !submits(el)) continue;
      const raw = attribute(el, "formaction");
      if (raw !== null) places.push(resolved(raw));
    }
    return places.join("\n");
  }

  /** Puts a chosen password into the new-password fields next to `el` (and their repeats). */
  function putNewPassword(el, inputs, password) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    const targets = inputs.filter(
      (other) =>
        type(other) === "password" &&
        usable(other) &&
        (other === el || (other.form === el.form && (el.form || near(el, other)) && isNewPasswordField(other, inputs))),
    );
    for (const field of targets) {
      field.focus();
      setter.call(field, password);
      field.dispatchEvent(new Event("input", { bubbles: true }));
      field.dispatchEvent(new Event("change", { bubbles: true }));
    }
    return targets.length;
  }

  const isPassword = (el) => type(el) === "password" &&
    ["", "current-password", "new-password"].includes(roleOf(el));

  /** The local group of loose inputs sent by a script-controlled button or field. */
  function looseInputs(inputs, anchor) {
    const loose = inputs.filter((el) => !el.form && (isPassword(el) || userRank(el)));
    const inField = loose.includes(anchor);
    let group = inField ? [anchor] : [];
    for (let node = anchor.parentElement, depth = 0; depth < 4 && node &&
      !["BODY", "HTML"].includes(node.tagName); node = node.parentElement, depth++) {
      const nearby = loose.filter((el) => node.contains(el));
      const passwords = nearby.filter(isPassword);
      const users = nearby.filter((el) => userRank(el) > 1);
      if (!passwords.length && !users.length) continue;
      // A shared container may contain several independent sign-ins.
      if (passwords.filter((el) => roleOf(el) !== "new-password").length > 1 || users.length > 1) break;
      group = nearby;
      if (!inField || (passwords.length && users.length)) break;
    }
    return group;
  }

  /** What was typed in the specific form or loose group sent by the event. */
  function typedLogin(inputs, scope) {
    if (!scope) return undefined;
    const shown = inputs.filter(usable);
    const group = scope.tagName === "FORM" ? shown.filter((el) => el.form === scope) : looseInputs(shown, scope);
    const passwords = group.filter(isPassword);
    const current = passwords.find((el) => roleOf(el) === "current-password");
    const replacements = passwords.filter((el) => roleOf(el) === "new-password");
    const passwordField = current ?? replacements[0] ?? passwords.find((el) => el.value) ?? passwords[0];
    const password = (replacements[0] ?? passwordField)?.value ?? "";
    if (passwordField && !password) return undefined;
    if (replacements.some((el) => el.value !== password)) return undefined;

    const before = passwordField ? group.slice(0, group.indexOf(passwordField)).reverse() : group;
    const markedUser = group.find((el) => userRank(el) === 3 && el.value.trim());
    const user = markedUser ?? before.find((el) => userRank(el) === 2 && el.value.trim())
      ?? (passwordField ? before.find((el) => userRank(el) === 1 && el.value.trim()) : undefined);
    const username = user?.value.trim() ?? "";
    return username || password ? { username, password } : undefined;
  }

  // What a button that sends a sign-in says, in the app's languages and a few more: its whole
  // label, short, starting with one of these words ("Sign in", "Entrar na conta", "Next").
  // A label that asks for help, names another way in or another account, or asks a question
  // ("Can't log in?", "Login help", "Continue with Google", "Entrar com Google", "Não
  // consigo acessar") is not one.
  const SENDS =
    /^(log[ -]?in|log[ -]?on|sign[ -]?in|sign[ -]?on|sign[ -]?up|register|create (?:an? )?account|cadastre-se|cadastrar|criar (?:uma )?conta|continue|next|submit|entrar|acessar|continuar|pr[oó]ximo|avan[cç]ar|iniciar sesi[oó]n|ingresar|siguiente|anmelden|einloggen|weiter|connexion|se connecter|continuer|suivant|accedi|avanti|inloggen|volgende)(\s|$)/i;
  const NOT_SENDS =
    /\?|\b(help|ajuda|aide|hilfe|ayuda|aiuto|forgot|esque\w*|reset|recover\w*|recuper\w*|trouble|problem\w*|can'?t|cannot|n[aã]o|not|with|com|using|usando|via|mit|avec|con|google|apple|facebook|microsoft|github|twitter|linkedin|sso|saml|passkey|guest|convidad\w*|another|outr[ao]|different|code|c[oó]digo|link|magic|sms)\b/i;
  const LABEL_MAX = 40;
  /** A control's label from one source: its `aria-label`, else its text, else its value. */
  function labelOf(el) {
    const text =
      (attribute(el, "aria-label") || "").trim() ||
      (el.textContent || "").trim() ||
      (el.tagName === "INPUT" ? (el.value || "").trim() : "");
    return text.replace(/\s+/g, " ").replace(/[\s→›»>.!…:]+$/u, "");
  }
  function readsLikeSignIn(el) {
    const label = labelOf(el);
    return label.length > 0 && label.length <= LABEL_MAX && SENDS.test(label) && !NOT_SENDS.test(label);
  }

  /** Whether `control` sits next to `field`: inside one of the field's few nearest containers. */
  function near(field, control) {
    let node = field.parentElement;
    for (let level = 0; level < 4 && node && !["BODY", "HTML"].includes(node.tagName); level++) {
      if (node.contains(control)) return true;
      node = node.parentElement;
    }
    return false;
  }

  // The fields where Enter sends their form (implicit submission). On a button, a file
  // input or a reset, Enter only presses that control.
  const ENTER_SENDS = ["text", "email", "tel", "", "password", "number", "search", "url", "checkbox", "radio"];

  /**
   * Which sign-in fields an event sends, as the scope `typedLogin` reads: the form being
   * submitted, or the control or field anchoring a loose group. `undefined` when the event sends
   * nothing: what was typed is read only when that very form is sent.
   *
   * - `submit`: the form submitted (content.js takes only one that follows the person's own
   *   act in that form).
   * - `enter`: the form of the field Enter was pressed in, for a field where Enter sends it;
   *   outside a form, only Enter in the sign-in fields themselves.
   * - `click`: only a script-controlled button that reads like signing in, or a button
   *   outside a form. A native submit button sends its form on `submit`, after validation.
   */
  function sentScope(kind, target, inputs) {
    if (kind === "submit") return target?.tagName === "FORM" ? target : undefined;
    if (kind === "enter") {
      if (target?.tagName !== "INPUT" || !ENTER_SENDS.includes(type(target)) || !usable(target)) return undefined;
      if (target.form) return target.form;
      if (isPassword(target) || userRank(target) > 1) return target;
      return userRank(target) && looseInputs(inputs.filter(usable), target).some(isPassword) ? target : undefined;
    }
    if (kind !== "click") return undefined;
    const control = target?.closest?.("button, input, [role=button]");
    if (!control || control.disabled || control.matches?.(":disabled")) return undefined;
    const native = control.tagName === "BUTTON" || control.tagName === "INPUT";
    if (control.tagName === "INPUT" && !["submit", "image", "button"].includes(type(control))) return undefined;
    if (!readsLikeSignIn(control)) return undefined;
    if (control.tagName === "BUTTON" && type(control) === "reset") return undefined;
    const form = native ? control.form : control.closest("form");
    if (form && submits(control)) return undefined;
    if (form) {
      const local = native || inputs.some((el) => el.form === form && usable(el) &&
        (isPassword(el) || userRank(el) > 1) && near(el, control));
      return local ? form : undefined;
    }
    return looseInputs(inputs.filter(usable), control).length ? control : undefined;
  }

  const CARD_NUMBER = /card.?num|cc.?num|cardnumber|credit.?card.?(no|num)|card.?no|n[uú]mero.?(do.?)?cart/;
  const CARD_OTHER =
    /(cvc|cvv|cvv2|csc)|security.?code|card.?code|expir|exp.?date|valid.?thru|card.?holder|name.?on.?card|cc.?name|nameoncard/;

  /**
   * Whether `el` is a payment field of the page (a card's number, name, expiry or security
   * code): marked `cc-*` for the browser's autofill, or named like one. Where the card from
   * the vault is offered (F5; card-fill.js fills them).
   */
  function isCardField(el) {
    if (!el || el.tagName !== "INPUT" || !usable(el)) return false;
    if (!["text", "tel", "number", "", "password"].includes(type(el))) return false;
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
    if (auto.some((part) => part.startsWith("cc-"))) return true;
    const text = words(el);
    return CARD_NUMBER.test(text) || CARD_OTHER.test(text);
  }

  const ADDRESS_MARKS = ["street-address", "address-line1", "address-line2", "address-level1", "address-level2", "address-level3", "postal-code", "country", "country-name"];
  const ADDRESS_NAMES = /house.?number|address.?number|complement|neighbou?rhood|bairro|mobile|celular|street|address.?line|addr1|\bzip\b|postal|postcode|\bcity\b|endere[cç]o|\bcep\b/;

  /**
   * Whether `el` is an address field of the page (a street, a city, a postal code, a country):
   * marked for the browser's autofill, or named like one. Where the vault's identities are
   * offered (F5 with F7; address-fill.js fills them). A name, an email or a phone alone is
   * not: those are on every sign-up form.
   */
  function isAddressField(el) {
    if (!el || el.tagName !== "INPUT" || !usable(el)) return false;
    if (!["text", "tel", "number", ""].includes(type(el))) return false;
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
    if (auto.some((part) => ADDRESS_MARKS.includes(part))) return true;
    if (auto.some((part) => /password|cc-|one-time-code|username|email/.test(part))) return false;
    return ADDRESS_NAMES.test(`${el.name || ""} ${el.id || ""}`.toLowerCase().replace(/[_-]/g, " "));
  }

  globalThis.VaultFields = {
    isSignInField,
    isCardField,
    isAddressField,
    isNewPasswordField,
    isCodeField,
    isPasskeyField,
    fieldRules,
    destinationOf,
    putNewPassword,
    typedLogin,
    sentScope,
  };
})();
