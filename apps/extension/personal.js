// Loaded only in the top document's isolated world. A choice refers to one empty control
// in this document, with its original field type, form and submission destinations.
(() => {
  const aliases = new Map();
  const documents = new Set();
  const normalize = (text) => String(text || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const fields = {
    cpf: "cpf|numero do cpf|cadastro de pessoas fisicas",
    cnpj: "cnpj|numero do cnpj",
    rg: "rg|registro geral|id-card-number|numero do rg",
    rg_issuer: "rg-orgao|rg-issuer|orgao emissor do rg",
    rg_state: "rg-uf|rg-state|uf do rg",
    licence: "cnh|drivers-license|driving-licence|numero da cnh|licence number cnh",
    licence_category: "license-category|licence-category|categoria da cnh",
    licence_expiry: "license-expiry|licence-expiry|validade da cnh",
    passport: "passport|passport-number|passaporte|numero do passaporte",
    passport_expiry: "passport-expiry|passport expiration date|validade do passaporte|passport expiry date",
    iban: "iban|international bank account number",
    bic: "bic|swift|swift-code|bic-swift|swift-bic",
    bank_name: "bank-name|nome do banco",
    bank_code: "bank-code|codigo do banco|banco",
    branch: "agencia|bank-branch|branch-number",
    account: "account-number|bank-account-number|conta|numero da conta",
    account_type: "account-type|tipo-conta|tipo de conta",
    holder: "account-holder|titular da conta",
    holder_cpf: "cpf-titular|cpf do titular",
    holder_cnpj: "cnpj-titular|cnpj do titular",
    routing: "routing-number|aba-routing-number",
    sort_code: "sort-code",
    pix: "pix-key|chave-pix|chave do pix",
  };
  for (const [field, names] of Object.entries(fields)) {
    for (const name of names.split("|")) aliases.set(normalize(name), field);
  }
  for (const field of ["cpf", "cnpj", "rg", "rg_issuer", "rg_state", "licence", "licence_category", "licence_expiry", "passport", "passport_expiry"]) documents.add(field);

  function classify(el) {
    if (!el || !["INPUT", "SELECT"].includes(el.tagName) || el.disabled || el.readOnly || el.value) return;
    if (el.tagName === "INPUT" && !["text", "number", "tel", "date", ""].includes(el.type)) return;
    const auto = normalize(el.getAttribute("autocomplete"));
    if (auto && !["on", "off", "name"].includes(auto)) return;
    const names = [el.name, el.id, el.getAttribute("aria-label"),
      ...Array.from(el.labels || [], (label) => label.textContent)];
    if (aliases.has(normalize(el.placeholder))) names.push(el.placeholder);
    const found = new Set();
    for (const name of names) {
      const words = normalize(name);
      if (/\b(password|senha|cvv|cvc|otp|username)\b/.test(words)) return;
      const markers = ["cpf", "cnpj", "rg", "cnh", "passport", "iban"].filter((s) => words.split(" ").includes(s));
      if (markers.length > 1) return;
      const field = aliases.get(words);
      if (field) found.add(field);
      else if (markers.length) return;
    }
    if (found.size !== 1) return;
    const [field] = found;
    return !auto || auto !== "name" || field === "holder" ? field : undefined;
  }

  const choices = new Map();
  const addressFields = new Set(["street-address", "address-line1", "address-line2", "address-level1",
    "address-level2", "address-level3", "postal-code", "country", "country-name"]);
  const contactFields = new Set(["name", "given-name", "family-name", "email", "tel", "bday",
    "organization", "organization-title"]);
  const namedAddress = [
    [/^(?:(?:billing|shipping) )?(state|region|province|estado|uf)$/, "address-level1"],
    [/^(?:(?:billing|shipping) )?(city|town|cidade|municipio)$/, "address-level2"],
    [/^(?:(?:billing|shipping) )?(neighbourhood|neighborhood|bairro)$/, "address-level3"],
    [/^(?:(?:billing|shipping) )?(cep|zip|zip code|postal code|postcode)$/, "postal-code"],
    [/^(?:(?:billing|shipping) )?(country|pais)$/, "country"],
    [/^(address number|street number|house number|numero)$/, "address-number"],
    [/^(?:(?:billing|shipping) )?(street|address line 1|street address|endereco|logradouro)$/, "address-line1"],
    [/^(?:(?:billing|shipping) )?(address line 2|complement|complemento)$/, "address-line2"],
  ];
  const tokens = (el) => (el.getAttribute("autocomplete") || "").trim().toLowerCase().split(/s+/);
  function addressField(el) {
    if (!el || !["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName) || el.disabled || el.readOnly) return;
    const auto = tokens(el);
    if (auto.some((word) => /^(cc-|username|.+password|one-time-code|webauthn)/.test(word))) return;
    const address = auto.find((word) => addressFields.has(word));
    if (address) return address;
    const name = normalize(el.name || el.id);
    const names = [normalize(el.name), normalize(el.id), normalize(el.getAttribute("aria-label")),
      ...Array.from(el.labels || [], (label) => normalize(label.textContent))];
    const fields = new Set(namedAddress.filter(([pattern]) => names.some((word) => pattern.test(word))).map(([, field]) => field));
    if (fields.size === 1 && auto.every((word) => ["", "on", "off"].includes(word))) return fields.values().next().value;
    const contact = auto.find((word) => contactFields.has(word));
    if (!contact || !el.form) return;
    const group = Array.from(el.form.querySelectorAll("input, select, textarea"));
    if (group.some((input) => input.type === "password")) return;
    if (!group.some((input) => tokens(input).some((word) => addressFields.has(word)))) return;
    return contact === "tel" && /(mobile|celular)/.test(name) ? "mobile" : contact;
  }

  function describe(el, address = false) {
    const field = address ? addressField(el) : classify(el);
    if (!field || !el.isConnected || !el.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true })) return;
    const action = globalThis.VaultFields.destinationOf(el.form);
    if (el.form && !action) return;
    if (action && !action.split("\n").every((url) => {
      try { return url && new URL(url, document.baseURI).origin === location.origin; } catch { return false; }
    })) return;
    return { el, field, form: el.form, action, url: location.href, address, before: el.value };
  }
  function remember(el, address = false) {
    const current = describe(el, address);
    if (!current) return;
    if (choices.size >= 128) choices.delete(choices.keys().next().value);
    const token = crypto.randomUUID();
    choices.set(token, current);
    return { token, field: current.field, group: address ? "address" : documents.has(current.field) ? "documents" : "bank" };
  }
  function fill(origin, token, field, value) {
    const old = choices.get(token);
    choices.delete(token);
    if (window.top !== window || window.origin !== origin || location.origin !== origin || !old || old.field !== field) return false;
    const now = describe(old.el, old.address);
    if (!now || now.url !== old.url || now.field !== old.field || now.action !== old.action || now.form !== old.form || now.before !== old.before) return false;
    const el = old.el;
    if (el.tagName === "SELECT") {
      const local = field === "account_type" && ({Checking:"Corrente", Savings:"Poupança", Payment:"Pagamento", Salary:"Salário"})[value];
      const opt = Array.from(el.options).find((o) => !o.disabled && [o.value, o.text].some((s) =>
        normalize(s) === normalize(value) || (local && normalize(s) === normalize(local))));
      if (!opt) return false;
      el.value = opt.value;
    } else {
      if (el.maxLength >= 0 && value.length > el.maxLength) return false;
      const control = el.tagName === "TEXTAREA" ? HTMLTextAreaElement : HTMLInputElement;
      Object.getOwnPropertyDescriptor(control.prototype, "value").set.call(el, value);
      if (!el.value) return false;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }
  globalThis.VaultPersonal = { classify, remember, rememberAddress: (el) => remember(el, true), fill,
    page: () => {
      const offered = [];
      for (const el of document.querySelectorAll("input,select")) {
        const choice = remember(el);
        if (choice) offered.push(choice);
        if (offered.length === 64) break;
      }
      return offered;
    } };
})();
