// Tests for an AI agent's sign-ins done by the extension (agent-jobs.js, fill.js
// `sendFilled`): `node --test apps/extension/test`. Plain objects stand in for the tabs and
// the page; no browser and no packages are needed.

import assert from "node:assert/strict";
import { test } from "node:test";

globalThis.chrome = {
  runtime: { connectNative() {}, getManifest: () => ({ version: "0.6.1" }) },
  storage: { local: { get: async () => ({}) }, onChanged: { addListener() {} } },
};

const { fillProblem, jobOf, pickTab, reviewSave } = await import("../agent-jobs.js");
const { bindAgentDocument, clearAgentFill, fillCode, fillLogin, sendFilled } = await import("../fill.js");

const ID = "0123456789abcdef0123456789abcdef";

test("only a job the app could have made is taken", () => {
  assert.deepEqual(jobOf({ id: ID, origin: "https://github.com", what: "login", tab: 7 }), {
    id: ID,
    origin: "https://github.com",
    what: "login",
    tab: 7,
  });
  assert.equal(jobOf({ id: ID, origin: "https://github.com", what: "code", tab: null }).tab, undefined);
  for (const wrong of [
    null,
    "job",
    { id: "short", origin: "https://github.com", what: "login" },
    { id: ID, origin: "http://github.com", what: "login" },
    { id: ID, origin: "https://github.com/login", what: "login" },
    { id: ID, origin: "https://github.com", what: "password" },
    { id: ID, origin: "https://github.com", what: "login", tab: "7" },
  ]) {
    assert.equal(jobOf(wrong), undefined, JSON.stringify(wrong));
  }
});

test("the tab is the site's own, never guessed among several", () => {
  const job = { id: ID, origin: "https://github.com", what: "login", tab: undefined };
  const github = { id: 1, url: "https://github.com/login", active: false };
  const other = { id: 2, url: "https://github.com.evil.example/login", active: true };
  const second = { id: 3, url: "https://github.com/sessions", active: false };
  assert.equal(pickTab([github, other], job), github);
  assert.equal(pickTab([other], job), "no_tab");
  assert.equal(pickTab([github, second, other], job), "choose_tab");
  assert.equal(pickTab([github, { ...second, active: true }], job).id, 3);
  // The tab the agent named must be on the site.
  assert.equal(pickTab([github, other], { ...job, tab: 2 }), "wrong_page");
  assert.equal(pickTab([github, other], { ...job, tab: 9 }), "no_tab");
  assert.equal(pickTab([github, second, other], { ...job, tab: 3 }), second);
});

test("what the fill said becomes the app's outcome", () => {
  assert.equal(fillProblem("login", "both"), undefined);
  assert.equal(fillProblem("login", "username"), undefined);
  assert.equal(fillProblem("code", "filled"), undefined);
  assert.equal(fillProblem("code", "both"), "failed");
  assert.equal(fillProblem("login", "none"), "no_fields");
  assert.equal(fillProblem("login", "insecure_form"), "insecure_form");
  assert.equal(fillProblem("change", "both"), undefined);
  assert.equal(fillProblem("change", "new_only"), undefined);
  assert.equal(fillProblem("change", "password_rules"), "password_rules");
  assert.equal(fillProblem("change", "no_change_form"), "no_change_form");
  assert.equal(fillProblem("login", "new_only"), "failed");
  assert.equal(jobOf({ id: ID, origin: "https://github.com", what: "change" }).what, "change");
  assert.equal(jobOf({ id: ID, origin: "https://github.com", what: "generate" }).what, "generate");
  assert.equal(fillProblem("code", "choose_field"), "choose_field");
  assert.equal(fillProblem("login", undefined), "failed");
});

test("a legacy save job opens manual review and keeps the offer for that tab", async () => {
  const oldChrome = globalThis.chrome;
  const origin = "https://login.example";
  const tab = { id: 3, windowId: 9, url: `${origin}/done` };
  const pending = { id: "offer", url: `${origin}/login`, username: "fixture", password: "fixture-password",
    update: { id: "item", stamp: "revision", locked: false }, at: Date.now() };
  const session = { pendingSaves: { [tab.id]: pending } };
  const popup = [];
  globalThis.chrome = {
    storage: {
      local: { get: async () => ({ vaultSaves: true }) },
      session: { get: async () => session, set: async (value) => Object.assign(session, value) },
    },
    tabs: { query: async () => [tab], get: async () => tab, sendMessage: async () => {} },
    action: { openPopup: async (options) => popup.push(options), setBadgeText: async () => {} },
  };
  try {
    const job = { id: ID, origin, what: "review_save" };
    assert.equal(await reviewSave(job, tab), "review_opened");
    assert.deepEqual(popup, [{ windowId: 9 }]);
    assert.equal(await reviewSave({ ...job, origin: "https://other.example" }, tab), "no_save_offer");
    assert.equal(await reviewSave({ ...job, automatic: true }, tab), "review_opened");
    assert.deepEqual(session.pendingSaves[tab.id], pending);
  } finally {
    globalThis.chrome = oldChrome;
  }
});

// ---- the page, for `sendFilled` ----

class Event {
  constructor(type) {
    this.type = type;
  }
}

class Input {
  constructor(type, form, name = "") {
    Object.assign(this, { tagName: "INPUT", type, form, name, isConnected: true, disabled: false, events: [] });
    this.text = "";
  }
  get value() {
    return this.text;
  }
  set value(text) {
    this.text = text;
  }
  getBoundingClientRect() {
    return { width: 100, height: 20 };
  }
  getAttribute() {
    return null;
  }
  focus() {
    document.activeElement = this;
  }
  dispatchEvent(event) {
    this.events.push(event.type);
  }
}

class Button {
  constructor(type = "submit") {
    Object.assign(this, { tagName: "BUTTON", type, disabled: false });
    this.clicks = 0;
  }
  getBoundingClientRect() {
    return { width: 80, height: 30 };
  }
  click() {
    this.clicks += 1;
  }
}

/** A page at `origin` whose focused field is `active`; timers and observers kept to run by hand. */
function page(origin, active, elements = active.form?.elements || [active]) {
  const timers = [];
  const observers = [];
  const self = {
    location: { origin, href: `${origin}/login` },
    origin,
    getComputedStyle: () => ({ display: "block", visibility: "visible" }),
  };
  self.top = self;
  Object.assign(globalThis, {
    window: Object.assign(self, {
      Element: {
        prototype: { getAttribute(name) { return this.attributes?.[name] ?? null; } },
      },
      HTMLInputElement: {
        prototype: Object.defineProperty({}, "value", {
          set(text) {
            this.text = text;
          },
        }),
      },
    }),
    document: {
      activeElement: active,
      querySelectorAll: (selector) => selector === "input" ? elements.filter((el) => el.tagName === "INPUT") : elements,
    },
    Event,
    setTimeout: (work, ms) => timers.push({ work, ms }),
    MutationObserver: class {
      constructor(callback) {
        this.callback = callback;
        observers.push(this);
      }
      observe() {}
      disconnect() {}
    },
  });
  return { timers, observers };
}

test("the form is sent with its own button, and what was filled cleared after", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    const form = { elements: [], attributes: { method: "post" } };
    const user = new Input("email", form);
    const password = new Input("password", form);
    const send = new Button();
    form.elements.push(user, password, new Button("button"), send);
    const otherForm = { elements: [], attributes: { method: "post" } };
    const otherPassword = new Input("password", otherForm);
    const otherSend = new Button();
    otherForm.elements.push(otherPassword, otherSend);
    const origin = "https://github.com";
    const { timers, observers } = page(origin, password, [...form.elements, ...otherForm.elements]);
    assert.equal(fillLogin(origin, "hubot", "gh-item-pass", null, ID), "both");
    document.activeElement = otherPassword;
    assert.equal(sendFilled("https://evil.example", ID), "wrong_page");
    assert.equal(sendFilled(origin, "other-job"), "wrong_page");
    assert.equal(send.clicks, 0);
    assert.equal(sendFilled(origin, ID), "submitted");
    assert.equal(send.clicks, 1);
    assert.equal(otherSend.clicks, 0);
    assert.equal(sendFilled(origin, ID), "wrong_page");
    // "Show password" empties the field at once.
    password.type = "text";
    observers.at(-1).callback();
    assert.equal(password.value, "");
    password.type = "password";
    password.value = "gh-item-pass";
    // A few seconds later, nothing filled is left in the page.
    const clearing = timers.find((timer) => timer.ms === 3000);
    assert.ok(clearing);
    clearing.work();
    assert.equal(password.value, "");
    assert.equal(user.value, "");
    assert.deepEqual(password.events.slice(-2), ["input", "change"]);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("session cleanup clears its own fill even before submit, and preserves user edits", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    const form = { elements: [], attributes: { method: "post" } };
    const password = new Input("password", form);
    form.elements.push(password);
    const origin = "https://github.com";
    page(origin, password);
    assert.equal(fillLogin(origin, "", "test-password", null, ID), "password");
    clearAgentFill("https://other.example", ID);
    clearAgentFill(origin, "different-job");
    assert.equal(password.value, "test-password");
    clearAgentFill(origin, ID);
    assert.equal(password.value, "");
    assert.equal(globalThis.VaultAgentFill, undefined);

    let input;
    password.addEventListener = (_, handler) => { input = handler; };
    password.removeEventListener = () => { input = undefined; };
    assert.equal(fillLogin(origin, "", "test-password", null, ID), "password");
    assert.equal(sendFilled(origin, ID, false), "filled");
    password.value = "typed-separately";
    input({ isTrusted: true, currentTarget: password });
    clearAgentFill(origin, ID);
    assert.equal(password.value, "typed-separately");
    assert.equal(globalThis.VaultAgentCleanup, undefined);
    assert.equal(input, undefined);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("the fill and submit stay in the document checked before handoff", () => {
  const originalTimer = globalThis.setTimeout;
  try {
    const form = { elements: [], attributes: { method: "post" } };
    const password = new Input("password", form);
    const send = new Button();
    form.elements.push(password, send);
    const origin = "https://test.example";
    page(origin, password, form.elements);
    const document = bindAgentDocument(origin);
    const permit = { document, until: Date.now() + 5000 };
    assert.equal(fillLogin(origin, "", "synthetic", null, ID, { ...permit, until: 0 }), "wrong_page");
    assert.equal(fillLogin(origin, "", "synthetic", null, ID, permit), "password");
    bindAgentDocument(origin);
    assert.equal(sendFilled(origin, ID, true, permit), "wrong_page");
    assert.equal(send.clicks, 0);
    clearAgentFill(origin, ID);
    assert.equal(password.value, "");
  } finally {
    globalThis.setTimeout = originalTimer;
  }
});

test("a form whose submission destination changed since filling is cleared without sending", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    const form = { elements: [], attributes: { action: "/sign-in", method: "post" } };
    const password = new Input("password", form);
    const send = new Button();
    form.elements.push(password, send);
    const origin = "https://github.com";
    page(origin, password);
    assert.equal(fillLogin(origin, "", "gh-item-pass", null, ID), "password");
    form.attributes.action = "https://other.example/sign-in";
    assert.equal(sendFilled(origin, ID), "wrong_page");
    assert.equal(password.value, "");
    assert.equal(send.clicks, 0);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("agent credentials stay out of the URL even when a submit button overrides the method", () => {
  const origin = "https://login.example";
  const realTimeout = globalThis.setTimeout;
  try {
    const form = { elements: [], attributes: {} };
    const password = new Input("password", form);
    const button = Object.assign(new Button(), { form, attributes: {} });
    form.elements.push(password, button);
    page(origin, password);
    assert.equal(fillLogin(origin, "", "fixture-password", null, ID), "insecure_form");
    assert.equal(password.value, "");

    form.attributes.method = "post";
    button.attributes.formmethod = "GET";
    assert.equal(fillLogin(origin, "", "fixture-password", null, ID), "insecure_form");
    delete button.attributes.formmethod;
    assert.equal(fillLogin(origin, "", "fixture-password", null, ID), "password");
    form.attributes.method = "get";
    assert.equal(sendFilled(origin, ID), "insecure_form");
    assert.equal(password.value, "");
    assert.equal(button.clicks, 0);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("a login and a code stay out of forms with destinations outside the approved origin", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    const origin = "https://login.example";
    for (const [action, override] of [
      ["https://accounts.example/session", null],
      ["https://login.example:8443/session", null],
      ["/session", "https://accounts.example/session"],
      ["data:text/plain,session", null],
      ["https://[invalid", null],
    ]) {
      const form = { elements: [], attributes: { action, method: "post" } };
      const password = new Input("password", form);
      const code = new Input("text", form, "otp");
      const button = Object.assign(new Button(), { form, attributes: { formaction: override } });
      form.elements.push(password, code, button);
      page(origin, password);
      assert.equal(fillLogin(origin, "", "fixture-password", null, ID), "insecure_form");
      document.activeElement = code;
      assert.equal(fillCode(origin, "123456", null, ID), "insecure_form");
      assert.equal(password.value, "");
      assert.equal(code.value, "");
      assert.equal(button.clicks, 0);
    }
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("a form the browser won't send is not clicked, and isn't called submitted", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    let valid = false;
    const form = { elements: [], attributes: { method: "post" }, checkValidity: () => valid };
    const password = new Input("password", form);
    const send = new Button();
    form.elements.push(password, send);
    const origin = "https://github.com";
    const { timers } = page(origin, password);
    assert.equal(fillLogin(origin, "", "gh-item-pass", null, ID), "password");
    assert.equal(sendFilled(origin, ID), "filled");
    assert.equal(send.clicks, 0);
    assert.ok(timers.some((timer) => timer.ms === 30_000));
    // Valid, or a form that asks the browser not to check it: sent.
    valid = true;
    page(origin, password);
    assert.equal(fillLogin(origin, "", "gh-item-pass", null, ID), "password");
    assert.equal(sendFilled(origin, ID), "submitted");
    valid = false;
    form.noValidate = true;
    page(origin, password);
    assert.equal(fillLogin(origin, "", "gh-item-pass", null, ID), "password");
    assert.equal(sendFilled(origin, ID), "submitted");
    assert.equal(send.clicks, 2);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});

test("a form can send itself while loose fields are left for the person", () => {
  const realTimeout = globalThis.setTimeout;
  try {
    let requested = 0;
    const form = { elements: [], attributes: { method: "post" }, requestSubmit: () => (requested += 1) };
    const code = new Input("text", form, "otp");
    form.elements.push(code);
    const origin = "https://github.com";
    page(origin, code);
    assert.equal(fillCode(origin, "123456", null, ID), "filled");
    assert.equal(sendFilled(origin, ID), "submitted");
    assert.equal(requested, 1);
    // Outside a form, the person sends the fields even when a sign-in button is nearby.
    const loose = new Input("password", null);
    const looseButton = Object.assign(new Button("button"), { textContent: "Sign in" });
    loose.parentElement = { tagName: "DIV", contains: () => true, querySelectorAll: () => [looseButton] };
    const { timers } = page(origin, loose, [loose, looseButton]);
    assert.equal(fillLogin(origin, "", "secret", null, ID), "password");
    assert.equal(sendFilled(origin, ID), "filled");
    assert.equal(looseButton.clicks, 0);
    assert.equal(timers.find((timer) => timer.ms === 30_000) !== undefined, true);
  } finally {
    globalThis.setTimeout = realTimeout;
  }
});
