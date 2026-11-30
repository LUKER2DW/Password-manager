// Passkeys on the test site: create one, sign in with one, and the conditional (autofill) ask.
const toB64 = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64 = (text) => {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(plain, (c) => c.charCodeAt(0));
};
const post = async (path, body) => {
  const answer = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const text = await answer.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(text.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
  }
};
const say = (id, text, bad) => {
  const out = document.getElementById(id);
  out.textContent = text;
  out.className = "out" + (bad ? " warn" : "");
};

{
  const address = /^[0-9.]+$/.test(location.hostname) || location.hostname.includes(":");
  const why = !window.isSecureContext || location.protocol !== "https:"
    ? "it isn't HTTPS."
    : address
      ? "an address is never a passkey's site; use the host name."
      : !window.PublicKeyCredential
        ? "this browser has no passkeys here."
        : "";
  if (why) {
    document.getElementById("why").textContent = why;
    document.getElementById("insecure").hidden = false;
    fetch("/api/info").then((r) => r.json()).then((info) => {
      const host = (info.trusted_names || [])[0];
      if (host) document.getElementById("fix").href = `https://${host}:${location.port || 443}/passkeys.html`;
      if (host) document.getElementById("fix").textContent = `Open it on ${host}`;
    });
  }
}

document.getElementById("register").addEventListener("click", async () => {
  try {
    const username = document.getElementById("reg-user").value.trim();
    const options = await post("/api/passkey/register-options", { username });
    if (options.challenge === undefined) throw new Error(JSON.stringify(options));
    const credential = await navigator.credentials.create({
      publicKey: {
        ...options,
        challenge: fromB64(options.challenge),
        user: { ...options.user, id: fromB64(options.user.id) },
        excludeCredentials: options.excludeCredentials.map((c) => ({ ...c, id: fromB64(c.id) })),
      },
    });
    const result = await post("/api/passkey/register", {
      id: credential.id,
      clientDataJSON: toB64(credential.response.clientDataJSON),
      attestationObject: toB64(credential.response.attestationObject),
    });
    say("reg-out", result.ok ? `Passkey created for ${result.name}.` : result.error, !result.ok);
  } catch (err) {
    say("reg-out", `Not created: ${err.message || err}`, true);
  }
});

async function signIn(mediation, out) {
  const options = await post("/api/passkey/login-options");
  const credential = await navigator.credentials.get({
    mediation,
    publicKey: { ...options, challenge: fromB64(options.challenge) },
  });
  const result = await post("/api/passkey/login", {
    id: credential.id,
    clientDataJSON: toB64(credential.response.clientDataJSON),
    authenticatorData: toB64(credential.response.authenticatorData),
    signature: toB64(credential.response.signature),
    userHandle: credential.response.userHandle ? toB64(credential.response.userHandle) : "",
  });
  say(out, result.ok ? `Signed in as ${result.name} with a passkey.` : result.error, !result.ok);
}

document.getElementById("login").addEventListener("click", () =>
  signIn("optional", "login-out").catch((err) => say("login-out", `Not signed in: ${err.message || err}`, true)),
);

(async () => {
  if (!window.PublicKeyCredential?.isConditionalMediationAvailable) return;
  if (!(await PublicKeyCredential.isConditionalMediationAvailable())) {
    say("cond-out", "This browser doesn't offer passkeys in the field's list.", true);
    return;
  }
  signIn("conditional", "cond-out").catch((err) => {
    if (err.name !== "AbortError") say("cond-out", `Not signed in: ${err.message || err}`, true);
  });
})();
