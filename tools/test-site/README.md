# Test site

A small website for trying the apps and the browser extension by hand, with every kind of form
they deal with:

- sign-in: one form, two steps, fields outside a form (sent by script), a form in a dialog;
- one-time codes: a code field, six boxes, the code on a page of its own, a sign-in that makes
  you set up two-step verification (a QR code, then a code to confirm), and a checker: scan a
  fresh QR code, type the codes the authenticator makes, see each one right, late or early;
- sign-up with password rules (`passwordrules`, `maxlength`, `pattern`) and a password change
  (also at `/.well-known/change-password`);
- passkeys: create, sign in, and passkeys offered in the username field (conditional UI);
- contact and address (with the CEP); identity documents (CPF, RG, título, SUS, driver's
  licence, identity card, passport); travel (known traveller and redress numbers) and
  vehicles (plate, RENAVAM, VIN); payment cards (expiry in one field and split, billing
  address, no hints), card fields in frames of another origin, bank accounts (IBAN and BIC,
  agência and conta, Pix key) and loyalty and frequent-flyer numbers;
- tricky pages: invisible fields beside the real ones, a form added later, shadow DOM, a frame,
  a field that becomes a password field, and a see-through layer over the page (clickjacking).

One port serves it three ways. A connection that starts with a TLS handshake gets HTTPS, any
other plain HTTP (the warnings for a site without HTTPS). Over HTTPS, a client asking for an
address (or no name) gets a certificate nobody trusts (the warning for an untrusted
certificate); one asking for a host name gets the site's certificate for its names, which the
person may install as trusted (`/trust.html`): then that name opens without a warning and
passkeys work, which browsers allow only on a trusted host name. That certificate is not an
authority (CA:FALSE): trusting it vouches for those names and nothing else.

Every account is a test account. Two are ready: `demo@example.com` / `test-password-1`, and
`totp-demo` / `test-password-2` with the setup key `JBSWY3DPEHPK3PXP`; a third,
`needs-2fa@example.com` / `test-password-3`, makes you set up two-step verification at its first
sign-in. Passwords are kept
hashed (PBKDF2-SHA-256) in a JSON file, at most 500 accounts; a passkey only makes a new
account (it never joins one that exists). The server logs request lines only, never bodies,
takes bodies of 1 MiB at most and holds at most 64 connections at once.

## On this computer

```sh
python3 tools/test-site/serve.py --listen 127.0.0.1:8080
```

Standard library only (Python 3.8+), plus the QR code generator kept in `vendor/` (MIT). With `--cert` and `--key` (a self-signed pair) the same
port also answers HTTPS; `--alias name1,name2` lists the names the site is reached by, so the
card frames can come from another origin.

## In a container

```sh
docker build -t test-site tools/test-site
docker run -p 8080:8080 -v test-site:/data -e TEST_SITE_NAMES=192.168.1.10,server.local test-site
```

`start.sh` makes both certificates at the first start (the untrusted one for every name and
address in `TEST_SITE_NAMES`, the trustable one for its host names, again when the list changes
and before the second one's 398 days end) and keeps them with the accounts in `/data`. The
container runs as uid 1000. Keep it on a private network: it is a test site, not a hardened
server.
