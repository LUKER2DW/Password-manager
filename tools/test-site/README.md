# Test site

A small website for trying the apps and the browser extension by hand, with every kind of form
they deal with:

- sign-in: one form, two steps, fields outside a form (sent by script), a form in a dialog;
- one-time codes: a code field, six boxes, the code on a page of its own;
- sign-up with password rules (`passwordrules`, `maxlength`, `pattern`) and a password change
  (also at `/.well-known/change-password`);
- passkeys: create, sign in, and passkeys offered in the username field (conditional UI);
- identity and address (with the Brazilian documents and the CEP), payment cards (expiry in
  one field and split, billing address, no hints), card fields in frames of another origin;
- tricky pages: invisible fields beside the real ones, a form added later, shadow DOM, a frame,
  a field that becomes a password field, and a see-through layer over the page (clickjacking).

One port serves it two ways: plain HTTP (the warnings for a site without HTTPS) and HTTPS with
a self-signed certificate (the warning for an untrusted certificate). A connection that starts
with a TLS handshake gets HTTPS; any other gets HTTP.

Every account is a test account. Two are ready: `demo@example.com` / `test-password-1`, and
`totp-demo` / `test-password-2` with the setup key `JBSWY3DPEHPK3PXP`. Passwords are kept
hashed (PBKDF2-SHA-256) in a JSON file, at most 500 accounts; a passkey only makes a new
account (it never joins one that exists). The server logs request lines only, never bodies,
takes bodies of 1 MiB at most and holds at most 64 connections at once.

## On this computer

```sh
python3 tools/test-site/serve.py --listen 127.0.0.1:8080
```

Standard library only (Python 3.8+). With `--cert` and `--key` (a self-signed pair) the same
port also answers HTTPS; `--alias name1,name2` lists the names the site is reached by, so the
card frames can come from another origin.

## In a container

```sh
docker build -t test-site tools/test-site
docker run -p 8080:8080 -v test-site:/data -e TEST_SITE_NAMES=192.168.1.10,server.local test-site
```

`start.sh` makes the self-signed certificate at the first start (for every name in
`TEST_SITE_NAMES`, again when the list changes) and keeps it with the accounts in `/data`. The
container runs as uid 1000. Keep it on a private network: it is a test site, not a hardened
server.
