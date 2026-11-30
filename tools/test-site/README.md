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

Every account is a test account. Two are ready: `demo@example.com` / `test-password-1`, and
`totp-demo` / `test-password-2` with the setup key `JBSWY3DPEHPK3PXP`. Passwords are kept
hashed (PBKDF2-SHA-256) in a JSON file; the server logs request lines only, never bodies.

## On this computer

```sh
python3 tools/test-site/serve.py --http 127.0.0.1:8090
```

Standard library only (Python 3.8+). `--https host:port,cert.pem,key.pem` adds HTTPS.

## On a server, inside Tailscale

`sudo sh install.sh` (run from this folder, on the server) installs it as the systemd service
`vault-test-site`, listening only on the machine's Tailscale addresses:

| Address | What it tests |
|---|---|
| `http://<machine>.<tailnet>.ts.net:8090` | A site without HTTPS |
| `https://<machine>.<tailnet>.ts.net:8091` | HTTPS with a self-signed certificate (the untrusted-certificate warning) |
| `https://<machine>.<tailnet>.ts.net:8092` | HTTPS with a real certificate (`tailscale cert`): the normal case, passkeys |
| `https://<machine>.<tailnet>.ts.net:8093` | The same under another origin: the payment frames |

The real certificate is renewed weekly by `vault-test-site-cert.timer`. The service runs as its
own system user with systemd's sandboxing (`ProtectSystem=strict`, no capabilities). To update,
copy the folder again and rerun `install.sh`.
