#!/usr/bin/env python3
"""A website for trying the apps and the browser extension by hand: sign-in, sign-up, password
change, one-time codes, identity and address, payment cards, passkeys and tricky pages.

Standard library only. Every account is a test account, kept in a JSON file with its password
hashed (PBKDF2-SHA-256); nothing real belongs here. See README.md.

    python3 serve.py --listen 127.0.0.1:8080                    # plain HTTP, this computer
    python3 serve.py --listen 0.0.0.0:8080 --cert self.crt --key self.key   # HTTP and HTTPS
"""

import argparse
import base64
import contextlib
import hashlib
import hmac
import html
import json
import os
import secrets
import ssl
import struct
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import sys

HERE = Path(__file__).resolve().parent
SITE = HERE / "site"
# Project Nayuki's QR Code generator (MIT), kept as published in vendor/.
sys.path.insert(0, str(HERE / "vendor"))
import qrcodegen  # noqa: E402

# A one-time code secret everyone knows (RFC 4648 test value), for the preset account.
DEMO_TOTP = "JBSWY3DPEHPK3PXP"
PRESET = [
    # name, password, one-time code secret, asks for two-step set-up at sign-in
    ("demo@example.com", "test-password-1", "", False),
    ("totp-demo", "test-password-2", DEMO_TOTP, False),
    ("needs-2fa@example.com", "test-password-3", "", True),
]

TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def totp_at(secret: str, step: int, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def totp_match(secret: str, code: str):
    """Which time step the code belongs to (-1 the last one, 0 now, 1 the next), or None."""
    code = "".join(ch for ch in code if ch.isdigit())
    step = int(time.time()) // 30
    for d in (0, -1, 1):
        if hmac.compare_digest(totp_at(secret, step + d), code):
            return d
    return None


def totp_ok(secret: str, code: str) -> bool:
    return totp_match(secret, code) is not None


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def otpauth(name: str, secret: str) -> str:
    label = urllib.parse.quote(f"Test site:{name}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=Test%20site"


def qr_svg(text: str) -> str:
    """The QR code of `text` as an inline SVG, dark modules on white with a quiet zone."""
    qr = qrcodegen.QrCode.encode_text(text, qrcodegen.QrCode.Ecc.MEDIUM)
    size, border = qr.get_size(), 4
    cells = " ".join(f"M{x + border},{y + border}h1v1h-1z"
                     for y in range(size) for x in range(size) if qr.get_module(x, y))
    whole = size + 2 * border
    return (f'<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {whole} {whole}" '
            f'shape-rendering="crispEdges" role="img" aria-label="QR code">'
            f'<rect width="100%" height="100%" fill="#fff"/><path d="{cells}" fill="#000"/></svg>')


def grouped(secret: str) -> str:
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


class Pending:
    """Short-lived values handed to a page under a random token (a set-up under way, a code
    check), at most MAX at a time."""

    MAX = 1000

    def __init__(self, seconds: int):
        self.seconds = seconds
        self.lock = threading.Lock()
        self.items = {}

    def new(self, value) -> str:
        token = secrets.token_urlsafe(16)
        with self.lock:
            now = time.time()
            self.items = {k: v for k, v in self.items.items() if v[1] > now}
            if len(self.items) >= self.MAX:
                raise ValueError("too many set-ups under way; try again in a few minutes")
            self.items[token] = (value, now + self.seconds)
        return token

    def get(self, token: str, take: bool = False):
        with self.lock:
            item = self.items.pop(token, None) if take else self.items.get(token)
        if not item or item[1] < time.time():
            return None
        return item[0]


class Store:
    """Test accounts in a JSON file: name -> salt, hash, one-time code secret, passkeys."""

    def __init__(self, path: Path):
        self.path = path
        # Every change and its save happen under this lock (requests run on their own threads).
        self.lock = threading.RLock()
        self.accounts = {}
        if path.exists():
            try:
                self.accounts = json.loads(path.read_text("utf-8"))
                if not isinstance(self.accounts, dict):
                    raise ValueError("not an object")
            except (ValueError, UnicodeDecodeError) as err:
                # A broken file is kept aside, and the site starts with the ready-made accounts.
                aside = path.with_name(f"{path.name}.broken-{int(time.time())}")
                os.replace(path, aside)
                print(f"accounts file unreadable ({err}); moved to {aside.name}", flush=True)
                self.accounts = {}
        with self.lock:
            for name, password, totp, ask in PRESET:
                if name not in self.accounts:
                    self.set_password(name, password, save=False)
                    self.accounts[name]["totp"] = totp
                    self.accounts[name]["require_2fa"] = ask
            self.save()

    def save(self):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            text = json.dumps(self.accounts, indent=1)
            handle, tmp = tempfile.mkstemp(prefix=".accounts-", dir=self.path.parent)
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as out:
                    out.write(text)
                os.replace(tmp, self.path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                raise

    @staticmethod
    def digest(password: str, salt: bytes) -> str:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()

    # A test site on a shared network: a bound on what strangers can add.
    MAX_ACCOUNTS = 500

    def room_for(self, name: str):
        if name not in self.accounts and len(self.accounts) >= self.MAX_ACCOUNTS:
            raise ValueError(f"this test site holds at most {self.MAX_ACCOUNTS} accounts")

    def set_password(self, name: str, password: str, save=True):
        salt = secrets.token_bytes(16)
        digest = self.digest(password, salt)
        with self.lock:
            self.room_for(name)
            account = self.accounts.setdefault(name, {"totp": "", "passkeys": {}})
            account["salt"] = salt.hex()
            account["hash"] = digest
            if save:
                self.save()

    def add_passkey_account(self, name: str, user_id: str, credential_id: str):
        """A new account that signs in with a passkey only; an existing name is refused, so
        no one takes over a password account by adding a passkey to it."""
        with self.lock:
            if name in self.accounts:
                raise ValueError(f"{name} already has an account")
            self.room_for(name)
            self.accounts[name] = {"totp": "", "salt": "", "hash": "", "user_id": user_id,
                                   "passkeys": {credential_id: {"created": int(time.time())}}}
            self.save()

    def set_totp(self, name: str, secret: str):
        with self.lock:
            self.accounts[name]["totp"] = secret
            self.save()

    def set_require_2fa(self, name: str, ask: bool):
        with self.lock:
            self.accounts[name]["require_2fa"] = ask
            self.save()

    def check(self, name: str, password: str) -> bool:
        with self.lock:
            account = self.accounts.get(name)
            if not account or not account.get("hash"):
                return False
            salt, expected = account["salt"], account["hash"]
        return hmac.compare_digest(self.digest(password, bytes.fromhex(salt)), expected)


class Challenges:
    """WebAuthn challenges, each good once for five minutes, at most MAX at a time."""

    MAX = 1000

    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}

    def new(self, purpose: str, name: str = "") -> str:
        challenge = b64url(secrets.token_bytes(32))
        with self.lock:
            now = time.time()
            self.items = {k: v for k, v in self.items.items() if v[2] > now}
            if len(self.items) >= self.MAX:
                raise ValueError("too many sign-ins under way; try again in a few minutes")
            self.items[challenge] = (purpose, name, now + 300)
        return challenge

    def take(self, challenge: str, purpose: str):
        with self.lock:
            item = self.items.pop(challenge, None)
        if not item or item[0] != purpose or item[2] < time.time():
            return None
        return item


def page(title: str, body: str, kind: str = "") -> bytes:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} · Test site</title>
<link rel="stylesheet" href="/style.css"></head>
<body><main class="narrow">
<p class="crumbs"><a href="/">Test site</a></p>
<div class="result {kind}"><h1>{html.escape(title)}</h1>{body}</div>
</main><script src="/scheme.js"></script></body></html>""".encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "TestSite/1"
    store: Store
    challenges: Challenges
    aliases: list = []
    trusted_names: list = []
    trusted_cert: bytes = b""
    pending_codes: dict = {}
    codes_lock = threading.Lock()
    # Two-step set-ups under way (name, secret) and code checks (secret), ten minutes each.
    setups = Pending(600)
    checks = Pending(600)

    def log_message(self, format, *args):
        # The request line only; never bodies (they hold the test passwords). What a client
        # sent is printed with its control characters escaped, so it can't write to a terminal.
        line = f"{self.command} {self.path.split('?')[0]}"
        line = "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in line[:300])
        print(f"{self.address_string()} {line}", flush=True)

    # ---- helpers ----
    def send(self, status, body: bytes, content_type="text/html; charset=utf-8", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, value, status=HTTPStatus.OK):
        self.send(status, json.dumps(value).encode(), "application/json")

    MAX_BODY = 1 << 20

    def form(self) -> dict:
        text = (self.headers.get("Content-Length") or "").strip()
        if not text.isdigit():
            raise ValueError("a request body needs its Content-Length")
        length = int(text)
        if length > self.MAX_BODY:
            raise ValueError("the request body is larger than 1 MiB")
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if self.headers.get("Content-Type", "").startswith("application/json"):
            return json.loads(raw or "{}")
        return {k: v[-1] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def origin(self) -> str:
        host = self.headers.get("Host", "")
        scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        return f"{scheme}://{host}"

    # ---- GET ----
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/.well-known/change-password":
            self.send(HTTPStatus.FOUND, b"", extra={"Location": "/change-password.html"})
            return
        if path == "/api/accounts":
            self.json(sorted(self.store.accounts))
            return
        if path == "/api/info":
            self.json({"aliases": self.aliases, "trusted_names": self.trusted_names,
                       "trusted_certificate": bool(self.trusted_cert)})
            return
        if path == "/trust/certificate.crt":
            if not self.trusted_cert:
                self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>This site has no certificate to trust.</p>", "bad"))
                return
            name = (self.trusted_names or ["test-site"])[0]
            self.send(HTTPStatus.OK, self.trusted_cert, "application/x-x509-ca-cert",
                      {"Content-Disposition": f'attachment; filename="{name}.crt"'})
            return
        if path == "/2fa-check":
            self.code_check_page(self.checks.new(new_secret()))
            return
        if path == "/":
            path = "/index.html"
        file = (SITE / path.lstrip("/")).resolve()
        if SITE not in file.parents or not file.is_file():
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No such page.</p>", "bad"))
            return
        self.send(HTTPStatus.OK, file.read_bytes(), TYPES.get(file.suffix, "application/octet-stream"))

    # ---- POST ----
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        routes = {
            "/login": self.login,
            "/login/username": self.login_username,
            "/login/code": self.login_code,
            "/signup": self.signup,
            "/change-password": self.change_password,
            "/identity": self.identity,
            "/details": self.identity,
            "/card": self.card,
            "/2fa/enable": self.enable_2fa,
            "/2fa/disable": self.disable_2fa,
            "/2fa-check": self.code_check,
            "/api/login": self.api_login,
            "/api/passkey/register-options": self.passkey_register_options,
            "/api/passkey/register": self.passkey_register,
            "/api/passkey/login-options": self.passkey_login_options,
            "/api/passkey/login": self.passkey_login,
        }
        route = routes.get(path)
        if not route:
            self.send(HTTPStatus.NOT_FOUND, page("Not found", "<p>No such form.</p>", "bad"))
            return
        try:
            route(self.form())
        except (ValueError, KeyError, json.JSONDecodeError) as err:
            self.send(HTTPStatus.BAD_REQUEST, page("Bad request", f"<p>{html.escape(str(err))}</p>", "bad"))

    def login(self, f):
        name = (f.get("username") or f.get("email") or f.get("login") or "").strip()
        password = f.get("password") or f.get("pass") or f.get("pwd") or ""
        if not self.store.check(name, password):
            self.send(HTTPStatus.UNAUTHORIZED, page("Wrong username or password",
                f"<p>No account <b>{html.escape(name)}</b> with that password.</p>"
                '<p><a href="/login.html">Try again</a> · <a href="/signup.html">Create an account</a></p>', "bad"))
            return
        secret = self.store.accounts[name].get("totp")
        if not secret and self.store.accounts[name].get("require_2fa"):
            # This account asks for two-step verification before it lets anyone in.
            self.setup_page(name, new_secret(), "This account needs two-step verification",
                            "Your password is right. Before you go on, add two-step verification:")
            return
        code = f.get("code") or f.get("otp") or ""
        if secret and code:
            if not totp_ok(secret, code):
                self.send(HTTPStatus.UNAUTHORIZED, page("Wrong code",
                    '<p>That code is not the current one (±30 s).</p><p><a href="javascript:history.back()">Back</a></p>', "bad"))
                return
            self.signed_in(name, "with the password and the one-time code")
            return
        if secret:
            token = secrets.token_urlsafe(16)
            now = time.time()
            with Handler.codes_lock:
                Handler.pending_codes = {k: v for k, v in Handler.pending_codes.items() if v[1] > now}
                if len(Handler.pending_codes) >= 1000:
                    raise ValueError("too many sign-ins under way; try again in a few minutes")
                Handler.pending_codes[token] = (name, now + 300)
            body = f"""<p>Password right. Now the one-time code for <b>{html.escape(name)}</b>.</p>
<form method="post" action="/login/code" class="card">
<input type="hidden" name="token" value="{token}">
<label>One-time code<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" autofocus></label>
<button>Verify</button></form>"""
            self.send(HTTPStatus.OK, page("Two-step verification", body))
            return
        self.signed_in(name)

    def login_username(self, f):
        name = (f.get("username") or "").strip()
        body = f"""<p>Signing in as <b>{html.escape(name)}</b> (<a href="/login-two-step.html">not you?</a>)</p>
<form method="post" action="/login" class="card">
<input type="text" name="username" value="{html.escape(name)}" autocomplete="username" readonly hidden>
<label>Password<input type="password" name="password" autocomplete="current-password" autofocus></label>
<button>Sign in</button></form>"""
        self.send(HTTPStatus.OK, page("Step 2: password", body))

    def login_code(self, f):
        with Handler.codes_lock:
            name, until = Handler.pending_codes.pop(f.get("token", ""), ("", 0))
        if not name or until < time.time():
            self.send(HTTPStatus.UNAUTHORIZED, page("Expired", '<p><a href="/login.html">Sign in again</a></p>', "bad"))
            return
        if not totp_ok(self.store.accounts[name]["totp"], f.get("code", "")):
            self.send(HTTPStatus.UNAUTHORIZED, page("Wrong code",
                '<p>That code is not the current one (±30 s). <a href="/login.html">Sign in again</a></p>', "bad"))
            return
        self.signed_in(name, "with the password and the one-time code")

    def signed_in(self, name, how="with the password"):
        self.send(HTTPStatus.OK, page("Signed in",
            f"<p>Signed in as <b>{html.escape(name)}</b> {how}.</p>"
            '<p><a href="/change-password.html">Change the password</a> · <a href="/">Back</a></p>', "good"))

    def api_login(self, f):
        # The same check for pages that sign in with fetch() and no form submit.
        name = (f.get("username") or "").strip()
        ok = self.store.check(name, f.get("password") or "")
        self.json({"ok": ok, "name": name if ok else ""}, HTTPStatus.OK if ok else HTTPStatus.UNAUTHORIZED)

    def signup(self, f):
        name = (f.get("username") or f.get("email") or "").strip()
        password = f.get("new-password") or f.get("password") or ""
        confirm = f.get("confirm-password", password)
        if not name or len(name) > 128 or len(password) < 8:
            raise ValueError("a username and a password of 8 characters or more are needed")
        if password != confirm:
            raise ValueError("the two passwords differ")
        if name in self.store.accounts:
            raise ValueError(f"{name} already has an account")
        self.store.set_password(name, password)
        if f.get("require_2fa") == "on":
            self.store.set_require_2fa(name, True)
        if f.get("totp") == "on":
            self.setup_page(name, new_secret(), "Account created: now two-step verification",
                            f"Account <b>{html.escape(name)}</b> created. Add two-step verification:")
            return
        self.send(HTTPStatus.OK, page("Account created", f"<p>Account <b>{html.escape(name)}</b> created.</p>"
            '<p><a href="/login.html">Sign in</a></p>', "good"))

    # ---- two-step verification: set-up, checking a code, turning it off ----
    def setup_page(self, name: str, secret: str, title: str, lead: str, wrong: bool = False):
        token = self.setups.new((name, secret))
        link = otpauth(name, secret)
        warning = '<p class="warn">That code was not right. Try the current one.</p>' if wrong else ""
        body = f"""<p>{lead}</p>
<ol class="steps">
<li>Scan this QR code with your authenticator, or copy the picture, or type the setup key.</li>
<li>Type the 6-digit code it shows.</li>
</ol>
<div class="qr-box">{qr_svg(link)}</div>
<p>Setup key: <span class="mono big">{grouped(secret)}</span></p>
<p class="mono small">{html.escape(link)}</p>
{warning}
<form method="post" action="/2fa/enable" class="card">
<input type="hidden" name="token" value="{token}">
<label>Code from the authenticator
<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" autofocus>
</label>
<button>Turn on two-step verification</button>
</form>"""
        self.send(HTTPStatus.OK, page(title, body))

    def enable_2fa(self, f):
        pending = self.setups.get(f.get("token", ""), take=True)
        if not pending:
            self.send(HTTPStatus.UNAUTHORIZED, page("Expired", '<p>The set-up took too long. <a href="/login.html">Sign in again</a></p>', "bad"))
            return
        name, secret = pending
        if not totp_ok(secret, f.get("code", "")):
            self.setup_page(name, secret, "Two-step verification", "Scan the code again or check the time on the device.", wrong=True)
            return
        self.store.set_totp(name, secret)
        self.signed_in(name, "and two-step verification is on: the next sign-in asks for a code")

    def disable_2fa(self, f):
        name = (f.get("username") or "").strip()
        if not self.store.check(name, f.get("password") or ""):
            self.send(HTTPStatus.UNAUTHORIZED, page("Wrong username or password", '<p><a href="/otp.html">Back</a></p>', "bad"))
            return
        self.store.set_totp(name, "")
        again = " It will ask for a new set-up at the next sign-in." if self.store.accounts[name].get("require_2fa") else ""
        self.send(HTTPStatus.OK, page("Two-step verification off",
            f"<p>Two-step verification is off for <b>{html.escape(name)}</b>.{again}</p>"
            '<p><a href="/login.html">Sign in</a></p>', "good"))

    def code_check_page(self, token: str, result: str = ""):
        secret = self.checks.get(token)
        if secret is None:
            token = self.checks.new(new_secret())
            secret = self.checks.get(token)
        link = otpauth("code-check", secret)
        body = f"""<p>A fresh setup key for checking an authenticator: scan it (or copy the picture,
or type the key), then type the codes it makes. Each one is checked against this site's own
clock; the key stays the same for ten minutes, so you can check several codes in a row.</p>
<div class="qr-box">{qr_svg(link)}</div>
<p>Setup key: <span class="mono big">{grouped(secret)}</span></p>
<p class="mono small">{html.escape(link)}</p>
{result}
<form method="post" action="/2fa-check" class="card">
<input type="hidden" name="token" value="{token}">
<label>Code from the authenticator
<input name="code" autocomplete="one-time-code" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" autofocus>
</label>
<button>Check the code</button>
<p class="note"><a href="/2fa-check">Another setup key</a></p>
</form>"""
        self.send(HTTPStatus.OK, page("Check an authenticator", body))

    def code_check(self, f):
        token = f.get("token", "")
        secret = self.checks.get(token)
        if secret is None:
            self.code_check_page("", '<p class="warn">That key expired: here is a new one.</p>')
            return
        code = "".join(ch for ch in f.get("code", "") if ch.isdigit())
        when = totp_match(secret, code)
        now = int(time.time())
        left = 30 - now % 30
        if when == 0:
            result = f'<p class="good-text">Right: <b>{code}</b> is the code of this moment ({left} s left in it).</p>'
        elif when == -1:
            result = f'<p class="warn">Right, but late: <b>{code}</b> was the code of the last 30 s.</p>'
        elif when == 1:
            result = f'<p class="warn">Right, but early: <b>{code}</b> is the next 30 s\'s code (the device\'s clock runs ahead).</p>'
        else:
            result = f'<p class="bad-text">Wrong: <b>{html.escape(code) or "nothing"}</b> is none of the last, current or next codes.</p>'
        self.code_check_page(token, result)

    def change_password(self, f):
        name = (f.get("username") or "").strip()
        if not self.store.check(name, f.get("current-password") or ""):
            self.send(HTTPStatus.UNAUTHORIZED, page("Wrong current password", '<p><a href="/change-password.html">Try again</a></p>', "bad"))
            return
        new = f.get("new-password") or ""
        if len(new) < 8 or new != f.get("confirm-password", new):
            raise ValueError("the new password needs 8 characters or more, typed the same twice")
        self.store.set_password(name, new)
        self.send(HTTPStatus.OK, page("Password changed", f"<p>The password of <b>{html.escape(name)}</b> changed.</p>", "good"))

    def identity(self, f):
        rows = "".join(f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in f.items() if v)
        self.send(HTTPStatus.OK, page("Details received", f"<p>What the form sent (kept nowhere):</p><table>{rows}</table>", "good"))

    def card(self, f):
        shown = {}
        for key, value in f.items():
            if not value:
                continue
            digits = "".join(ch for ch in value if ch.isdigit())
            if key in ("cardnumber", "cc-number", "number") and len(digits) > 4:
                value = "•••• " + digits[-4:]
            elif key in ("cvc", "cvv", "cc-csc", "security-code"):
                value = "•" * len(value)
            shown[key] = value
        rows = "".join(f"<tr><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in shown.items())
        self.send(HTTPStatus.OK, page("Payment received (test)", f"<p>No payment was made. What the form sent, masked:</p><table>{rows}</table>", "good"))

    # ---- passkeys (WebAuthn) ----
    def rp_id(self) -> str:
        return self.headers.get("Host", "localhost").rsplit(":", 1)[0]

    def passkey_register_options(self, f):
        name = (f.get("username") or "").strip()
        if not name:
            raise ValueError("a username is needed")
        if len(name) > 128:
            raise ValueError("a username of 128 characters at most")
        # A passkey makes a new account only: an existing one (with a password) is refused,
        # so no one takes it over, and no account's credential ids are handed out.
        if name in self.store.accounts:
            raise ValueError(f"{name} already has an account; a passkey makes a new one")
        self.store.room_for(name)
        user_id = b64url(secrets.token_bytes(16))
        self.json({
            "challenge": self.challenges.new("register", f"{user_id} {name}"),
            "rp": {"id": self.rp_id(), "name": "Test site"},
            "user": {"id": user_id, "name": name, "displayName": name},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "preferred"},
            "excludeCredentials": [],
            "timeout": 120000,
        })

    def client_data(self, f, kind):
        data = json.loads(unb64url(f["clientDataJSON"]))
        if data.get("type") != kind:
            raise ValueError("wrong ceremony type")
        if data.get("origin") != self.origin():
            raise ValueError(f"origin {data.get('origin')} is not {self.origin()}")
        return data

    def passkey_register(self, f):
        data = self.client_data(f, "webauthn.create")
        taken = self.challenges.take(data.get("challenge", ""), "register")
        if not taken:
            raise ValueError("unknown or expired challenge")
        user_id, name = taken[1].split(" ", 1)
        credential = str(f["id"])
        if not credential or len(credential) > 1400:
            raise ValueError("a credential id of 1400 characters at most")
        self.store.add_passkey_account(name, user_id, credential)
        self.json({"ok": True, "name": name})

    def passkey_login_options(self, f):
        self.json({"challenge": self.challenges.new("login"), "rpId": self.rp_id(),
                   "userVerification": "preferred", "timeout": 120000})

    def passkey_login(self, f):
        data = self.client_data(f, "webauthn.get")
        if not self.challenges.take(data.get("challenge", ""), "login"):
            raise ValueError("unknown or expired challenge")
        with self.store.lock:
            owners = [n for n, a in self.store.accounts.items() if f["id"] in a.get("passkeys", {})]
        if owners:
            # The signature isn't checked here (no P-256 in Python's standard library): this
            # site tests what the browser and the extension do, not WebAuthn itself.
            self.json({"ok": True, "name": owners[0]})
            return
        self.json({"ok": False, "error": "no account has this passkey"}, HTTPStatus.UNAUTHORIZED)


class Server(ThreadingHTTPServer):
    """One port for both HTTP and HTTPS: a connection whose first byte starts a TLS handshake
    (0x16) gets TLS with the self-signed certificate, any other is plain HTTP."""

    daemon_threads = True
    # At most this many connections at once; more are closed straight away.
    MAX_CONNECTIONS = 64

    def __init__(self, address, context=None):
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.context = context
        self.slots = threading.BoundedSemaphore(self.MAX_CONNECTIONS)
        super().__init__(address, Handler)

    def finish_request(self, request, client_address):
        # Set up on the connection's own thread: a slow or broken client holds up nothing else.
        if not self.slots.acquire(blocking=False):
            return
        try:
            request.settimeout(10)
            try:
                first = request.recv(1, socket.MSG_PEEK)
            except OSError:
                return
            if first == b"" and self.context:
                try:
                    request = self.context.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    return
            request.settimeout(30)
            try:
                self.RequestHandlerClass(request, client_address, self)
            finally:
                if isinstance(request, ssl.SSLSocket):
                    request.close()
        finally:
            self.slots.release()


def is_address(name: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", action="append", default=[], help="host:port; HTTP, and HTTPS on the same port when --cert and --key are given")
    parser.add_argument("--cert", help="the certificate (PEM) for HTTPS, self-signed")
    parser.add_argument("--key", help="its private key (PEM)")
    parser.add_argument("--alias", default="", help="the names this site is reached by, comma-separated (another origin for the card frames)")
    parser.add_argument("--trusted-cert", help="a certificate for the host names in --alias only (no addresses), which the person may install as trusted: answered to clients that ask for those names")
    parser.add_argument("--trusted-key", help="its private key (PEM)")
    parser.add_argument("--data", default=str(Path.home() / ".test-site" / "accounts.json"))
    args = parser.parse_args()
    if not args.listen:
        parser.error("nothing to listen on: give --listen host:port")

    Handler.store = Store(Path(args.data))
    Handler.challenges = Challenges()
    Handler.aliases = [a.strip() for a in args.alias.split(",") if a.strip()]
    context = None
    if args.cert and args.key:
        context = tls_context(args.cert, args.key)
        if args.trusted_cert and args.trusted_key:
            # A client asking for one of the host names (SNI) gets the certificate the person
            # can trust; one asking for an address, or none, gets the untrusted one.
            trusted = tls_context(args.trusted_cert, args.trusted_key)
            names = {a.lower() for a in Handler.aliases if not is_address(a)}
            Handler.trusted_names = sorted(names)
            Handler.trusted_cert = Path(args.trusted_cert).read_bytes()

            def choose(sock, server_name, _context):
                if server_name and server_name.lower() in names:
                    sock.context = trusted

            context.sni_callback = choose
    servers = []
    for spec in args.listen:
        host, port = spec.rsplit(":", 1)
        servers.append(Server((host.strip("[]"), int(port)), context))
        print(f"listening on {spec}: http{' and https' if context else ''}", flush=True)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
