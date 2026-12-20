# SPDX-License-Identifier: MIT
"""Optional isolated Fleet account service. Two independent Unix listeners."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import runpy
import secrets
import socketserver
import sqlite3
import sys
import threading
import time
from collections import OrderedDict
from contextlib import closing, contextmanager
from html import escape
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qsl

import fleet_mail

add_user = runpy.run_path(str(Path(__file__).with_name("add-user.py")))["add_user"]
TTL = 86400


def audit(event, **fields):
    print(json.dumps({"event": "fleet_invitation_" + event, "timestamp": int(time.time()), **fields}), flush=True)


def origin(url):
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", url):
        raise ValueError("Check Fleet HTTPS origins")
    return url.lower().removesuffix(":443")


def digest(code):
    return hashlib.sha256(code.encode("ascii")).hexdigest()


class Invitations:
    def __init__(self, path, users, sender, fleet, login):
        self.path, self.users = path, users
        self.sender = fleet_mail.mailbox(sender)
        self.fleet, self.login = origin(fleet), origin(login)
        self.ready = threading.Event()
        self.attempts = OrderedDict()
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS invites (
                username TEXT PRIMARY KEY COLLATE NOCASE, mailbox TEXT NOT NULL, lang TEXT NOT NULL,
                version TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL,
                expires INTEGER NOT NULL, digest TEXT UNIQUE)""")
            db.execute("CREATE TABLE IF NOT EXISTS sends (stamp INTEGER NOT NULL)")
            self.ready.set()

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE invites SET status='expired',digest=NULL WHERE expires<=? AND status IN ('queued','pending')",
                       (int(time.time()),))
            yield db

    def control(self, request):
        action = request["action"]
        with self.transaction() as db:
            if action == "list":
                return {r["username"]: dict(r) for r in db.execute(
                    "SELECT username,status,mailbox,expires,version,lang FROM invites")}
            user = request["user"]
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", user):
                raise ValueError
            row = db.execute("SELECT * FROM invites WHERE username=?", (user,)).fetchone()
            if row and row["username"] != user and action not in ("invalidate", "revoke"):
                raise ValueError
            if action == "invalidate":
                if not row or row["status"] not in ("queued", "pending"):
                    return {}
                action = "revoke"
            elif request["version"] != (row["version"] if row else ""):
                raise ValueError
            if action == "revoke":
                if not row or row["status"] in ("accepted", "revoked"):
                    raise ValueError
                db.execute("UPDATE invites SET status='revoked',digest=NULL,mailbox='',version=? WHERE username=?",
                           (secrets.token_hex(12), user))
            elif action == "send":
                email = fleet_mail.mailbox(request["mailbox"])
                lang = request["lang"]
                now = int(time.time())
                if (lang not in ("it", "en") or row and (row["status"] == "accepted" or row["created"] > now-60)
                        or row and row["mailbox"] and row["mailbox"] != email):
                    raise ValueError
                db.execute("DELETE FROM sends WHERE stamp<=?", (now-3600,))
                if db.execute("SELECT count(*) FROM sends").fetchone()[0] >= 30:
                    raise ValueError
                if db.execute("""SELECT 1 FROM invites WHERE mailbox=? COLLATE NOCASE
                               AND status IN ('queued','pending') AND username!=?""", (email, user)).fetchone():
                    raise ValueError
                add_user(self.users, user, email, None, validate_only=True)
                db.execute("INSERT INTO sends VALUES (?)", (now,))
                db.execute("INSERT OR REPLACE INTO invites VALUES (?,?,?,?,'queued',?,?,NULL)",
                           (user, email, lang, secrets.token_hex(12), now, now+TTL))
                self.ready.set()
            else:
                raise ValueError
        audit(action, username=user)
        return {}

    def send_one(self):
        with self.transaction() as db:
            row = db.execute("SELECT * FROM invites WHERE status='queued' ORDER BY created LIMIT 1").fetchone()
            if not row:
                return False
        # The capability lives only in this process and the message. SMTP runs outside the lock.
        code = secrets.token_urlsafe(32)
        url = f'{self.login}/fleet-activate/{row["lang"]}#{code}'
        try:
            fleet_mail.deliver(fleet_mail.invitation(self.sender, row["mailbox"], row["username"],
                                                     row["lang"], self.fleet, url, row["expires"]))
            state, token = "pending", digest(code)
        except Exception:
            state, token = "failed", None
        with self.transaction() as db:
            changed = db.execute("""UPDATE invites SET status=?,digest=? WHERE version=? AND status='queued'""",
                                 (state, token, row["version"])).rowcount
        if changed:
            audit(state, username=row["username"])
        return True

    def mail_loop(self):
        while True:
            self.ready.wait(300)
            self.ready.clear()
            try:
                while self.send_one():
                    pass
            except Exception:
                audit("queue_error")

    def admit(self, address):
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        prefix = (ip.version, int(ip) if ip.version == 4 else int(ip) >> 80)
        now = time.monotonic()
        # The public Unix listener dispatches one request at a time.
        credit, stamp = self.attempts.pop(prefix, (12, now))
        credit = min(12, credit + (now - stamp) / 5)
        self.attempts[prefix] = (credit - 1 if credit >= 1 else credit, now)
        if len(self.attempts) > 2048:
            self.attempts.popitem(last=False)
        return credit >= 1

    def activate(self, code, password, lang):
        if not re.fullmatch("[a-zA-Z0-9_-]{43}", code) or not 15 <= len(password) <= 1024:
            raise ValueError
        with closing(sqlite3.connect(self.path, timeout=1)) as db:
            if not db.execute("SELECT 1 FROM invites WHERE digest=? AND lang=? AND status='pending' AND expires>?",
                              (digest(code), lang, int(time.time()))).fetchone():
                raise ValueError
        with self.transaction() as db:
            row = db.execute("SELECT * FROM invites WHERE digest=? AND lang=? AND status='pending'",
                             (digest(code), lang)).fetchone()
            if not row or row["expires"] <= int(time.time()):
                raise ValueError
            # Only a valid, unexpired link can reach Argon2. Serialize with revocation.
            add_user(self.users, row["username"], row["mailbox"], password)
            db.execute("UPDATE invites SET status='accepted',digest=NULL,mailbox='' WHERE username=?", (row["username"],))
        audit("accepted", username=row["username"])
        return row["username"]


SCRIPT = """const token = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
if (/^[a-zA-Z0-9_-]{43}$/.test(token)) {
  const form=document.querySelector('form');
  form.hidden=false;
  document.querySelector('#invalid').hidden=true;
  const p=form.elements.password, q=form.elements.confirm;
  function verify(){
    q.setCustomValidity(q.value===p.value ? '' : form.dataset.mismatch);
    p.setCustomValidity([...p.value].length>=15 ? '' : p.title);
  }
  p.oninput=q.oninput=verify;
  form.onsubmit=()=>{form.elements.code.value=token};
}"""
HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()


def activation_page(lang, fleet, result=None):
    def t(en, it):
        return it if lang == "it" else en

    invalid = t("Open the full link from the latest invitation or request a new one.",
                "Apri il link completo dell’ultimo invito o chiedine uno nuovo.")
    if result:
        title = t("Your login is ready", "Accesso creato")
        content = f"""<p>{t("Sign in as", "Accedi come")} <strong>{escape(result)}</strong>.
        {t("Complete two-factor enrollment on an allowed network. Allow a moment for the login to become available.",
           "Completa la registrazione del secondo fattore da una rete ammessa. Potrebbe servire qualche secondo.")}</p>
        <a href="{fleet}/?lang={lang}">{t("Open Fleet Guard", "Apri Fleet Guard")} →</a>"""
    elif result is False:
        title = t("Activation unsuccessful", "Attivazione non riuscita")
        content = f"<p>{invalid}</p>"
    else:
        title = t("Choose a password", "Scegli una password")
        size = t("At least 15 characters", "Almeno 15 caratteri")
        content = f"""<p id="invalid">{invalid}</p><noscript>JavaScript {t("required", "necessario")}</noscript>
        <form hidden method="post" action="/fleet-activate/{lang}" data-mismatch="{t("Passwords differ", "Password diverse")}">
        <p>{t("Create your login for", "Crea il tuo accesso per")} <strong>{escape(fleet[8:])}</strong>.
        {t("Then sign in to set up your second factor.", "Poi accedi per configurare il secondo fattore.")}</p>
        <input type="hidden" name="code"><label>Password · {size}
        <input type="password" required name="password" title="{size}" minlength="15" maxlength="1024" autocomplete="new-password"></label>
        <label>{t("Confirm password", "Conferma password")}
        <input type="password" name="confirm" required maxlength="1024" autocomplete="new-password"></label>
        <button>{t("Activate account", "Attiva account")} →</button></form><script>{SCRIPT}</script>"""
    return f"""<!doctype html><html lang="{lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} · Fleet Guard</title><style>
body{{margin:0;background:#0d1b19;color:#effbf7;font:16px/1.5 system-ui;display:grid;min-height:100svh;place-items:center}}
main{{background:#132824;border:1px solid #33564e;border-radius:22px;margin:12px;padding:clamp(20px,5vw,40px);max-width:400px;overflow-wrap:anywhere}}
h1{{line-height:1.15;letter-spacing:-.04em}}b{{color:#8cf0ca}}p,label{{color:#bed3cb}}strong{{color:white}}
input{{box-sizing:border-box;width:100%;margin:7px 0 18px;font:inherit;padding:12px;color:white;background:#091613;border:1px solid #477064;border-radius:9px}}
a,button{{display:inline-block;background:#8cf0ca;border:0;border-radius:10px;padding:12px 20px;font:inherit;font-weight:bold;color:#102722;text-decoration:none;cursor:pointer}}
</style><main><b>MojaTinySec</b>　/　Fleet Guard<h1>{title}</h1>{content}</main></html>"""


class Activation(BaseHTTPRequestHandler):
    server_version = "Fleet"
    sys_version = ""

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self.respond(False)

    do_HEAD = do_GET

    def do_POST(self):
        self.respond(True)

    def respond(self, submit):
        match = re.fullmatch("/fleet-activate/(it|en)", self.path)
        if not match:
            self.send_error(404)
            return
        lang = match[1]
        service = self.server.service
        result = None
        if submit:
            result = False
            try:
                peers = self.headers.get_all("X-MojaTinySec-Edge-Peer", ["127.0.0.1"])
                if len(peers) != 1 or not service.admit(peers[0]):
                    self.send_error(429)
                    return
                lengths = self.headers.get_all("Content-Length", [])
                if (self.headers.get_all("Origin") != [service.login] or self.headers.get_all("Transfer-Encoding")
                        or self.headers.get_all("Sec-Fetch-Site", ["same-origin"]) != ["same-origin"]
                        or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]
                        or len(lengths) != 1 or not 1 <= int(lengths[0]) <= 16384):
                    raise ValueError
                raw = self.rfile.read(int(lengths[0]))
                fields = dict(parse_qsl(raw.decode("ascii"), strict_parsing=True, errors="strict", max_num_fields=3))
                if len(raw) != int(lengths[0]) or fields["password"] != fields["confirm"]:
                    raise ValueError
                result = service.activate(fields["code"], fields["password"], lang)
            except (KeyError, ValueError):
                pass
            except Exception:
                audit("activation_error")
        content = activation_page(lang, service.fleet, result).encode()
        self.send_response(400 if result is False else 200)
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                         f"style-src 'unsafe-inline'; form-action 'self'; script-src 'sha256-{HASH}'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)


class Control(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            request = json.loads(self.rfile.readline(2048))
            response = self.server.service.control(request)
        except Exception:
            response = {"error": True}
        self.wfile.write(json.dumps(response).encode())


class Listener(socketserver.UnixStreamServer):
    def __init__(self, path, handler, service):
        self.service = service
        Path(path).unlink(missing_ok=True)
        super().__init__(str(path), handler)
        os.chmod(path, 0o660)

    def get_request(self):
        connection, addr = super().get_request()
        connection.settimeout(4)
        return connection, addr

    def handle_error(self, request, client_address):
        # Never log a request body, an activation URL or an SMTP exception.
        audit("connection_error")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        if os.geteuid() != 10003 or not sys.flags.isolated:
            raise SystemExit("expected isolated interpreter and invitation service user")
        print("invitation worker ready")
        raise SystemExit(0)
    os.umask(0o077)
    service = Invitations("/state/invites.sqlite3", Path("/accounts/users.yml"), os.environ["FLEET_MAIL_FROM"],
                          os.environ["FLEET_PUBLIC_URL"], os.environ["FLEET_LOGIN_URL"])
    with Listener("/control/invite.sock", Control, service) as admin, Listener("/public/activate.sock", Activation, service) as portal:
        threading.Thread(target=service.mail_loop, daemon=True).start()
        threading.Thread(target=admin.serve_forever, daemon=True).start()
        portal.serve_forever()
