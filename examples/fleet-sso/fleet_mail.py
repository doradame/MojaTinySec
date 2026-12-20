# SPDX-License-Identifier: MIT
"""Shared Fleet email layout and SMTP delivery. No trackers or external images."""
import re
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from html import escape
from pathlib import Path


def mailbox(address):
    if (not isinstance(address, str) or len(address) > 254 or ".." in address
            or not re.fullmatch(r"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", address)):
        raise ValueError("Check mailbox")
    return address


def message(sender, recipient, lang, *, category, title, lead, rows, action, url, note):
    """Render a trusted HTTPS action with escaped display content and a plain-text alternative."""
    if lang not in ("it", "en") or not url.startswith("https://"):
        raise ValueError
    mail = EmailMessage()
    mail["From"] = "Fleet Guard <" + mailbox(sender) + ">"
    mail["To"] = mailbox(recipient)
    mail["Date"] = formatdate(localtime=False)
    mail["Message-ID"] = make_msgid(domain=sender.split("@")[1])
    mail["Subject"] = f"{title} · Fleet Guard"
    mail.set_content("\n\n".join(["MojaTinySec   /   Fleet Guard", title, lead,
                                 "\n".join(k+" · "+v for k, v in rows), action, url, note]))
    fallback = "Se il pulsante non funziona, copia il link completo." if lang == "it" else "If the button doesn’t work, copy the full link."
    details = "".join(f'<tr><td style="padding:9px 14px;color:#516962;font-size:14px">{escape(k)}</td>'
                      f'<td align="right" style="padding:9px 14px;color:#123831;font-size:14px;overflow-wrap:anywhere;word-break:break-word"><b>{escape(v)}</b></td></tr>'
                      for k, v in rows)
    href = escape(url)
    mail.add_alternative(f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0;background:#edf3f1;font-family:Arial,Helvetica,sans-serif;color:#102f29">
<div style="display:none;max-height:0;overflow:hidden">{escape(lead)}</div>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center" style="padding:24px 10px">
<table role="presentation" width="560" cellspacing="0" cellpadding="0" style="width:100%;max-width:560px;table-layout:fixed;background:#fff;border-radius:20px">
<tr><td bgcolor="#0e2623" style="padding:28px 26px;border-radius:20px 20px 0 0;border-bottom:4px solid #73e5bc">
<b style="color:#90f3cc;font-size:19px">MojaTinySec</b><span style="color:#70958b">　/　</span><b style="color:#fff;font-size:19px">Fleet Guard</b></td></tr>
<tr><td style="padding:32px 26px 8px"><b style="letter-spacing:2px;color:#097056;font-size:12px">{escape(category)}</b>
<h1 style="font-size:29px;letter-spacing:-1px;margin:12px 0">{escape(title)}</h1>
<p style="color:#365650;font-size:16px;line-height:1.55">{escape(lead)}</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#eef7f3" style="border-radius:12px;padding:8px 0">{details}</table>
<p style="margin:26px 0"><a href="{href}" style="display:inline-block;background:#09634f;color:#fff;text-decoration:none;padding:15px 24px;border-radius:10px;font-size:16px;font-weight:bold">{escape(action)}　→</a></p>
<p style="font-size:14px;line-height:1.55;color:#425d57">{escape(note)}</p></td></tr>
<tr><td style="border-top:1px solid #dae8e3;color:#526962;font-size:12px;line-height:1.6;padding:20px 26px 26px">
{fallback}<br><a style="color:#126b59;word-break:break-all" href="{href}">{href}</a></td></tr></table>
</td></tr></table></body></html>""", subtype="html")
    return mail


def invitation(sender, recipient, user, lang, fleet, url, expires):
    def t(en, it):
        return it if lang == "it" else en

    stamp = datetime.fromtimestamp(expires, timezone.utc).strftime("%d %b %Y · %H:%M UTC" if lang == "en" else "%d/%m/%Y · %H:%M UTC")
    return message(sender, recipient, lang, category=t("PERSONAL INVITATION", "INVITO PERSONALE"),
                   title=t("Activate your account", "Attiva il tuo account"),
                   lead=t("You’re invited to Fleet Guard. Choose a password, then sign in and set up two-factor authentication.",
                          "Hai ricevuto un invito a Fleet Guard. Scegli una password, poi accedi e configura il secondo fattore."),
                   rows=[("Console", fleet.removeprefix("https://")), (t("Username", "Utente"), user),
                         (t("Expires", "Scadenza"), stamp)],
                   action=t("Choose password", "Scegli la password"), url=url,
                   note=t("This link works once. Keep it private. If you weren’t expecting this invitation, ignore it.",
                          "Il link vale una sola volta. Non inoltrarlo. Se non aspettavi questo invito, ignora il messaggio."))


def deliver(mail, keyfile=Path("/run/resend-key")):
    with smtplib.SMTP_SSL("smtp.resend.com", 465, context=ssl.create_default_context(), timeout=12) as smtp:
        smtp.login("resend", keyfile.read_text().strip())
        smtp.send_message(mail)
