# SPDX-License-Identifier: MIT
"""Access-admin-only invitation controls. No activation capability or login secrets."""
import json
import re
import secrets
import socket

from mojatinysec_console import clock, esc, page
from mojatinysec_coordinator import ProfileError

STATUS = {
    "queued": ("Queued", "In coda"), "pending": ("Awaiting activation", "In attesa di attivazione"),
    "failed": ("Email not confirmed", "Invio non confermato"), "expired": ("Expired", "Scaduto"),
    "revoked": ("Revoked", "Revocato"), "accepted": ("Login created", "Accesso creato"),
}


def valid_user(user):
    return bool(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", user))


def eligible(manager, user):
    return (valid_user(user) and user.lower() not in ("system", "basic-reader")
            and user.lower() not in {n.lower() for n in manager.defaults})


def control(path, action, **data):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(2)
        channel.connect(path)
        channel.sendall(json.dumps({"action": action, **data}).encode() + b"\n")
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as stream:
            reply = json.loads(stream.read(256 * 1024))
        if not isinstance(reply, dict) or reply.get("error") is True:
            raise ValueError
        return reply


def status(row, lang):
    return STATUS[row["status"]][int(lang == "it")]


def section(manager, actor, user, record, base, names, invitations):
    from mojatinysec_access import address, hidden

    lang = base["lang"]

    def t(en, it):
        return it if lang == "it" else en

    if not user:
        return "<p>" + t("Save the profile and preferred language first. Then open the profile to email a personal invitation.",
                         "Salva il profilo e la lingua preferita. Poi apri il profilo per inviare un invito personale via email.") + "</p>"
    if not eligible(manager, user) and not (invitations or {}).get(user):
        return "<p>" + t("Use the existing SSO login. Invitations require a new, non-reserved username of up to 64 letters, digits, dots, underscores or dashes.",
                         "Usa il login SSO esistente. Per invitare scegli un nuovo nome non riservato di massimo 64 lettere, cifre, punti, trattini o underscore.") + "</p>"
    if invitations is None:
        return "<p>" + t("Invitation service unavailable. Check the private socket and service logs.",
                         "Servizio inviti non disponibile. Controlla il socket privato e i log del servizio.") + "</p>"
    row = invitations.get(user)
    state = row["status"] if row else ""
    title = status(row, lang) if row else t("Invite by email", "Invita via email")
    text = f'<div class="acl-start" id="invitation"><div class="bar"><strong>{title}</strong>'
    text += f'<a class="term" href="{esc(address(lang, user))}#invitation">{t("Refresh status", "Aggiorna stato")}</a></div>'
    if state == "accepted":
        return text + "<p>" + t("The password was set. Verify two-factor enrollment and network access separately.",
                                 "Password impostata. Verifica a parte il secondo fattore e le reti di accesso.") + "</p></div>"
    if state in ("queued", "pending"):
        text += f'<p>{esc(row["mailbox"])} · {t("Expires", "Scade")} {clock(row["expires"])} UTC</p>'
    if state == "pending":
        text += "<p>" + t("SMTP accepted the message. Delivery and activation are still unverified.",
                          "Il server SMTP ha accettato il messaggio. Consegna e attivazione restano da verificare.") + "</p>"
    if state == "failed":
        text += "<p>" + t("Check Resend and the sender domain before retrying.", "Controlla Resend e il dominio mittente prima di riprovare.") + "</p>"

    def form(action, label):
        values = {**base, "stage": "invite", "command": action, "version": row["version"] if row else ""}
        values.pop("sig")
        values["sig"] = manager.token(actor, values, names)
        email = ""
        if action == "send":
            current = esc(row["mailbox"]) if row else ""
            email = f'<label class="acl-row">Email<input type="email" name="mailbox" maxlength="254" required value="{current}"{" readonly" if current else ""}></label>'
        return f'<form class="invite-form" method="post" action="/admin/access">{hidden(values)}{email}<button>{label} →</button></form>'

    if not eligible(manager, user):
        if state in ("queued", "pending"):
            text += form("revoke", t("Revoke invitation", "Revoca invito"))
        return text + "</div>"
    if record["suspended"]:
        if state in ("queued", "pending"):
            return text + "<p>" + t("Suspended with an outstanding link. Revoke the invitation below.",
                                     "Profilo sospeso con invito in corso. Revoca l’invito qui sotto.") + "</p>" + form("revoke", t("Revoke invitation", "Revoca invito")) + "</div>"
        return text + "<p>" + t("Profile suspended.", "Profilo sospeso.") + "</p></div>"
    if not record.get("locale"):
        return text + "<p>" + t("Save a preferred language below before sending.", "Salva una lingua preferita qui sotto prima di inviare.") + "</p></div>"

    language = "Italiano" if record["locale"] == "it" else "English"
    text += "<p><b>" + t("Saved language", "Lingua salvata") + " · " + language + "</b> · " + t(
        "Save any profile changes before sending.", "Salva le modifiche al profilo prima dell’invio.") + "</p>"
    text += "<p>" + t("For a new Authelia login only. A one-use link expires in 24 hours. Sending again replaces the previous link. Revoke to change the mailbox.",
                      "Solo per un nuovo login Authelia. Il link monouso scade dopo 24 ore. Il reinvio sostituisce il link precedente. Revoca per cambiare email.") + "</p>"
    if state != "queued":
        text += form("send", t("Review invitation", "Rivedi invito") if state in ("", "revoked") else t("Review resend", "Rivedi reinvio"))
    if state not in ("", "revoked"):
        text += form("revoke", t("Revoke invitation", "Revoca invito"))
    return text + "</div>"


def submit(manager, actor, base, values, signature, names, now):
    from mojatinysec_access import address, describe, hidden, require

    target, lang = base["subject"], base["lang"]
    record = manager.records.get(target)
    require(manager.invite_socket and record and valid_user(target))
    command = values["command"]
    require(command in ("send", "revoke"))
    fields = dict(base, command=command, version=values["version"])
    require(set(values) == set(fields) | ({"mailbox"} if command == "send" else set()))
    review = base["stage"] == "invite"
    require(signature.isascii() and secrets.compare_digest(signature, manager.token(actor, fields if review else values, names)))
    args = {"user": target, "version": fields["version"]}
    if command == "send":
        require(eligible(manager, target) and not record["suspended"] and record.get("locale"))
        email = values["mailbox"]
        if len(email) > 254 or not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+", email):
            raise ProfileError(lang, target, False, "Check the mailbox.", "Controlla l’indirizzo email.")
        args.update(mailbox=email, lang=record["locale"])
    if review:
        it = lang == "it"
        heading = ("Invia invito" if it else "Send invitation") if command == "send" else ("Revoca invito" if it else "Revoke invitation")
        notice = ("Il destinatario potrà creare il login con i permessi indicati. Un link precedente sarà invalidato."
                  if it else "The recipient can create a login with these permissions. This replaces any previous link.") if command == "send" else (
                  "Il link smetterà di funzionare. Il profilo Fleet rimarrà salvato." if it else "The link will stop working. The Fleet profile will remain saved.")
        values.update(stage="invite_apply", expires=str(now+180))
        values["sig"] = manager.token(actor, values, names)
        return page(lang, f"""<main class="confirm"><a href="{esc(address(lang, target))}#invitation">← {"Indietro" if it else "Back"}</a>
        <section><h2>{heading}</h2><p>{esc(target)} · {esc(values.get("mailbox", ""))}</p><p>{describe(record, lang)}</p>
        <p>{notice}</p><form method="post" action="/admin/access">{hidden(values)}<button>{heading}</button></form></section></main>""")
    try:
        control(manager.invite_socket, command, **args)
    except (ValueError, OSError):
        raise ProfileError(lang, target, False,
                           "Refresh the status. Check the service and that both username and mailbox are unused. Wait 60 seconds between sends. Limit of 30 per hour.",
                           "Aggiorna lo stato. Controlla il servizio e verifica che nome ed email siano liberi. Attendi 60 secondi tra gli invii. Massimo 30 email all’ora.") from None
    manager.server.emit("fleet_invitation_requested", actor=actor, username=target, action=command)
    return address(lang, target) + "#invitation"
