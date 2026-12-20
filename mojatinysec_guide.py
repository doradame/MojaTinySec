# SPDX-License-Identifier: MIT
"""Help and probe policy explanations for the coordinator's HTML console."""

from mojatinysec_console import clock, esc, fresh, pill
from mojatinysec_fleet import ONLINE_AGE


def elapsed(seconds):
    for amount, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= amount and not seconds % amount:
            return f"{seconds//amount} {unit}"
    return f"{seconds} s"


def explain_table(columns, t):
    """Explain one decision at the point where its evidence appears."""
    clue = {
        "Probe|Status": (
            t("Local or Fleet protection?", "Protezione locale o Fleet?"),
            t("Local enforce permits direct log bans. Fleet enforce applies shared quarantines. Voting is a third setting. The applied count refers only to shared quarantines at the last sync.",
              "Enforce locale permette i ban dai log diretti. Enforce Fleet applica le quarantene condivise. Il voto è una terza impostazione. Il conteggio indica solo le quarantene condivise applicate all’ultimo contatto.")),
        "Source|Binding": (
            t("How can I verify a port?", "Come verifico una porta?"),
            t("Read the public binding before the arrow and the container port after it. Check interface and destination together. A dash means no matching control was reported for that binding.",
              "Prima della freccia trovi la porta pubblicata, dopo quella del container. Verifica insieme interfaccia e destinazione. Un trattino indica che per quel servizio non sono stati comunicati controlli corrispondenti.")),
        "Endpoint|Certificate": (
            t("What do the TLS columns tell me?", "Cosa indicano le colonne TLS?"),
            t("The leaf key identifies the server. Key exchange protects the session. A classical certificate can coexist with a hybrid exchange. Check the hostname, expiry and where TLS terminates.",
              "La chiave del certificato identifica il server. Lo scambio di chiavi protegge la sessione. Un certificato classico può coesistere con uno scambio ibrido. Verifica nome, scadenza e punto di terminazione TLS.")),
        "Probe|Sample|Status": (
            t("Is this sustained pressure?", "Il carico è persistente?"),
            t("Compare repeated samples. High disk use and rapid growth need different responses. Check available space and I/O pressure before investigating the affected workload.",
              "Confronta più campioni. Un disco quasi pieno e una crescita rapida richiedono interventi diversi. Verifica spazio libero e attese I/O prima di indagare sul servizio coinvolto.")),
        "Probe|Sample|Comparison": (
            t("Can I trust the comparison?", "Posso fidarmi del confronto?"),
            t("Check sample time, IPv4, IPv6 and Docker coverage first. Review each unexpected listener against the expected configuration. Resolve missing data before approving changes.",
              "Verifica orario e copertura di IPv4, IPv6 e Docker. Confronta ogni servizio inatteso con la configurazione prevista. Recupera i dati mancanti prima di approvare modifiche.")),
        "Address|Witnesses": (
            t("What happens if I release an IP?", "Cosa succede se libero un IP?"),
            t("Fleet withdraws this shared quarantine and clears its votes. Probes need to sync. Independent local bans, reputation filters and manual blocks may still deny traffic.",
              "Fleet rimuove la quarantena condivisa e i voti associati. Le sonde devono sincronizzarsi. Ban locali, filtri di reputazione e blocchi manuali possono continuare a negare il traffico.")),
        "Time|Probe|Address|Rule": (
            t("Which votes count?", "Quali voti contano?"),
            t("Only distinct eligible probes inside the current window count towards quorum. Select the rule name to inspect the probe’s latest reported settings.",
              "Contano solo le sonde distinte abilitate nella finestra attuale. Seleziona il nome della regola per leggere le ultime impostazioni comunicate dalla sonda.")),
        "Time|Probe|Address|Source": (
            t("How do I trace a local ban?", "Come risalgo a un ban locale?"),
            t("Match the UTC time, source and client with the probe journal. The rule link opens the latest configuration, which may have changed since that event.",
              "Cerca nel journal della sonda lo stesso orario UTC, la sorgente e il client. Il collegamento alla regola apre la configurazione più recente, che può essere cambiata dopo l’evento.")),
    }
    for prefix, (title, body) in clue.items():
        if columns.startswith(prefix + "|"):
            return f'<details class="context"><summary>{title}</summary><p>{body}</p></details>'
    return ""


def guide(view, t, views, link):
    """Offer next actions only for views available to this session."""
    hints = {
        "all": (
            t("Where should I start?", "Da dove comincio?"),
            t("Start with missing reports and alerts. Choose a probe to check its local policy. Use Investigate to follow a client IP.",
              "Parti dai rapporti mancanti e dagli avvisi. Scegli una sonda per controllare la sua politica locale. Per seguire un IP client apri Indaga."),
            t("A recent heartbeat only confirms contact. Check the sample time for each service. Automatic Fleet protection and manual network blocks are independent.",
              "Un contatto recente conferma solo la comunicazione. Controlla l’orario di ogni rilevazione. Protezione automatica Fleet e blocchi di rete manuali sono indipendenti."),
            ("nodes", "rules", "events")),
        "nodes": (
            t("What is protecting each probe?", "Quali protezioni ha ogni sonda?"),
            t("Check the last sync, then compare local policy and Fleet mode. Open Ban rules on the probe for triggers and durations.",
              "Verifica l’ultimo contatto, poi confronta politica locale e modalità Fleet. Apri Regole di ban sulla sonda per condizioni e durata."),
            t("Monitoring lists reported sources and capabilities. Pausing votes withdraws the probe’s evidence and can end a quarantine. Local rules keep running.",
              "Monitoraggio elenca sorgenti e funzioni dichiarate. Sospendere il voto ritira le segnalazioni e può terminare una quarantena. Le regole locali continuano a funzionare."),
            ("rules", "services", "health")),
        "rules": (
            t("When does a ban take effect?", "Quando scatta un ban?"),
            t("Select a probe, then expand a rule to read its conditions, action and voting status. Use Investigate to check actual events.",
              "Seleziona una sonda, poi espandi una regola per leggere condizioni, azione e voto. In Indaga puoi verificare gli eventi registrati."),
            t("This view explains log rules. For port coverage, country policy and reputation filters, select a probe in VPS & TLS. Outbound holds the separate manual blocks.",
              "Qui trovi le regole sui log. Per porte, filtri geografici e reputazione scegli una sonda in VPS e TLS. I blocchi manuali sono separati, in Uscite."),
            ("services", "events", "egress")),
        "services": (
            t("Which ports are covered?", "Quali porte sono coperte?"),
            t("Select a probe and find the listening address, port and ingress path. Compare the controls on that row with the firewall report.",
              "Scegli una sonda e individua indirizzo, porta e percorso di ingresso. Confronta i controlli della riga con il rapporto del firewall."),
            t("A local listener may sit behind NAT. For TLS, check expiry and identity separately from key exchange. A reverse proxy can serve a different certificate.",
              "Un servizio locale può essere dietro NAT. Per TLS verifica scadenza e identità separatamente dallo scambio di chiavi. Un proxy può presentare un altro certificato."),
            ("health", "rules")),
        "health": (
            t("What needs attention?", "Cosa devo verificare?"),
            t("Pulse tracks resource pressure. Watchdog compares exposure with expectations. Start with recent warnings and missing sources.",
              "Pulse misura il carico. Watchdog confronta l’esposizione con le attese. Parti dagli avvisi recenti e dalle sorgenti mancanti."),
            t("If a listener is unexpected, verify the port and its owner before changing policy. If reports are stale, check the probe and its timers first.",
              "Se un servizio è inatteso verifica porta e proprietario prima di cambiare regole. Se i dati sono vecchi controlla prima la sonda e i suoi timer."),
            ("services", "nodes", "history")),
        "events": (
            t("Why was this address blocked?", "Perché questo indirizzo è stato bloccato?"),
            t("Enter a client IP. Check active quarantines, the probes that voted and the exact rule. Compare with local ban history.",
              "Inserisci un IP client. Controlla quarantene attive, sonde che hanno votato e regola esatta. Confronta lo storico dei blocchi locali."),
            t("A vote alone may be below quorum. Releasing a quarantine does not clear a local ban. Local history requires reporting on that probe.",
              "Un voto può essere insufficiente per il quorum. Revocare una quarantena lascia attivi i ban locali. Lo storico locale richiede che la sonda lo invii."),
            ("rules", "history")),
        "history": (
            t("What changed over time?", "Cos’è cambiato nel tempo?"),
            t("Choose a period. Compare the contact timeline with local bans and the outcome of past quarantines.",
              "Scegli il periodo. Confronta la cronologia dei contatti con i ban locali e l’esito delle quarantene passate."),
            t("A gap means no heartbeat was received for that interval. Check whether monitoring was enabled before interpreting a quiet period.",
              "Uno spazio vuoto indica che non sono arrivati contatti in quell’intervallo. Verifica che il monitoraggio fosse attivo prima di interpretare un periodo tranquillo."),
            ("events", "health")),
        "egress": (
            t("Which service contacted a destination?", "Quale servizio ha contattato una destinazione?"),
            t("Open Filters, select one probe and a period. Use More filters for an IP or port. Check attribution before changing an expectation.",
              "Apri Filtri, scegli una sonda e un periodo. In Altri filtri trovi IP e porta. Verifica l’attribuzione prima di modificare le attese."),
            t("A flow records an attempt. A short socket may leave no process name. Learning records expectations. A manual block is a separate action across all ports on one uplink.",
              "Un flusso indica un tentativo. Un socket breve può lasciare il processo ignoto. L’apprendimento registra le attese. Un blocco manuale è un’azione separata su tutte le porte di un’interfaccia."),
            ("all", "services", "rules")),
        "inspector": (
            t("How should I review a case?", "Come verifico un caso?"),
            t("Check the affected probe, time and evidence before following a suggestion.",
              "Controlla sonda, orario ed evidenze prima di seguire un suggerimento."),
            t("Compare the case with live reports. Access to cases can cover a different set of probes.",
              "Confronta il caso con i rapporti aggiornati. I permessi sui casi possono riguardare un insieme diverso di sonde."),
            ("events", "health")),
        "integrations": (
            t("How do I verify a service?", "Come verifico un servizio?"),
            t("Check the configured destination and the latest result before changing credentials.",
              "Controlla la destinazione configurata e l’ultimo esito prima di cambiare le credenziali."),
            t("Keep secrets out of screenshots. Verify delivery at the receiver and check probe settings separately.",
              "Evita segreti nelle schermate. Controlla la consegna sul destinatario e verifica separatamente le impostazioni delle sonde."),
            ("nodes", "access")),
        "access": (
            t("Who can sign in and from where?", "Chi può entrare e da dove?"),
            t("Prepare the Fleet profile and allowed networks first. Authelia manages the login and second factor.",
              "Prepara prima il profilo Fleet e le reti ammesse. Authelia gestisce login e secondo fattore."),
            t("Set global roles separately from map permissions. Review the before and after values. Test in a private window while keeping recovery access.",
              "Separa i ruoli globali dai permessi sulla mappa. Confronta prima e dopo. Prova in una finestra privata mantenendo un accesso di recupero."),
            ("nodes", "integrations")),
    }
    question, start, detail, next_views = hints[view]
    titles = dict(views)
    links = "".join(f'<a class="term" href="{link(view=k)}">{titles[k]} →</a>' for k in next_views if k in titles)
    return f"""<details class="guide"><summary>{question}</summary><div>
    <p>{start}</p><p>{detail}</p><div class="guide-links">{links}</div></div></details>"""


def channel_status(data, name, now, t):
    if "channels" not in data:
        return ""
    if name not in data["channels"]:
        return "<small>" + t("Standard HTTPS", "HTTPS standard") + "</small>"
    verified, sharing = data["channels"][name]
    if not verified:
        return "<small>" + pill(t("Awaiting signed sync", "In attesa di firma"), "warn") + "</small>"
    label = t("Last verified request", "Ultima richiesta verificata")
    state = "ok" if fresh(verified, now, ONLINE_AGE) else "warn"
    details = {0: t("Summary only", "Solo riepilogo"), 1: t("Details enabled", "Dettagli abilitati"),
               None: t("Sharing unknown", "Condivisione ignota")}[sharing]
    return f'<small>{pill("ML-DSA-65", state)} · {details}<br>{label} · {clock(verified)} UTC</small>'


def rule_view(data, now, t, link):
    selected, wanted = data["filters"]["probe"], data["filters"]["rule"]
    title = t("Ban rules", "Regole di ban")
    parts = []
    for row in data["probes"]:
        if row["revoked"]:
            continue
        name = row["name"]
        inv = (row["info"] or {}).get("inventory")
        current = bool(row["seen"]) and fresh(row["seen"], now, ONLINE_AGE)
        state = (pill(t("Last report", "Ultimo rapporto"), "ok") if current else
                 pill(t("Stale or missing", "Dati scaduti o assenti"), "warn"))
        stamp = clock(row["seen"])
        channel = channel_status(data, name, now, t)
        if not selected:
            counts = (t("No inventory", "Inventario assente") if not inv else
                      f'{inv["local_rule_count"]} {t("local", "locali")} · {inv["vote_rule_count"]} {t("vote rules", "regole di voto")}')
            mode = esc(inv["policy_mode"]) if inv else "—"
            parts.append(f"""<a class="rule-pick" href="{link(view='rules', probe=name, rule='', ip='')}">
                <strong>{esc(name)}</strong>{state}<span>{counts}</span><small>{mode} · {stamp} UTC</small>{channel}
                <span class="term">{t("Inspect rules", "Esamina regole")} →</span></a>""")
            continue
        out = f"""<section class="book"><div class="bar"><h2>{esc(name)} · {title}</h2>
        <a class="term" href="{link(view='rules', probe='', rule='', ip='')}">{t("All probes", "Tutte le sonde")} →</a></div>
        <p>{state} · {stamp} UTC</p>{channel}"""
        if not inv:
            return out + "<p>" + t("No monitoring inventory. Check the probe version and next sync.",
                                     "Inventario assente. Controlla la versione della sonda e il prossimo contatto.") + "</p></section>"
        voting = row["can_vote"] and not inv["trial"]
        book = inv.get("rulebook")
        local = inv["policy_mode"]
        trial = t(" · Trial", " · Prova") if inv["trial"] else ""
        out += f"""<div class="book-modes">
        <div>{t("Local policy", "Politica locale")}<b>{local}{trial}</b></div>
        <div>{t("Fleet mode", "Modalità Fleet")}<b>{esc(row["mode"])}</b></div>
        <div>{t("Voting", "Voto")}<b>{t("Enabled", "Abilitato") if voting else t("Paused", "Sospeso")}</b></div>
        <div>Quorum<b>{data["quorum"]} {t("probes in", "sonde in")} {elapsed(data["window"])}</b></div></div>"""
        if not current:
            out += '<p class="warn">' + t("Historical configuration. Check the next heartbeat before relying on it.",
                                            "Configurazione storica. Attendi il prossimo contatto prima di farci affidamento.") + "</p>"
        if book:
            ports = [proto.upper()+" "+", ".join(map(str, book[proto])) for proto in ("tcp", "udp") if book[proto]]
            extra = book["port_count"] - len(book["tcp"]) - len(book["udp"])
            if extra:
                ports.append(f'+{extra} ' + t("ports without detail", "porte senza dettaglio"))
            out += "<p>" + t("Standard ban scope", "Ambito dei ban standard") + " · " + (" · ".join(ports) or
                    t("No standard ports", "Nessuna porta standard")) + " · " + t("Local history", "Storico locale") + " " + (
                    t("enabled", "attivo") if book["local_history"] else t("off", "disattivato")) + "</p>"
        else:
            out += '<p class="warn">' + t("Names only. The probe may be older or the sync may have reached its size limit.",
                                           "Solo nomi. La sonda potrebbe essere meno recente oppure la sincronizzazione ha raggiunto il limite di dimensione.") + "</p>"
        out += '<details class="book-help"><summary>' + t("How does the decision work?", "Come viene presa la decisione?") + "</summary><p>" + t(
            "An exact path or a prefix can satisfy the path condition. All configured conditions must match together. Counts are separate per source and client, using a single IPv4 or an IPv6 /64. The first rule to reach its threshold wins. Allowlisted clients are exempt.",
            "Per il percorso basta una corrispondenza esatta o un prefisso. Tutte le condizioni configurate devono valere insieme. I conteggi sono separati per sorgente e client, per singolo IPv4 o rete IPv6 /64. Vale la prima regola che raggiunge la soglia. I client esenti sono esclusi.") + "</p><p>" + t(
            "Only direct sources can trigger local enforcement or vote. A vote can be sent in observe mode. Fleet needs distinct probes within the quorum window. The quarantine duration is independent of the local ban.",
            "Solo le sorgenti dirette possono applicare ban locali o votare. Si può votare anche in observe. Per il quorum servono sonde distinte nella finestra prevista. La quarantena ha una durata indipendente dal ban locale.") + f' · {elapsed(data["ttl"])}</p><p>' + t(
            "The inventory describes configuration. Verify live port coverage and firewall health separately. Geo-only port policies have their own scope.",
            "L’inventario descrive la configurazione. Verifica a parte la copertura delle porte e lo stato del firewall. Le politiche geografiche per porta hanno un ambito autonomo.") + "</p></details>"
        rules = book["rules"] if book else {}
        names = sorted(inv["local_rules"], key=lambda k: rules[k]["order"]) if book else inv["local_rules"]
        if wanted:
            out += f'<p>{t("Selected rule", "Regola selezionata")} · {esc(wanted)} · <a class="term" href="{link(rule="", ip="")}">{t("See all", "Mostra tutte")}</a></p>'
            names = [name for name in names if name == wanted]
        if not names:
            out += "<p>" + t("No matching rules in this report.", "Nessuna regola corrispondente nel rapporto.") + "</p>"
        for key in names:
            details = rules.get(key)
            eligible = key in inv["vote_rules"]
            vote = (t("Vote enabled", "Voto abilitato") if voting else t("Vote paused", "Voto sospeso")) if eligible else t("No vote", "Nessun voto")
            if not book and not eligible and inv["vote_rule_count"] > len(inv["vote_rules"]):
                vote = t("Vote unknown", "Voto ignoto")
            effect = t("Details missing", "Dettagli assenti")
            trigger = ""
            if details:
                r = details
                if not (r["direct"] or r["proxied"]):
                    effect = t("No log sources", "Nessuna sorgente log")
                elif not r["direct"] or local != "enforce":
                    effect = t("Observe only", "Solo osservazione")
                elif not book["port_count"]:
                    effect = t("No standard ports", "Nessuna porta standard")
                else:
                    effect = t("Local ban on direct sources", "Ban locale su sorgenti dirette")
                unit = t("distinct paths", "percorsi distinti") if r["distinct"] else t("matches", "corrispondenze")
                trigger = t("First match", "Prima corrispondenza") if r["hits"] == 1 else f'{r["hits"]} {unit} / {elapsed(r["seconds"])}'
            out += f"""<details class="rule-item"{" open" if wanted else ""}><summary>
            <b>{esc(key)}</b><span>{trigger}</span>{pill(effect, "ok" if current and details and details["direct"] and local == "enforce" and book["port_count"] else "")}
            <small>{vote}</small></summary>"""
            if details:
                out += conditions(details, inv, t, bool(details["direct"] and local == "enforce" and book["port_count"]), voting)
            if name in data.get("rule_scope", ()) and name in data.get("rule_reports", {}) and not wanted:
                out += f'<a class="term" href="{link(view="rules", probe=name, rule=key, ip="")}">' + t(
                    "Compare definition", "Confronta definizione") + " →</a> · "
            out += f'<a class="term" href="{link(view="events", probe=name, rule=key, ip="")}">{t("Investigate events", "Indaga sugli eventi")} →</a></details>'
        missing = inv["local_rule_count"] - len(inv["local_rules"])
        if missing:
            out += f'<p class="warn">+{missing} ' + t("rules outside the report limit.", "regole oltre il limite del rapporto.") + "</p>"
        return out + "</section>"
    if selected or not parts:
        return "<section>"+t("No active probe in this selection.", "Nessuna sonda attiva nella selezione.")+"</section>"
    return f'<section><h2>{title} · {t("Choose a probe", "Scegli una sonda")}</h2><div class="rule-grid">{"".join(parts)}</div></section>'


def conditions(r, inv, t, enforce, voting):
    if r["hits"] == 1:
        sentence = t("The first event meeting every condition triggers the rule.",
                     "La regola scatta al primo evento che soddisfa tutte le condizioni.")
    else:
        matches = t("different matching paths", "percorsi distinti corrispondenti") if r["distinct"] else t(
            "matching events", "eventi corrispondenti")
        sentence = t(f'On one source, {r["hits"]} {matches} from the same client within {elapsed(r["seconds"])} trigger the rule.',
                     f'La regola scatta quando una sorgente registra {r["hits"]} {matches} dello stesso client entro {elapsed(r["seconds"])}.')
    if enforce:
        sentence += t(f' The probe can block that client for {elapsed(r["ban"])} on the standard ports for a direct source.',
                      f' Su una sorgente diretta la sonda può bloccare il client per {elapsed(r["ban"])} sulle porte standard.')
    elif r["proxied"] or r["direct"]:
        sentence += t(" This configuration produces no local drop on the standard ports.",
                      " Con questa configurazione non avviene un blocco locale sulle porte standard.")
    if r["vote"] and voting:
        sentence += t(" A direct match can also contribute one vote to the Fleet quorum.",
                      " Una corrispondenza diretta può contribuire con un voto al quorum Fleet.")
    terms = []
    if r["methods"]:
        terms.append(t("Method", "Metodo")+" · "+esc(", ".join(r["methods"])))
    if r["statuses"]:
        terms.append("HTTP · "+", ".join(map(str, r["statuses"])))
    if r["exact"] or r["prefix"]:
        if r["exact"]:
            terms.append(t("Exact paths", "Percorsi esatti")+f' · {r["exact"]}')
        if r["prefix"]:
            terms.append(t("Prefixes", "Prefissi")+f' · {r["prefix"]}')
    if r["event"]:
        terms.append(t("Requires the configured application event", "Richiede l’evento applicativo configurato"))
    if r["partial"]:
        terms.append(t("Method or status list shortened", "Elenco metodi o codici ridotto"))
    sources = [esc(inv["sources"][i]["name"])+" · "+inv["sources"][i]["ingress"] for i in r["sources"]]
    if extra := r["direct"]+r["proxied"]-len(sources):
        sources.append(f"+{extra}")
    return f"""<p class="rule-sentence">{sentence}</p><p><b>{t("Conditions", "Condizioni")}</b> · {" · ".join(terms)}</p>
    <p><b>{t("Log sources", "Sorgenti log")}</b> · {", ".join(sources) or "—"}</p>
    <p>{t("Evaluation order", "Ordine di valutazione")} · {r["order"]}　{t("Configured ban duration", "Durata del ban configurata")} · {elapsed(r["ban"])}</p>
    <p>{t("Check the matching rule on the probe for exact paths and event names.",
          "Consulta la regola sulla sonda per i percorsi e i nomi degli eventi esatti.")}</p>"""
