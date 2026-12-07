"""Auswertung: Gerätestatus, IP-Raster und Konflikte. Reine Funktionen, gut testbar."""

from __future__ import annotations

from netzplan import Netzplan, ist_zufalls_mac

ALTLAST_S = 14 * 86400
WIEDERKEHREND_AB = 2  # so oft muss ein Gerät nach Offline-Zeit zurückgekommen sein


def anzeigename(d: dict) -> str:
    return d.get("custom_name") or d.get("name") or d.get("vendor") or d["mac"]


def fest_art(g: dict) -> str:
    """'reserviert' (in der FRITZ!Box, sauber), 'am_geraet' (am Gerät eingetragen), 'unklar' oder ''."""
    modus = g.get("ip_modus") or ""
    if modus == "static" or g.get("ip_bestaetigt") == "am_geraet":
        return "am_geraet"
    if g.get("ip_bestaetigt") == "reserviert":
        return "reserviert"
    if g.get("address_source") == "static":
        return "reserviert" if modus == "dhcp" else "unklar"
    return ""


def geraete_status(d: dict, now: float, offline_nach_s: float, verschwunden_nach_s: float) -> dict:
    """Ergänzt ein Gerät um status, wiederkehrend und Rhythmus."""
    last = d.get("last_seen")
    gap_count = d.get("gap_count") or 0
    if last is not None and now - last <= offline_nach_s:
        status = "online"
    elif last is None:
        status = "offline"            # nur aus der FRITZ!Box bekannt
    elif now - last > verschwunden_nach_s:
        status = "verschwunden"
    elif gap_count >= 1:
        status = "schlafend"          # war schon mal weg und kam wieder
    else:
        status = "offline"
    rhythmus = (d["gap_sum"] / gap_count) if gap_count else None
    return {
        **d,
        "anzeigename": anzeigename(d),
        "status": status,
        "wiederkehrend": gap_count >= WIEDERKEHREND_AB,
        "rhythmus_s": rhythmus,
        "zufalls_mac": ist_zufalls_mac(d["mac"]),
        "fest_art": fest_art(d),
        # alter FRITZ!Box-Eintrag: nie gesehen, seit 14 Tagen weg oder ein Handy mit wechselnder privater MAC
        "altlast": last is None or now - last > ALTLAST_S or (ist_zufalls_mac(d["mac"]) and status != "online"),
    }


FRITZ_TIPP = ("In der FRITZ!Box unter Heimnetz → Netzwerk → Netzwerkverbindungen beim Gerät auf den Stift "
              "tippen und „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“ anhaken.")


def _doppelt_tipp(beteiligte: list[dict], ip: str) -> str:
    fest = [g for g in beteiligte if fest_art(g) in ("am_geraet", "unklar") or g.get("address_source") == "static"]
    auto = [g for g in beteiligte if g not in fest]
    if fest and auto:
        f, a = anzeigename(fest[0]), ", ".join(anzeigename(g) for g in auto)
        return (f"{f} hat {ip} vermutlich fest am Gerät eingetragen, {a} hat dieselbe IP automatisch von der FRITZ!Box "
                f"bekommen. Sofort-Hilfe: {a} in der FRITZ!Box eine andere IP reservieren (Vorschlag im Tab Aufräumplan) "
                f"und neu starten. Dauerhaft: {f} auf seine Ziel-IP im Bereich für feste IPs umziehen (ebenfalls im Aufräumplan).")
    return ("Bei einem der Geräte ist die IP vermutlich fest am Gerät eingetragen. Stell es auf automatisch (DHCP) um "
            "und reserviere die IP stattdessen in der FRITZ!Box. " + FRITZ_TIPP)


def konflikte(geraete: list[dict], plan: Netzplan, arp_doppelt: dict[str, set]) -> list[dict]:
    """Aktuell bestehende Konflikte und Risiken. Jeder Eintrag hat einen stabilen key,
    eine kurze Überschrift (titel), eine Erklärung (text) und eine konkrete Empfehlung."""
    result: list[dict] = []
    nach_mac = {g["mac"]: g for g in geraete}
    aktiv = [g for g in geraete if not g.get("ignored")]

    # A) Zwei Geräte antworten gleichzeitig auf dieselbe IP
    for ip, macs in sorted(arp_doppelt.items()):
        if len(macs) < 2:
            continue
        namen = ", ".join(anzeigename(nach_mac[m]) if m in nach_mac else m for m in sorted(macs))
        result.append({
            "key": f"doppelt:{ip}", "kind": "doppelt", "severity": "hoch", "ip": ip,
            "mac": sorted(macs)[0], "other_mac": ",".join(sorted(macs)[1:]),
            "titel": "Zwei Geräte haben gerade dieselbe IP",
            "text": f"IP-Konflikt: {ip} wird gerade von mehreren Geräten gleichzeitig benutzt ({namen}). "
                    f"Mindestens eines davon ist deshalb nicht richtig erreichbar.",
            "empfehlung": _doppelt_tipp([nach_mac[m] for m in sorted(macs) if m in nach_mac], ip),
        })

    online_nach_ip = {g["last_ip"]: g for g in aktiv if g["status"] == "online" and g.get("last_ip")}

    # B) Ein Gerät hat die IP eines schlafenden/offline Geräts übernommen
    for g in aktiv:
        if g["status"] not in ("schlafend", "offline") or not g.get("last_ip"):
            continue
        if g["zufalls_mac"] and g.get("address_source") != "static":
            continue  # private Handy-MACs wechseln ständig, das ist kein echtes Gerät mehr
        neu = online_nach_ip.get(g["last_ip"])
        if not neu or neu["mac"] == g["mac"]:
            continue
        art = fest_art(g)
        if art == "reserviert":
            continue  # die FRITZ!Box hält reservierte IPs frei; ein anderes Gerät dort ist ein alter Eintrag
        statisch = art in ("am_geraet", "unklar")
        if g.get("last_seen") is None and art != "am_geraet":
            continue  # nur alter FRITZ!Box-Eintrag, nie selbst gesehen: vermutlich längst erledigt
        if g.get("name") and g.get("name") == neu.get("name"):
            continue  # gleicher Gerätename mit neuer MAC: dasselbe Gerät (getauscht, neu eingerichtet), kein Streit
        a, n, ip = anzeigename(g), anzeigename(neu), g["last_ip"]
        if statisch:
            titel = f"{n} sitzt auf der festen IP von {a}"
            text = (f"{a} hat {ip} fest am Gerät eingestellt, ist aber gerade {g['status']}. In der Zwischenzeit hat "
                    f"die FRITZ!Box {ip} an {n} vergeben. Sobald {a} wieder angeht, wollen beide dieselbe IP und "
                    f"mindestens eines ist nicht erreichbar.")
            empf = (f"Stell bei {a} die IP auf automatisch (DHCP) und reserviere {ip} in der FRITZ!Box für {a}. "
                    + FRITZ_TIPP + f" Danach {n} einmal neu verbinden, dann bekommt es eine andere IP.")
        else:
            titel = f"{n} hat die IP von {a} bekommen"
            text = (f"{a} ist gerade {g['status']}. Die FRITZ!Box hat seine bisherige IP {ip} an {n} vergeben. "
                    f"{a} bekommt beim nächsten Aufwachen eine neue IP. Integrationen in Home Assistant, die {a} "
                    f"über die IP ansprechen, finden es dann nicht mehr.")
            empf = f"Reserviere für {a} eine feste IP in der FRITZ!Box. " + FRITZ_TIPP
        result.append({
            "key": f"uebernahme:{ip}:{g['mac']}", "kind": "uebernahme",
            "severity": "hoch" if art == "am_geraet" else "mittel", "ip": ip,
            "mac": neu["mac"], "other_mac": g["mac"], "titel": titel, "text": text, "empfehlung": empf,
        })

    # C) Feste IP im DHCP-Bereich: am Gerät eingetragen = Risiko, unklar = bitte prüfen, reserviert = sauber
    for g in aktiv:
        art = g.get("fest_art") or fest_art(g)
        if g.get("altlast") and art != "am_geraet":
            continue
        if art not in ("am_geraet", "unklar") or not g.get("last_ip") or not plan.im_dhcp_pool(g["last_ip"]) \
                or g["last_ip"] == plan.router or g["status"] == "verschwunden":
            continue
        a, ip = anzeigename(g), g["last_ip"]
        if art == "am_geraet":
            result.append({
                "key": f"statisch_im_pool:{g['mac']}", "kind": "statisch_im_pool", "severity": "mittel",
                "ip": ip, "mac": g["mac"],
                "titel": "Feste IP am Gerät, mitten im automatischen Bereich",
                "text": f"{a} hat die IP {ip} selbst fest eingestellt (das Add-on hat am Gerät nachgesehen). Diese "
                        f"Adresse liegt im Bereich, aus dem die FRITZ!Box automatisch IPs verteilt. Wenn {a} mal aus "
                        f"ist oder schläft, kann die FRITZ!Box {ip} einem anderen Gerät geben.",
                "empfehlung": f"Stell bei {a} die IP auf „automatisch/DHCP“ um und reserviere {ip} in der FRITZ!Box. "
                              + FRITZ_TIPP + " Oder lass den Assistenten im Tab Aufräumen eine freie IP außerhalb "
                              "des automatischen Bereichs eintragen.",
            })
        elif g.get("last_seen") is not None:
            result.append({
                "key": f"pruefen:{g['mac']}", "kind": "pruefen", "severity": "pruefen",
                "ip": ip, "mac": g["mac"],
                "titel": "Bitte prüfen: feste IP im automatischen Bereich",
                "text": f"Die FRITZ!Box meldet für {a} eine feste IP ({ip}). Das kann zweierlei heißen: Entweder ist sie "
                        f"in der FRITZ!Box mit „immer die gleiche IP“ reserviert, dann ist alles in Ordnung. Oder sie ist "
                        f"am Gerät selbst eingetragen, dann kann es Streit geben. Bei diesem Gerät kann das Add-on "
                        f"nicht selbst nachsehen.",
                "empfehlung": f"Sieh in der FRITZ!Box bei {a} nach, ob „Diesem Netzwerkgerät immer die gleiche "
                              f"IPv4-Adresse zuweisen“ angehakt ist. Wenn ja: alles gut, du kannst das Gerät in der "
                              f"Geräteliste auf „ignorieren“ setzen. Wenn nein: am Gerät auf DHCP stellen und in der "
                              f"FRITZ!Box reservieren.",
            })
    return result


def dhcp_vorschlag(geraete: list[dict], plan: Netzplan) -> dict | None:
    """Wenn der DHCP-Bereich fast das ganze Netz belegt: Vorschlag für eine bessere Aufteilung."""
    if len(plan.dhcp_pool) != 1:
        return None
    import ipaddress
    start, ende = plan.dhcp_pool[0]
    hosts = plan.netz.num_addresses - 2
    if (ende - start + 1) < 0.6 * hosts:
        return None
    online = [g for g in geraete if g["status"] == "online" and g.get("last_ip") and plan.enthaelt(g["last_ip"])]
    dhcp = [g for g in online if g.get("address_source") != "static"]
    fest = sorted(int(ipaddress.IPv4Address(g["last_ip"])) for g in geraete
                  if fest_art(g) in ("am_geraet", "unklar") and g.get("last_ip") and plan.im_dhcp_pool(g["last_ip"])
                  and g["status"] != "verschwunden")
    if not fest:
        return None
    mindest = start + max(2 * len(dhcp), 60)        # Platz für doppelt so viele DHCP-Geräte wie heute
    kandidaten = [f for f in fest if f >= mindest]
    if not kandidaten:
        return None
    grenze = kandidaten[0]
    rund = grenze - grenze % 10                     # auf eine runde Zahl abrunden, wenn dort keine feste IP liegt
    if rund >= mindest and not any(rund <= f < grenze for f in fest):
        grenze = rund
    umziehen = [g for g in geraete if fest_art(g) in ("am_geraet", "unklar") and g.get("last_ip")
                and plan.im_dhcp_pool(g["last_ip"]) and int(ipaddress.IPv4Address(g["last_ip"])) < grenze
                and g["status"] != "verschwunden"]
    ip = lambda n: str(ipaddress.IPv4Address(n))  # noqa: E731
    return {
        "dhcp_von": ip(start), "dhcp_bis": ip(grenze - 1), "fest_von": ip(grenze), "fest_bis": ip(int(plan.netz.broadcast_address) - 1),
        "dhcp_geraete": len(dhcp), "fest_im_pool": len(fest),
        "umziehen": sorted(({"name": anzeigename(g), "ip": g["last_ip"], "mac": g["mac"]} for g in umziehen),
                           key=lambda x: int(ipaddress.IPv4Address(x["ip"]))),
    }


def ip_raster(geraete: list[dict], historie: list[dict], plan: Netzplan, aktive_konflikte: list[dict]) -> list[dict]:
    """Eine Kachel pro Host-Adresse im Netz."""
    konflikt_ips = {k["ip"] for k in aktive_konflikte if k["severity"] == "hoch"}
    risiko_ips = {k["ip"] for k in aktive_konflikte if k["severity"] == "mittel"}
    benutzt = {h["ip"] for h in historie}
    rang = {"online": 0, "schlafend": 1, "offline": 2, "verschwunden": 3}
    besitzer: dict[str, list[dict]] = {}
    for g in geraete:
        if g.get("last_ip"):
            besitzer.setdefault(g["last_ip"], []).append(g)

    raster = []
    for ip in plan.hosts():
        liste = sorted(besitzer.get(ip, []), key=lambda g: rang.get(g["status"], 9))
        haupt = liste[0] if liste else None
        if ip in konflikt_ips:
            status = "konflikt"
        elif ip in risiko_ips:
            status = "risiko"
        elif haupt and haupt["status"] in ("online", "schlafend", "offline"):
            status = "geplant" if haupt["status"] != "online" and haupt.get("erwartet_aus") else haupt["status"]
        elif ip in benutzt or haupt:
            status = "frei_benutzt"
        else:
            status = "nie_benutzt"
        raster.append({
            "ip": ip,
            "status": status,
            "zone": plan.zone(ip),
            "quelle": (haupt or {}).get("address_source", "") if status in ("online", "schlafend", "offline", "geplant", "konflikt", "risiko") else "",
            "geraete": [g["mac"] for g in liste],
        })
    return raster


def naechste_freie(raster: list[dict], zone: str) -> str | None:
    """Erste nie benutzte, sonst erste freie IP in einer Zone."""
    for wunsch in ("nie_benutzt", "frei_benutzt"):
        for k in raster:
            if k["zone"] == zone and k["status"] == wunsch:
                return k["ip"]
    return None


def statistik(geraete: list[dict], raster: list[dict], aktive_konflikte: list[dict]) -> dict:
    zaehl = lambda feld, wert, quelle: sum(1 for x in quelle if x.get(feld) == wert)  # noqa: E731
    online = [g for g in geraete if g["status"] == "online"]
    return {
        "online": len(online),
        "online_wlan": sum(1 for g in online if g.get("interface") == "wlan"),
        "online_lan": sum(1 for g in online if g.get("interface") == "lan"),
        "schlafend": zaehl("status", "schlafend", geraete),
        "offline": zaehl("status", "offline", geraete),
        "verschwunden": zaehl("status", "verschwunden", geraete),
        "geraete_gesamt": len(geraete),
        "ips_frei": sum(1 for k in raster if k["status"] in ("nie_benutzt", "frei_benutzt")),
        "ips_nie_benutzt": zaehl("status", "nie_benutzt", raster),
        "konflikte": sum(1 for k in aktive_konflikte if k["severity"] == "hoch"),
        "risiken": sum(1 for k in aktive_konflikte if k["severity"] == "mittel"),
        "pruefen": sum(1 for k in aktive_konflikte if k["severity"] == "pruefen"),
    }


def _dauer(s: float) -> str:
    if s < 3600:
        return f"{max(1, round(s / 60))} Min."
    if s < 2 * 86400:
        return f"{round(s / 3600)} Std."
    return f"{round(s / 86400)} Tagen"


def diagnose(g: dict, geraete: list[dict], sessions: list[dict], events: list[dict], now: float,
             fritz_verbunden: bool) -> list[str]:
    """Erklärt in Klartext, was mit einem Gerät los ist, z. B. warum es offline ist."""
    hinweise: list[str] = []
    name = g["anzeigename"]
    last = g.get("last_seen")
    tag = [s for s in sessions if s["ende"] >= now - 86400]

    if g["status"] == "online":
        start = sessions[-1]["start"] if sessions else last
        if start:
            hinweise.append(f"{name} ist online, ohne Unterbrechung seit {_dauer(now - start)}.")
    elif last is None:
        hinweise.append(f"{name} wurde vom Add-on noch nie online gesehen, die FRITZ!Box kennt es nur von früher.")
    else:
        hinweise.append(f"{name} ist seit {_dauer(now - last)} nicht mehr erreichbar.")
        if g.get("in_fritz") and fritz_verbunden:
            if g.get("fritz_active"):
                hinweise.append("Die FRITZ!Box meldet es noch als verbunden, aber es antwortet nicht. "
                                "Das Gerät hängt vermutlich oder ist im Stromsparmodus.")
            else:
                hinweise.append("Auch die FRITZ!Box sieht es nicht mehr: Es ist nicht verbunden. "
                                "Typische Gründe: kein Strom, ausgeschaltet oder zu schwacher WLAN-Empfang.")
        if g.get("wiederkehrend") and g.get("rhythmus_s"):
            hinweise.append(f"Es meldet sich normalerweise etwa alle {_dauer(g['rhythmus_s'])}. "
                            + ("Das ist also noch normal." if now - last < 1.5 * g["rhythmus_s"]
                               else "Es ist schon länger weg als üblich."))
        neu = next((x for x in geraete if x["mac"] != g["mac"] and x["status"] == "online"
                    and x.get("last_ip") and x.get("last_ip") == g.get("last_ip")), None)
        if neu:
            hinweise.append(f"Seine letzte IP {g['last_ip']} benutzt inzwischen {neu['anzeigename']}.")

    if len(tag) >= 4:
        hinweise.append(f"In den letzten 24 Stunden war es {len(tag) - 1}-mal kurz weg. "
                        + ("Bei WLAN spricht das für schwachen Empfang." if g.get("interface") == "wlan"
                           else "Das spricht für eine wackelige Verbindung oder Neustarts."))
    wechsel = [e for e in events if e["kind"] == "ip_wechsel" and e["mac"] == g["mac"] and e["ts"] >= now - 7 * 86400]
    if wechsel:
        hinweise.append(f"Es hat in den letzten 7 Tagen {len(wechsel)}-mal die IP gewechselt. "
                        "Eine feste Zuweisung in der FRITZ!Box würde das verhindern.")
    if any(e.get("active") and e["severity"] in ("hoch", "mittel") for e in events):
        hinweise.append("Es ist an einem aktuellen IP-Konflikt beteiligt, siehe unten.")
    return hinweise
