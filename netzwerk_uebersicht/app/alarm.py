"""Schwerwiegende Meldungen (z. B. Telegram): echte Ausfälle, akute IP-Konflikte, viele Geräte gleichzeitig weg."""

from __future__ import annotations

from analyse import _dauer

WARTEN_S = 30 * 60      # ein Ausfall muss so lange bestehen, bevor eine Nachricht kommt
STOERUNG_AB = 5         # so viele neue Ausfälle auf einmal = eine Sammelmeldung „Netzwerkstörung“


def planen(ausfaelle: list[dict], konflikte: list[dict], geraete: list[dict], gesendet: dict[str, float],
           now: float) -> tuple[list[str], dict[str, float]]:
    """Welche Nachrichten jetzt raus müssen. gesendet: key -> Zeitpunkt; wird fortgeschrieben zurückgegeben."""
    nachrichten: list[str] = []
    gesendet = dict(gesendet)
    nach_mac = {g["mac"]: g for g in geraete}

    # Akute IP-Konflikte
    akut = {k["key"]: k for k in konflikte if k["severity"] == "hoch"}
    for key, k in akut.items():
        if key not in gesendet:
            nachrichten.append(f"🔴 IP-Konflikt: {k['titel']}\n{k['text']}\n\nWas tun: {k['empfehlung']}")
            gesendet[key] = now

    # Ausfälle (nur überwachte Geräte; geplante Abschaltungen sind schon herausgefiltert)
    aktuell = {a["key"]: a for a in ausfaelle}
    neu = [a for key, a in aktuell.items() if key not in gesendet and now - a["seit"] >= WARTEN_S]
    if len(neu) >= STOERUNG_AB:
        namen = ", ".join(a["name"] for a in neu[:15]) + (" …" if len(neu) > 15 else "")
        nachrichten.append(f"⚠️ Netzwerkstörung: {len(neu)} Geräte sind gleichzeitig weg: {namen}.\n"
                           f"Wenn so viele auf einmal fehlen, liegt es meist an einem gemeinsamen Teil: Repeater, "
                           f"Switch, Sicherung/Stromkreis oder WLAN der FRITZ!Box.")
    else:
        for a in neu:
            nachrichten.append(f"⛔ {a['name']} ist seit {_dauer(now - a['seit'])} weg.\n{a['text']}\n\n"
                               f"Was tun: {a['empfehlung']}")
    for a in neu:
        gesendet[a["key"]] = now

    # Erledigt: wieder da bzw. Konflikt behoben
    for key in list(gesendet):
        if key in aktuell or key in akut:
            continue
        del gesendet[key]
        if key.startswith("ausfall:"):
            g = nach_mac.get(key.split(":", 1)[1])
            if g and g["status"] == "online":
                nachrichten.append(f"✅ {g['anzeigename']} ist wieder da ({g.get('last_ip') or 'ohne IP'}).")
        else:
            nachrichten.append("✅ IP-Konflikt behoben: " + key.split(":")[1])
    return nachrichten, gesendet
