"""Auswertung: Gerätestatus, IP-Raster und Konflikte. Reine Funktionen, gut testbar."""

from __future__ import annotations

from netzplan import Netzplan, ist_zufalls_mac

WIEDERKEHREND_AB = 2  # so oft muss ein Gerät nach Offline-Zeit zurückgekommen sein


def anzeigename(d: dict) -> str:
    return d.get("custom_name") or d.get("name") or d.get("vendor") or d["mac"]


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
    }


def konflikte(geraete: list[dict], plan: Netzplan, arp_doppelt: dict[str, set]) -> list[dict]:
    """Aktuell bestehende Konflikte und Risiken. Jeder Eintrag hat einen stabilen key."""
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
            "text": f"IP-Konflikt: {ip} wird gerade von mehreren Geräten benutzt ({namen}).",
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
        statisch = g.get("address_source") == "static"
        if g.get("last_seen") is None and not statisch:
            continue  # nur alter FRITZ!Box-Eintrag, nie selbst gesehen: Lease ist vermutlich längst abgelaufen
        if g.get("name") and g.get("name") == neu.get("name"):
            continue  # gleicher Gerätename mit neuer MAC: dasselbe Gerät (getauscht, neu eingerichtet), kein Streit
        if statisch:
            text = (f"{anzeigename(neu)} benutzt {g['last_ip']}, die feste IP von {anzeigename(g)} "
                    f"({g['status']}). Wacht {anzeigename(g)} auf, gibt es einen IP-Konflikt.")
        else:
            text = (f"{anzeigename(neu)} hat {g['last_ip']} von {anzeigename(g)} ({g['status']}) übernommen. "
                    f"{anzeigename(g)} bekommt beim Aufwachen eine neue IP. Tipp: in der FRITZ!Box "
                    f"eine feste IP-Zuweisung für {anzeigename(g)} einrichten.")
        result.append({
            "key": f"uebernahme:{g['last_ip']}:{g['mac']}", "kind": "uebernahme",
            "severity": "hoch" if statisch else "mittel", "ip": g["last_ip"],
            "mac": neu["mac"], "other_mac": g["mac"], "text": text,
        })

    # C) Statische IP mitten im DHCP-Pool
    for g in aktiv:
        if g.get("address_source") == "static" and g.get("last_ip") and plan.im_dhcp_pool(g["last_ip"]) \
                and g["last_ip"] != plan.router and g["status"] != "verschwunden":
            result.append({
                "key": f"statisch_im_pool:{g['mac']}", "kind": "statisch_im_pool", "severity": "mittel",
                "ip": g["last_ip"], "mac": g["mac"],
                "text": f"{anzeigename(g)} hat die feste IP {g['last_ip']}, die im DHCP-Bereich der FRITZ!Box liegt. "
                        f"Die FRITZ!Box kann sie an ein anderes Gerät vergeben, solange es schläft.",
            })
    return result


def ip_raster(geraete: list[dict], historie: list[dict], plan: Netzplan, aktive_konflikte: list[dict]) -> list[dict]:
    """Eine Kachel pro Host-Adresse im Netz."""
    konflikt_ips = {k["ip"] for k in aktive_konflikte if k["severity"] in ("hoch", "mittel")}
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
        elif haupt and haupt["status"] in ("online", "schlafend", "offline"):
            status = haupt["status"]
        elif ip in benutzt or haupt:
            status = "frei_benutzt"
        else:
            status = "nie_benutzt"
        raster.append({
            "ip": ip,
            "status": status,
            "zone": plan.zone(ip),
            "quelle": (haupt or {}).get("address_source", "") if status in ("online", "schlafend", "offline", "konflikt") else "",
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
        "konflikte": sum(1 for k in aktive_konflikte if k["severity"] in ("hoch", "mittel")),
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
