"""Ausfall-Überwachung und konkrete Empfehlungen pro Gerät (welche IP, was tun)."""

from __future__ import annotations

import ipaddress

from analyse import FRITZ_TIPP, _dauer, anzeigename, fest_art
from aufraeumen import ist_shelly
from netzplan import Netzplan

FENSTER_S = 7 * 86400        # so weit zurück wird geschaut, wie oft ein Gerät normalerweise da ist
MIN_BEOBACHTET_S = 3 * 3600  # erst ab so viel Beobachtung wird ein Gerät bewertet
DAUERHAFT_AB = 0.6           # Anteil online, ab dem ein Gerät als „normalerweise da“ gilt (nächtliche Pausen werden extra gelernt)
WECHSEL_TAGE = 14


def _int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


TOLERANZ_S = 90 * 60         # so weit darf die Uhrzeit beim Tagesrhythmus abweichen


# ------------------------------------------------------------------- Ausfälle
def erwartet_aus(g: dict, sessions: list[dict], now: float) -> dict | None:
    """Ist es normal, dass das Gerät gerade weg ist? Von Hand eingestellt oder als Tagesrhythmus gelernt."""
    erw = g.get("erwartung") or ""
    if erw == "darf_aus":
        return {"art": "darf_aus", "text": "darf ausgeschaltet sein (von dir eingestellt)"}
    if erw == "pause":
        bis = g.get("pause_bis")
        if bis is None:
            return {"art": "pause", "text": "vorübergehend aus, bis es wieder da ist (von dir eingestellt)"}
        if now < bis:
            return {"art": "pause", "bis": bis, "text": "vorübergehend aus (von dir eingestellt)"}
    last = g.get("last_seen")
    if g["status"] == "online" or last is None or len(sessions) < 2:
        return None
    # Tagesrhythmus: An einem Vortag ging es etwa zur selben Uhrzeit aus und war danach eine Weile weg
    for a, b in zip(sessions, sessions[1:]):
        aus, zurueck = a["ende"], b["start"]
        pause = zurueck - aus
        if pause < 3600 or zurueck > last or last - aus < 20 * 3600:
            continue
        d = (last - aus) % 86400
        tage = round((last - aus) / 86400)
        bis = max(zurueck + tage * 86400, last + 3600) + TOLERANZ_S  # sonst um diese Uhrzeit wieder da
        if (d <= TOLERANZ_S or d >= 86400 - TOLERANZ_S) and now <= bis:
            return {"art": "tagesrhythmus", "aus": aus, "zurueck": zurueck, "bis": bis,
                    "text": "geht um diese Uhrzeit normalerweise aus (gelernt)"}
    return None


def ausfaelle(geraete: list[dict], anwesenheit: dict[str, float], now: float, offline_s: float,
              sessions: dict[str, list[dict]] | None = None) -> list[dict]:
    """Geräte, die normalerweise da sind (immer oder in festem Rhythmus), jetzt aber länger als üblich fehlen."""
    result = []
    online_nach_ip = {g["last_ip"]: g for g in geraete if g["status"] == "online" and g.get("last_ip")}
    for g in geraete:
        if g.get("ignored") or g["zufalls_mac"] or g["status"] not in ("offline", "schlafend"):
            continue
        if "erwartet_aus" in g:
            if g["erwartet_aus"]:
                continue
        elif erwartet_aus(g, (sessions or {}).get(g["mac"], []), now):
            continue
        last, first = g.get("last_seen"), g.get("first_seen")
        if last is None or first is None:
            continue
        beobachtet = last - max(first, now - FENSTER_S)
        if beobachtet < MIN_BEOBACHTET_S:
            continue
        anteil = min(1.0, anwesenheit.get(g["mac"], 0) / beobachtet)
        weg = now - last
        rhythmus = g.get("rhythmus_s")
        if anteil >= DAUERHAFT_AB:
            if weg < max(offline_s, 15 * 60):
                continue
            art, normal = "dauerhaft", f"Normalerweise ist es meistens erreichbar ({round(anteil * 100)} % der Zeit)."
        elif g.get("wiederkehrend") and rhythmus:
            if weg < max(2 * rhythmus, rhythmus + 3600, offline_s):
                continue
            art, normal = "rhythmus", f"Normalerweise meldet es sich etwa alle {_dauer(rhythmus)}."
        else:
            continue

        name, ip = anzeigename(g), g.get("last_ip") or ""
        neu = online_nach_ip.get(ip) if ip else None
        neu = neu if neu and neu["mac"] != g["mac"] else None
        art_fest = fest_art(g)
        if neu and art_fest in ("am_geraet", "unklar"):
            grund = (f"Seine feste IP {ip} benutzt inzwischen {anzeigename(neu)}. Wenn {name} wieder angeht, "
                     f"streiten sich beide um {ip}, deshalb ist es nicht erreichbar.")
            tun = (f"{anzeigename(neu)} in der FRITZ!Box eine andere IP reservieren und einmal neu verbinden "
                   f"(oder kurz vom Strom nehmen). Danach {name} einmal aus- und wieder einschalten. "
                   f"Dauerhaft: {name} auf eine feste IP außerhalb des automatischen Bereichs umziehen (Tab Empfehlungen).")
        elif g.get("in_fritz") and g.get("fritz_active"):
            grund = "Die FRITZ!Box meldet es noch als verbunden, aber es antwortet nicht. Es hängt vermutlich."
            tun = f"{name} einmal kurz vom Strom nehmen."
        elif g.get("in_fritz"):
            grund = "Auch die FRITZ!Box sieht es nicht mehr."
            tun = (f"Prüfen, ob {name} Strom hat. Bei WLAN-Geräten: Ist der Empfang am Standort gut genug, "
                   f"oder hängt es an einem Repeater, der aus ist?")
        else:
            grund, tun = "", f"Prüfen, ob {name} Strom hat und im Netz ist."
        if neu and art_fest not in ("am_geraet", "unklar"):
            grund += f" Seine letzte IP {ip} hat die FRITZ!Box inzwischen an {anzeigename(neu)} vergeben; es bekommt beim Wiederkommen eine neue."
        result.append({
            "key": f"ausfall:{g['mac']}", "kind": "ausfall", "severity": "ausfall", "art": art,
            "mac": g["mac"], "ip": ip, "other_mac": neu["mac"] if neu else "", "name": name,
            "seit": last, "anteil": round(anteil, 2),
            "titel": f"{name} ist ausgefallen",
            "text": f"{name} ({ip or 'ohne IP'}) ist nicht mehr erreichbar. {normal} {grund}".strip(),
            "empfehlung": tun,
        })
    result.sort(key=lambda x: -x["seit"])
    return result


# --------------------------------------------------------------- Empfehlungen
def empfehlungen(geraete: list[dict], plan: Netzplan, raster: list[dict], schritte: list[dict],
                 events: list[dict], now: float, vorgemerkt: dict[str, str] | None = None) -> list[dict]:
    """vorgemerkt: mac -> IP, die früher schon als Reservierungsziel vorgeschlagen wurde. Diese IPs bekommt kein
    anderes Gerät, denn vielleicht ist die Reservierung in der FRITZ!Box schon eingetragen, das Gerät hat sie
    aber noch nicht abgeholt (die FRITZ!Box meldet dann „IP schon vergeben“). Wird fortgeschrieben."""
    vorgemerkt = vorgemerkt if vorgemerkt is not None else {}
    """Pro Gerät höchstens eine konkrete Empfehlung: umziehen (mit Ziel-IP), reservieren oder prüfen."""
    result: list[dict] = []
    erledigt: set[str] = set()
    nach_mac = {g["mac"]: g for g in geraete}

    # 1) Umziehen: kommt aus dem Aufräum-Assistenten, damit Ziel-IPs dort und hier gleich sind
    for s in schritte:
        g = nach_mac.get(s.get("mac", ""))
        if not g:
            continue
        name, ip = anzeigename(g), g.get("last_ip", "")
        if s["typ"] == "shelly_ip":
            ziel = s["params"]["neu"]
            result.append(_e(g, "umziehen", ziel, f"{name}: feste IP {ip} → {ziel}",
                             "Geht automatisch: Tab Aufräumen → Ausführen.", True, s["id"],
                             "Feste IP am Gerät, mitten im automatischen Bereich der FRITZ!Box."))
        elif fest_art(g) == "am_geraet":
            ziel = s["params"].get("ziel")
            wie = (f"Am Gerät (Weboberfläche/App von {name}) die feste IP auf {ziel} ändern. Router/Gateway und DNS: "
                   f"{plan.router}, Netzmaske {plan.netz.netmask}." if ziel else
                   f"Am Gerät auf „automatisch/DHCP“ stellen und in der FRITZ!Box reservieren. {FRITZ_TIPP}")
            if ziel and ist_shelly(g) and (g.get("shelly_gen") or 1) < 2:
                wie = (f"Im Browser http://{ip} öffnen → „Internet & Security“ → „WiFi Mode – Client“ → "
                       f"„Set static IP address“: IP {ziel}, Netmask {plan.netz.netmask}, Gateway {plan.router}, "
                       f"DNS {plan.router} → „Save“. Danach ist {name} unter http://{ziel} erreichbar. "
                       f"Die Shelly-Integration in Home Assistant findet es von selbst wieder.")
            elif ziel:
                wie += f" Oder: am Gerät auf DHCP stellen und in der FRITZ!Box reservieren. {FRITZ_TIPP}"
            if g["status"] != "online":
                wie = f"Sobald {name} wieder erreichbar ist: " + wie[0].lower() + wie[1:]
            result.append(_e(g, "umziehen", ziel, f"{name}: feste IP {ip} → {ziel or 'DHCP + Reservierung'}", wie,
                             False, s["id"], "Feste IP am Gerät, mitten im automatischen Bereich der FRITZ!Box."))
        else:  # unklar
            result.append(_e(g, "pruefen", None, f"{name} ({ip}): in der FRITZ!Box nachsehen",
                             f"Ist bei {name} „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“ angehakt? "
                             f"Dann ist alles gut und du kannst es in der Geräteliste ignorieren. Wenn nicht, ist die IP am "
                             f"Gerät eingetragen: dort auf DHCP stellen und in der FRITZ!Box reservieren.",
                             False, s["id"], "Die FRITZ!Box meldet eine feste IP, das Add-on kann am Gerät nicht nachsehen."))
        erledigt.add(g["mac"])

    # 2) Reservieren: Geräte mit automatischer IP, deren IP schon gewechselt hat oder die regelmäßig schlafen
    wechsel: dict[str, int] = {}
    for e in events:
        if e["kind"] == "ip_wechsel" and e["ts"] >= now - WECHSEL_TAGE * 86400:
            wechsel[e["mac"]] = wechsel.get(e["mac"], 0) + 1
    verloren = {e["other_mac"] for e in events if e.get("active") and e["kind"] == "uebernahme"}
    fest_belegt = {g["last_ip"] for g in geraete if g.get("last_ip") and fest_art(g) in ("am_geraet", "unklar")
                   and g["status"] != "verschwunden"}
    online_ips = {g["last_ip"] for g in geraete if g.get("last_ip") and g["status"] == "online"}
    alle_ips = {g["last_ip"] for g in geraete if g.get("last_ip")}
    freie = [k["ip"] for k in raster if k["status"] == "nie_benutzt" and k["ip"] not in alle_ips
             and (k["zone"] == "reserviert" or plan.im_dhcp_pool(k["ip"]))]
    freie.sort(key=lambda ip: (plan.zone(ip) != "reserviert", _int(ip)))
    gesperrt = set(vorgemerkt.values())
    freie = [ip for ip in freie if ip not in gesperrt]
    for g in sorted(geraete, key=lambda x: _int(x["last_ip"]) if x.get("last_ip") else 0):
        if g["mac"] in erledigt or g.get("ignored") or g["zufalls_mac"] or g.get("altlast"):
            continue
        if fest_art(g) or g.get("address_source") == "static" or g.get("last_seen") is None:
            continue
        gruende = []
        if wechsel.get(g["mac"]):
            gruende.append(f"hat in den letzten {WECHSEL_TAGE} Tagen {wechsel[g['mac']]}-mal die IP gewechselt")
        if g["mac"] in verloren:
            gruende.append("seine bisherige IP hat ein anderes Gerät bekommen, während es schlief")
        if g["status"] == "online" and g.get("last_ip") in fest_belegt:
            gruende.append(f"sitzt auf {g['last_ip']}, die bei einem anderen Gerät (vermutlich) fest eingetragen ist")
        if g.get("wiederkehrend") and not gruende:
            gruende.append("schläft regelmäßig und kann dabei seine IP verlieren")
        dringend = bool(gruende)
        if not gruende:
            gruende.append("bekommt seine IP bisher automatisch. Mit Reservierung behält es sie immer, "
                           "auch nach Stromausfall oder langer Pause")
        name, ip = anzeigename(g), g.get("last_ip", "")
        eigene = ip and (g["status"] == "online" or ip not in online_ips)
        if ip and eigene and ip not in fest_belegt and plan.enthaelt(ip):
            ziel = ip
            wie = f"In der FRITZ!Box bei {name} „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“ anhaken. Es behält dann {ip}."
        else:
            alt = vorgemerkt.get(g["mac"])
            if alt and alt not in alle_ips - {ip}:
                ziel = alt                      # bei der früher vorgeschlagenen IP bleiben
            else:
                ziel = freie.pop(0) if freie else None
            if ziel:
                vorgemerkt[g["mac"]] = ziel
            grund_ip = (f"{ip} ist bei einem anderen Gerät (vermutlich) fest eingetragen" if ip in fest_belegt
                        else f"{ip} benutzt gerade ein anderes Gerät")
            wie = (f"{grund_ip}. In der FRITZ!Box bei {name} auf den Stift tippen, als IPv4-Adresse {ziel} eintragen und "
                   f"„immer die gleiche IPv4-Adresse zuweisen“ anhaken. Danach {name} einmal neu verbinden."
                   if ziel else f"{grund_ip}. In der FRITZ!Box eine freie IP für {name} reservieren. {FRITZ_TIPP}")
        e = _e(g, "reservieren", ziel, f"{name}: IP {ziel or ''} in der FRITZ!Box reservieren".replace("  ", " "),
               wie, False, None, "Es " + " und ".join(gruende) + ".")
        e["dringend"] = dringend
        result.append(e)

    # 3) Alte Einträge: nie gesehen, lange weg oder Handys mit privater MAC
    for g in geraete:
        if g["mac"] in erledigt or g.get("ignored") or not g.get("altlast"):
            continue
        if g["zufalls_mac"]:
            grund = "Handy/Tablet mit privater WLAN-Adresse, die sich regelmäßig ändert. Der alte Eintrag ist nur noch Ballast."
        elif g.get("last_seen") is None:
            grund = "Das Add-on hat es noch nie gesehen, die FRITZ!Box kennt es nur von früher."
        else:
            grund = f"Seit {_dauer(now - g['last_seen'])} nicht mehr im Netz."
        result.append(_e(g, "altlast", None, f"{anzeigename(g)} ({g.get('last_ip') or 'ohne IP'})",
                         "In der Übersicht ausblenden. In der FRITZ!Box kannst du den Eintrag unter Heimnetz → Netzwerk "
                         "→ Netzwerkverbindungen löschen (Mülleimer beim Gerät).", False, None, grund))
    rang = {"umziehen": 0, "reservieren": 1, "pruefen": 2, "altlast": 3}
    result.sort(key=lambda x: (rang[x["aktion"]], not x.get("dringend", True), _int(x["ip"]) if x["ip"] else 0))
    return result


def _e(g: dict, aktion: str, ziel: str | None, titel: str, wie: str, auto: bool, schritt: str | None, grund: str) -> dict:
    return {"mac": g["mac"], "name": anzeigename(g), "ip": g.get("last_ip", ""), "status": g["status"],
            "aktion": aktion, "ziel_ip": ziel, "titel": titel, "wie": wie, "auto": auto, "schritt_id": schritt,
            "grund": grund}
