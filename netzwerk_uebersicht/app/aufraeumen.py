"""Aufräum-Assistent: plant Schritte gegen IP-Konflikte und führt sie nur nach Bestätigung aus.

Was automatisch geht:
- DHCP-Bereich der FRITZ!Box verkleinern (TR-064, LANHostConfigManagement:SetAddressRange)
- Shellys (Gen1 und Gen2+) über ihre lokale Schnittstelle auf eine neue feste IP außerhalb des DHCP-Bereichs setzen

Was nicht automatisch geht (wird als Anleitung angezeigt):
- „Immer die gleiche IPv4-Adresse zuweisen“ in der FRITZ!Box (dafür gibt es keine TR-064-Funktion)
- Geräte, die keine Shellys sind
"""

from __future__ import annotations

import ipaddress
import logging
import time

import requests
from requests.auth import HTTPDigestAuth

from analyse import FRITZ_TIPP, anzeigename, fest_art
from netzplan import Netzplan, parse_bereich

log = logging.getLogger(__name__)


def _int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def ist_shelly(g: dict) -> bool:
    text = f"{g.get('name', '')} {g.get('vendor', '')} {g.get('custom_name', '')}".lower()
    return "shelly" in text or "allterco" in text


def freie_ziele(raster: list[dict], geraete: list[dict], von: str, bis: str) -> list[str]:
    """Nie benutzte Adressen im Zielbereich, die auch kein bekanntes Gerät als letzte IP hat."""
    belegt = {g.get("last_ip") for g in geraete if g.get("last_ip")}
    a, b = _int(von), _int(bis)
    return [k["ip"] for k in raster
            if a <= _int(k["ip"]) <= b and k["status"] == "nie_benutzt" and k["ip"] not in belegt and k["zone"] != "router"]


def ziel_aufteilung(geraete: list[dict], plan: Netzplan, vorschlag: dict | None) -> dict | None:
    """Vorschlag nutzen, sonst (DHCP-Bereich ist schon klein genug) den Bereich oberhalb des Pools als festen Bereich."""
    if vorschlag:
        return vorschlag
    if len(plan.dhcp_pool) != 1:
        return None
    start, ende = plan.dhcp_pool[0]
    letzter = int(plan.netz.broadcast_address) - 1
    if ende >= letzter:
        return None
    ip = lambda n: str(ipaddress.IPv4Address(n))  # noqa: E731
    umziehen = [{"name": anzeigename(g), "ip": g["last_ip"], "mac": g["mac"]} for g in geraete
                if fest_art(g) in ("am_geraet", "unklar") and g.get("last_ip") and plan.im_dhcp_pool(g["last_ip"])
                and g["status"] != "verschwunden" and not g.get("ignored")]
    umziehen.sort(key=lambda x: _int(x["ip"]))
    return {"dhcp_von": ip(start), "dhcp_bis": ip(ende), "fest_von": ip(ende + 1), "fest_bis": ip(letzter),
            "umziehen": umziehen}


def schritte(geraete: list[dict], plan: Netzplan, raster: list[dict], vorschlag: dict | None) -> list[dict]:
    """Alle offenen Schritte. Erledigtes verschwindet beim nächsten Scan von selbst."""
    result: list[dict] = []
    vorschlag = ziel_aufteilung(geraete, plan, vorschlag)
    if not vorschlag:
        return result
    fest_von, fest_bis = vorschlag["fest_von"], vorschlag["fest_bis"]

    # 0) Bereich für feste IPs im Add-on passend zur FRITZ!Box setzen
    soll = parse_bereich(f"{fest_von}-{fest_bis}")
    aktuell = plan.dhcp_pool[0] if plan.dhcp_pool else None
    pool_ok = aktuell == (_int(vorschlag["dhcp_von"]), _int(vorschlag["dhcp_bis"]))
    if plan.statisch != soll and pool_ok:  # sonst erledigt das der DHCP-Schritt mit
        result.append({
            "id": "plan_anpassen", "art": "auto", "typ": "plan_anpassen",
            "titel": f"Bereich für feste IPs im Add-on auf {fest_von} – {fest_bis} setzen",
            "aenderung": f"Das Add-on merkt sich {fest_von} – {fest_bis} als deinen Bereich für feste IPs "
                         f"(bisher: {', '.join(f'{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}' for a, b in plan.statisch) or 'keiner'}). "
                         f"An Geräten und an der FRITZ!Box ändert sich dabei nichts.",
            "folgen": "Die Warnung oben zur Überschneidung verschwindet, und „nächste freie IP für ein festes Gerät“ "
                      "zeigt passende Adressen.",
            "params": {"bereich": f"{fest_von}-{fest_bis}"},
        })

    # 1) DHCP-Bereich verkleinern
    aktuell = plan.dhcp_pool[0] if plan.dhcp_pool else None
    ziel = (_int(vorschlag["dhcp_von"]), _int(vorschlag["dhcp_bis"]))
    if aktuell and aktuell != ziel:
        result.append({
            "id": "dhcp_bereich", "art": "auto", "typ": "dhcp_bereich",
            "titel": f"DHCP-Bereich der FRITZ!Box auf {vorschlag['dhcp_von']} – {vorschlag['dhcp_bis']} verkleinern",
            "aenderung": f"Die FRITZ!Box verteilt danach automatische IPs nur noch von {vorschlag['dhcp_von']} bis "
                         f"{vorschlag['dhcp_bis']}. Alles ab {fest_von} ist für feste IPs frei.",
            "folgen": f"Geräte mit automatischer IP oberhalb von {vorschlag['dhcp_bis']} bekommen bei der nächsten "
                      f"Verlängerung von selbst eine neue IP. Feste IPs ab {fest_von} liegen danach außerhalb und "
                      f"sind sicher.",
            "params": {"von": vorschlag["dhcp_von"], "bis": vorschlag["dhcp_bis"]},
        })

    # 2) Feste IPs unterhalb des neuen Bereichs: Shellys automatisch, Rest per Anleitung
    ziele = freie_ziele(raster, geraete, fest_von, fest_bis)
    for u in vorschlag.get("umziehen", []):
        g = next((x for x in geraete if x["mac"] == u["mac"]), None)
        if not g:
            continue
        name = anzeigename(g)
        art = fest_art(g)
        if art == "reserviert" or g.get("ignored") or g.get("altlast"):
            continue
        if art == "am_geraet" and ist_shelly(g) and (g.get("shelly_gen") or 0) >= 2 and g["status"] == "online" and ziele:
            neu = ziele.pop(0)
            result.append({
                "id": f"shelly:{g['mac']}", "art": "auto", "typ": "shelly_ip", "mac": g["mac"],
                "titel": f"{name}: feste IP {g['last_ip']} → {neu}",
                "aenderung": f"Das Add-on stellt bei {name} über die Shelly-Schnittstelle die feste IP von "
                             f"{g['last_ip']} auf {neu} um. Router und DNS bleiben gleich ({plan.router}).",
                "folgen": f"{name} ist danach unter {neu} erreichbar. Die Shelly-Integration in Home Assistant "
                          f"findet es normalerweise von selbst unter der neuen IP wieder. Automationen oder Skripte, "
                          f"in denen {g['last_ip']} fest eingetragen ist, musst du anpassen.",
                "params": {"alt": g["last_ip"], "neu": neu},
            })
        else:
            if art == "unklar":
                grund = "das Add-on nicht nachsehen kann, ob die IP am Gerät oder in der FRITZ!Box festgelegt ist"
            elif g["status"] != "online":
                grund = "es gerade offline ist"
            elif not ist_shelly(g):
                grund = "es kein Shelly ist"
            elif (g.get("shelly_gen") or 0) < 2:
                grund = "ältere Shellys (1. Generation) die Änderung über die Schnittstelle nicht zuverlässig annehmen"
            else:
                grund = "keine freie Ziel-IP mehr da ist"
            ziel = ziele.pop(0) if art == "am_geraet" and ziele else None
            result.append({
                "id": f"manuell:{g['mac']}", "art": "manuell", "typ": "anleitung", "mac": g["mac"],
                "titel": f"{name} ({g['last_ip']}) von Hand umstellen",
                "aenderung": f"Das geht nicht automatisch, weil {grund}. Am einfachsten: Bei {name} die IP-Einstellung "
                             f"auf „automatisch/DHCP“ stellen und die IP in der FRITZ!Box reservieren. {FRITZ_TIPP} "
                             f"Alternativ am Gerät eine freie feste IP ab {fest_von} eintragen"
                             + (f", für {name} vorgesehen: {ziel}." if ziel else "."),
                "folgen": "",
                "params": {"ziel": ziel} if ziel else {},
            })
    return result


# --------------------------------------------------------------------- Shelly
class ShellyFehler(Exception):
    pass


def _mac_kurz(mac: str) -> str:
    return mac.replace(":", "").upper()


def shelly_info(ip: str, timeout: float = 5) -> dict:
    try:
        r = requests.get(f"http://{ip}/shelly", timeout=timeout)
        r.raise_for_status()
        return r.json()
    except (requests.RequestException, ValueError) as e:
        raise ShellyFehler(f"Shelly unter {ip} antwortet nicht ({e.__class__.__name__}).")


def shelly_umstellen(mac: str, alt: str, neu: str, router: str, netzmaske: str, passwort: str = "",
                     warten_s: float = 60) -> str:
    """Setzt eine neue feste IP und prüft, ob das Gerät danach unter der neuen IP antwortet."""
    info = shelly_info(alt)
    if _mac_kurz(info.get("mac", "")) != _mac_kurz(mac):
        raise ShellyFehler(f"Unter {alt} antwortet ein anderes Gerät (MAC {info.get('mac')}). Abgebrochen, nichts geändert.")
    gen = int(info.get("gen", 1) or 1)
    try:
        if gen >= 2:
            auth = HTTPDigestAuth("admin", passwort) if info.get("auth_en") else None
            if info.get("auth_en") and not passwort:
                raise ShellyFehler("Der Shelly ist mit Passwort geschützt. Bitte 'shelly_passwort' in der Konfiguration "
                                   "eintragen oder von Hand umstellen.")
            cfg = requests.post(f"http://{alt}/rpc/WiFi.GetConfig", json={"id": 1}, auth=auth, timeout=8)
            cfg.raise_for_status()
            wifi = cfg.json()
            wifi = wifi.get("result", wifi)
            # Das Profil nehmen, über das der Shelly gerade verbunden ist (sta, sonst sta1)
            profil = "sta"
            if wifi.get("sta1", {}).get("enable") and wifi.get("sta1", {}).get("ip") == alt:
                profil = "sta1"
            body = {"id": 1, "method": "WiFi.SetConfig", "params": {"config": {profil: {
                "ipv4mode": "static", "ip": neu, "netmask": netzmaske, "gw": router, "nameserver": router}}}}
            r = requests.post(f"http://{alt}/rpc", json=body, auth=auth, timeout=8)
            r.raise_for_status()
            antwort = r.json().get("result", {})
            if antwort.get("restart_required"):
                try:
                    requests.post(f"http://{alt}/rpc", json={"id": 2, "method": "Shelly.Reboot"}, auth=auth, timeout=5)
                except requests.RequestException:
                    pass
        else:
            raise ShellyFehler("Ältere Shellys (1. Generation) nehmen die Änderung über die Schnittstelle nicht "
                               "zuverlässig an. Bitte im Shelly-Webinterface unter Internet & Security → WiFi Client "
                               "von Hand umstellen.")
    except requests.HTTPError as e:
        if e.response is not None and e.response.status_code == 401:
            raise ShellyFehler("Passwort falsch oder fehlt (401). Nichts geändert.")
        raise ShellyFehler(f"Shelly hat die Änderung abgelehnt: {e}")
    except requests.RequestException as e:
        raise ShellyFehler(f"Verbindung zum Shelly abgebrochen: {e.__class__.__name__}")

    ende = time.time() + warten_s
    while time.time() < ende:
        time.sleep(3)
        try:
            if _mac_kurz(shelly_info(neu, timeout=3).get("mac", "")) == _mac_kurz(mac):
                return f"Erledigt: antwortet jetzt unter {neu}."
        except ShellyFehler:
            continue
    raise ShellyFehler(f"Einstellung gesendet, aber das Gerät antwortet nach {int(warten_s)} s noch nicht unter {neu}. "
                       f"Bitte in ein paar Minuten nachsehen. Falls es gar nicht mehr auftaucht: Shelly kurz vom Strom "
                       f"nehmen, er startet dann mit der neuen IP.")


# ------------------------------------------------------------------ FRITZ!Box
def dhcp_bereich_setzen(fritz, von: str, bis: str) -> str:
    fc = fritz._verbindung()
    try:
        fc.call_action("LANHostConfigManagement1", "SetAddressRange", NewMinAddress=von, NewMaxAddress=bis)
    except Exception as e:
        raise ShellyFehler(f"Die FRITZ!Box hat das Ändern abgelehnt ({e}). Bitte von Hand einstellen: Heimnetz → "
                           f"Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen, DHCP-Bereich {von} bis {bis}.")
    neu = fritz.dhcp_bereich()
    if neu and tuple(neu) == (von, bis):
        return f"Erledigt: Die FRITZ!Box verteilt jetzt {von} bis {bis}."
    raise ShellyFehler(f"Befehl gesendet, die FRITZ!Box meldet aber {neu}. Bitte in der FRITZ!Box nachsehen.")
