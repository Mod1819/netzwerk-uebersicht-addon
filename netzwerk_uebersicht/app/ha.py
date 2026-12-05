"""Sensoren und Benachrichtigungen in Home Assistant über die Supervisor-API."""

from __future__ import annotations

import logging
import os

import requests

log = logging.getLogger(__name__)

TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")
BASIS = "http://supervisor/core/api"


def _post(pfad: str, daten: dict) -> bool:
    if not TOKEN:
        return False
    try:
        r = requests.post(f"{BASIS}{pfad}", json=daten, timeout=10,
                          headers={"Authorization": f"Bearer {TOKEN}"})
        if r.status_code >= 400:
            log.warning("HA %s -> %s %s", pfad, r.status_code, r.text[:200])
            return False
        return True
    except requests.RequestException as e:
        log.warning("HA nicht erreichbar: %s", e)
        return False


def sensoren_senden(stat: dict, konflikte: list[dict], naechste: dict, ausfaelle: list[dict] | None = None) -> None:
    ausfaelle = ausfaelle or []
    wichtige = [k for k in konflikte if k["severity"] in ("hoch", "mittel")]
    sensoren = {
        "sensor.netzwerk_geraete_online": (stat["online"], {
            "friendly_name": "Netzwerk Geräte online", "icon": "mdi:lan-connect", "unit_of_measurement": "Geräte",
            "wlan": stat["online_wlan"], "lan": stat["online_lan"]}),
        "sensor.netzwerk_geraete_schlafend": (stat["schlafend"], {
            "friendly_name": "Netzwerk Geräte schlafend", "icon": "mdi:sleep", "unit_of_measurement": "Geräte"}),
        "sensor.netzwerk_freie_ips": (stat["ips_frei"], {
            "friendly_name": "Netzwerk freie IPs", "icon": "mdi:ip-network-outline", "unit_of_measurement": "IPs",
            "nie_benutzt": stat["ips_nie_benutzt"],
            "naechste_statisch": naechste.get("statisch"),
            "naechste_reserviert": naechste.get("reserviert")}),
        "sensor.netzwerk_ip_konflikte": (stat["konflikte"], {
            "friendly_name": "Netzwerk IP-Konflikte", "icon": "mdi:alert-network",
            "unit_of_measurement": "Konflikte",
            "konflikte": [k["text"] for k in wichtige][:20]}),
        "sensor.netzwerk_ausfaelle": (len(ausfaelle), {
            "friendly_name": "Netzwerk Ausfälle", "icon": "mdi:lan-disconnect", "unit_of_measurement": "Geräte",
            "geraete": [f"{a['name']} ({a['ip']})" for a in ausfaelle][:30]}),
    }
    for entity, (wert, attrs) in sensoren.items():
        _post(f"/states/{entity}", {"state": wert, "attributes": attrs})
    _post("/states/binary_sensor.netzwerk_ip_konflikt", {
        "state": "on" if wichtige else "off",
        "attributes": {"friendly_name": "Netzwerk IP-Konflikt", "device_class": "problem"},
    })


def dienst_aufrufen(dienst: str, nachricht: str) -> bool:
    """Beliebiger HA-Dienst mit Feld 'message', z. B. 'rest_command.telegram_daniel' oder 'telegram_bot.send_message'."""
    dienst = (dienst or "").strip()
    if "." not in dienst:
        return False
    domain, name = dienst.split(".", 1)
    return _post(f"/services/{domain}/{name}", {"message": nachricht})


def benachrichtigen(dienst: str, titel: str, text: str) -> None:
    """dienst z. B. 'notify.mobile_app_handy' oder nur 'mobile_app_handy'."""
    dienst = (dienst or "").strip()
    if not dienst:
        return
    name = dienst.split(".", 1)[1] if dienst.startswith("notify.") else dienst
    _post(f"/services/notify/{name}", {"title": titel, "message": text})
