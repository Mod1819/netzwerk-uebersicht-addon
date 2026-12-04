"""Fragt Geräte selbst, wie ihre IP eingestellt ist. Die FRITZ!Box meldet „Static“ sowohl für
Reservierungen („immer die gleiche IP“) als auch für am Gerät eingetragene feste IPs."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor

import requests

log = logging.getLogger(__name__)


def shelly_ip_modus(ip: str, timeout: float = 3) -> dict | None:
    """{'modus': 'dhcp'|'static', 'gen': 1|2|3|4, 'mac': 'AABB…'} oder None, wenn kein Shelly antwortet."""
    try:
        info = requests.get(f"http://{ip}/shelly", timeout=timeout).json()
    except (requests.RequestException, ValueError):
        return None
    if not isinstance(info, dict) or "mac" not in info:
        return None
    gen = int(info.get("gen", 1) or 1)
    try:
        if gen >= 2:
            if info.get("auth_en"):
                return {"modus": "", "gen": gen, "mac": info["mac"]}
            r = requests.post(f"http://{ip}/rpc", json={"id": 1, "method": "WiFi.GetConfig"}, timeout=timeout)
            cfg = r.json().get("result", {})
            sta = cfg.get("sta", {})
            if cfg.get("sta1", {}).get("enable") and cfg.get("sta1", {}).get("ip") == ip:
                sta = cfg["sta1"]
            modus = sta.get("ipv4mode", "")
        else:
            if info.get("auth"):
                return {"modus": "", "gen": gen, "mac": info["mac"]}
            modus = requests.get(f"http://{ip}/settings/sta", timeout=timeout).json().get("ipv4_method", "")
    except (requests.RequestException, ValueError, AttributeError):
        return {"modus": "", "gen": gen, "mac": info["mac"]}
    return {"modus": modus if modus in ("dhcp", "static") else "", "gen": gen, "mac": info["mac"]}


def pruefen(kandidaten: list[dict], abfrage=shelly_ip_modus) -> dict[str, dict]:
    """kandidaten: Geräte mit mac und last_ip. Ergebnis: mac -> Antwort (nur wenn die MAC passt)."""
    ergebnis: dict[str, dict] = {}

    def eins(g):
        a = abfrage(g["last_ip"])
        if a and a["mac"].replace(":", "").upper() == g["mac"].replace(":", "").upper():
            return g["mac"], a
        return g["mac"], None

    with ThreadPoolExecutor(max_workers=10) as pool:
        for mac, a in pool.map(eins, kandidaten):
            if a:
                ergebnis[mac] = a
    return ergebnis
