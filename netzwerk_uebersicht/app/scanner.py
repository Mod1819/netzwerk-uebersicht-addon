"""Datenquellen: ARP-Scan im lokalen Netz und Geräteliste der FRITZ!Box (TR-064)."""

from __future__ import annotations

import ipaddress
import logging
import re
import subprocess

from store import Beobachtung

log = logging.getLogger(__name__)

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


# --------------------------------------------------------------------- System
def standard_interface() -> tuple[str, str]:
    """(Interface, Gateway) der Standardroute, z. B. ('enp0s18', '192.168.0.1')."""
    try:
        out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return "", ""
    m = re.search(r"default via (\S+) dev (\S+)", out)
    return (m.group(2), m.group(1)) if m else ("", "")


def interface_netz(interface: str) -> ipaddress.IPv4Interface | None:
    """IP und Netz des Interfaces, z. B. 192.168.0.178/24."""
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", interface],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", out)
    return ipaddress.IPv4Interface(m.group(1)) if m else None


def interface_mac(interface: str) -> str:
    try:
        with open(f"/sys/class/net/{interface}/address") as f:
            return f.read().strip().lower()
    except OSError:
        return ""


# ------------------------------------------------------------------- ARP-Scan
def parse_arp_scan(text: str) -> list[tuple[str, str, str]]:
    """Zeilen 'IP<TAB>MAC<TAB>Hersteller' -> [(ip, mac, hersteller)], Duplikate bleiben erhalten."""
    result = []
    for zeile in text.splitlines():
        teile = zeile.split("\t")
        if len(teile) < 2:
            continue
        ip, mac = teile[0].strip(), teile[1].strip().lower()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if not MAC_RE.match(mac):
            continue
        vendor = teile[2].strip() if len(teile) > 2 else ""
        vendor = re.sub(r"\s*\(DUP: \d+\)\s*$", "", vendor)
        if vendor.startswith("(Unknown"):
            vendor = ""
        result.append((ip, mac, vendor))
    return result


def arp_scan(interface: str, netz: str) -> list[tuple[str, str, str]]:
    cmd = ["arp-scan", "--interface", interface, "--retry", "3", "--plain", netz]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise RuntimeError("arp-scan ist nicht installiert")
    except subprocess.TimeoutExpired:
        raise RuntimeError("arp-scan hat zu lange gebraucht")
    if p.returncode != 0:
        raise RuntimeError(f"arp-scan fehlgeschlagen: {(p.stderr or p.stdout).strip()[:300]}")
    return parse_arp_scan(p.stdout)


def arp_doppelte(treffer: list[tuple[str, str, str]]) -> dict[str, set]:
    nach_ip: dict[str, set] = {}
    for ip, mac, _ in treffer:
        nach_ip.setdefault(ip, set()).add(mac)
    return {ip: macs for ip, macs in nach_ip.items() if len(macs) > 1}


# ------------------------------------------------------------------ FRITZ!Box
def _interface_typ(wert: str) -> str:
    w = (wert or "").lower()
    if "802.11" in w or "wlan" in w or "wifi" in w:
        return "wlan"
    if "ethernet" in w or "lan" in w:
        return "lan"
    return ""


def _quelle(wert: str) -> str:
    w = (wert or "").lower()
    if w == "dhcp":
        return "dhcp"
    if w == "static":
        return "static"
    return ""


def fritz_normalisieren(hosts: list[dict]) -> list[Beobachtung]:
    """Antwort von FritzHosts.get_hosts_info() -> Beobachtungen."""
    result = []
    for h in hosts:
        mac = (h.get("mac") or "").lower()
        if not MAC_RE.match(mac):
            continue
        result.append(Beobachtung(
            mac=mac,
            ip=h.get("ip") or "",
            online=bool(h.get("status")),
            name=h.get("name") or "",
            interface=_interface_typ(h.get("interface_type", "")),
            address_source=_quelle(h.get("address_source", "")),
            in_fritz=True,
            fritz_online=bool(h.get("status")),
            quellen={"fritz"},
        ))
    return result


class Fritz:
    def __init__(self, host: str, user: str, password: str):
        self.host, self.user, self.password = host, user, password
        self._fc = None

    def _verbindung(self):
        if self._fc is None:
            from fritzconnection import FritzConnection
            self._fc = FritzConnection(address=self.host, user=self.user or None,
                                       password=self.password, timeout=15, use_cache=True,
                                       cache_directory="/data")
        return self._fc

    def hosts(self) -> list[Beobachtung]:
        from fritzconnection.lib.fritzhosts import FritzHosts
        try:
            fh = FritzHosts(fc=self._verbindung())
            return fritz_normalisieren(fh.get_hosts_info())
        except Exception:
            self._fc = None
            raise

    def dhcp_bereich(self) -> tuple[str, str] | None:
        """(erste, letzte) Adresse des DHCP-Pools, falls die FRITZ!Box sie verrät."""
        try:
            info = self._verbindung().call_action("LANHostConfigManagement1", "GetInfo")
        except Exception as e:  # nicht jede Box/jeder Benutzer darf das lesen
            log.info("DHCP-Bereich nicht lesbar: %s", e)
            return None
        a, b = info.get("NewMinAddress"), info.get("NewMaxAddress")
        if a and b and info.get("NewDHCPServerEnable", True):
            return a, b
        return None


# -------------------------------------------------------------- Zusammenführen
def zusammenfuehren(arp: list[tuple[str, str, str]], fritz: list[Beobachtung]) -> list[Beobachtung]:
    """ARP-Treffer zählen als online; die FRITZ!Box liefert Name, WLAN/LAN und DHCP/statisch.

    Antwortet eine MAC für mehrere IPs (z. B. Sonos, Repeater mit MAC-Umsetzung), gilt die IP, die auch die
    FRITZ!Box kennt. Alle IPs landen in alle_ips, damit das Gedächtnis keinen IP-Wechsel daraus macht."""
    nach_mac: dict[str, Beobachtung] = {b.mac: b for b in fritz}
    fritz_ip = {b.mac: b.ip for b in fritz if b.ip}
    for ip, mac, vendor in arp:
        b = nach_mac.get(mac)
        if b is None:
            b = nach_mac[mac] = Beobachtung(mac=mac)
        b.alle_ips.add(ip)
        if "arp" not in b.quellen:
            b.ip = ip
        if fritz_ip.get(mac) == ip:
            b.ip = ip
        b.online = True
        if vendor and not b.vendor:
            b.vendor = vendor
        b.quellen.add("arp")
    return list(nach_mac.values())
