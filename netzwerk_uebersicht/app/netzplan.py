"""IP-Plan: Netz, Bereiche (statisch / reserviert / DHCP-Pool) und Hilfsfunktionen."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


def parse_bereich(text: str) -> list[tuple[int, int]]:
    """'192.168.0.2-192.168.0.49, 192.168.0.250' -> Liste von (start, ende) als int.

    Leerer Text -> leere Liste. Ungültige Teile werfen ValueError.
    """
    result: list[tuple[int, int]] = []
    for teil in (text or "").replace(";", ",").split(","):
        teil = teil.strip()
        if not teil:
            continue
        if "-" in teil:
            a, b = (x.strip() for x in teil.split("-", 1))
            start = int(ipaddress.IPv4Address(a))
            # Kurzform "192.168.0.2-49"
            if "." not in b:
                b = a.rsplit(".", 1)[0] + "." + b
            ende = int(ipaddress.IPv4Address(b))
        else:
            start = ende = int(ipaddress.IPv4Address(teil))
        if ende < start:
            start, ende = ende, start
        result.append((start, ende))
    return result


def _in(bereiche: list[tuple[int, int]], ip: int) -> bool:
    return any(a <= ip <= b for a, b in bereiche)


@dataclass
class Netzplan:
    netz: ipaddress.IPv4Network
    router: str = ""
    statisch: list[tuple[int, int]] = field(default_factory=list)
    reserviert: list[tuple[int, int]] = field(default_factory=list)
    dhcp_pool: list[tuple[int, int]] = field(default_factory=list)

    def hosts(self) -> list[str]:
        return [str(h) for h in self.netz.hosts()]

    def enthaelt(self, ip: str) -> bool:
        try:
            return ipaddress.IPv4Address(ip) in self.netz
        except ValueError:
            return False

    def zone(self, ip: str) -> str:
        """'router', 'dhcp', 'statisch', 'reserviert' oder '' (nicht eingeplant)."""
        if ip == self.router:
            return "router"
        n = int(ipaddress.IPv4Address(ip))
        if _in(self.statisch, n):
            return "statisch"
        if _in(self.reserviert, n):
            return "reserviert"
        if _in(self.dhcp_pool, n):
            return "dhcp"
        return ""

    def im_dhcp_pool(self, ip: str) -> bool:
        try:
            return _in(self.dhcp_pool, int(ipaddress.IPv4Address(ip)))
        except ValueError:
            return False

    def ueberschneidungen(self) -> list[str]:
        """Warnt, wenn der statische oder reservierte Bereich im DHCP-Pool liegt."""
        warnungen = []
        # Reservierungen dürfen im DHCP-Bereich liegen: die FRITZ!Box kennt sie und hält sie frei.
        for name, bereiche in (("statische", self.statisch),):
            for a, b in bereiche:
                for pa, pb in self.dhcp_pool:
                    if a <= pb and pa <= b:
                        warnungen.append(
                            f"Dein Bereich für feste IPs ({ipaddress.IPv4Address(a)} – {ipaddress.IPv4Address(b)}) "
                            f"überschneidet sich mit dem DHCP-Bereich der FRITZ!Box "
                            f"({ipaddress.IPv4Address(pa)} – {ipaddress.IPv4Address(pb)}). Siehe Vorschlag im Tab IP-Plan."
                        )
        return warnungen

    def als_dict(self) -> dict:
        def fmt(bereiche):
            return [[str(ipaddress.IPv4Address(a)), str(ipaddress.IPv4Address(b))] for a, b in bereiche]

        return {
            "netz": str(self.netz),
            "router": self.router,
            "statisch": fmt(self.statisch),
            "reserviert": fmt(self.reserviert),
            "dhcp_pool": fmt(self.dhcp_pool),
            "warnungen": self.ueberschneidungen(),
        }


def ist_zufalls_mac(mac: str) -> bool:
    """Lokal verwaltete MAC (z. B. private WLAN-Adresse bei Handys)."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False
