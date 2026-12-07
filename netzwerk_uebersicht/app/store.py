"""SQLite-Gedächtnis: Geräte, IP-Historie und Ereignisse."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass, field

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac            TEXT PRIMARY KEY,
    name           TEXT DEFAULT '',
    custom_name    TEXT DEFAULT '',
    vendor         TEXT DEFAULT '',
    first_seen     REAL,
    last_seen      REAL,
    last_ip        TEXT DEFAULT '',
    interface      TEXT DEFAULT '',
    address_source TEXT DEFAULT '',
    sessions       INTEGER DEFAULT 0,
    gap_sum        REAL DEFAULT 0,
    gap_count      INTEGER DEFAULT 0,
    in_fritz       INTEGER DEFAULT 0,
    ignored        INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ip_history (
    ip         TEXT,
    mac        TEXT,
    first_seen REAL,
    last_seen  REAL,
    PRIMARY KEY (ip, mac)
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT,
    ts          REAL,
    kind        TEXT,
    severity    TEXT,
    ip          TEXT DEFAULT '',
    mac         TEXT DEFAULT '',
    other_mac   TEXT DEFAULT '',
    text        TEXT,
    active      INTEGER DEFAULT 1,
    resolved_ts REAL
);
CREATE INDEX IF NOT EXISTS idx_events_key ON events(key, active);
CREATE TABLE IF NOT EXISTS sessions (
    mac   TEXT,
    start REAL,
    ende  REAL
);
CREATE INDEX IF NOT EXISTS idx_sessions_mac ON sessions(mac, ende);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


@dataclass
class Beobachtung:
    """Was ein Durchlauf über ein Gerät weiß (aus ARP-Scan und/oder FRITZ!Box)."""

    mac: str
    ip: str = ""
    online: bool = False
    name: str = ""
    vendor: str = ""
    interface: str = ""        # 'wlan', 'lan' oder ''
    address_source: str = ""   # 'dhcp', 'static' oder ''
    in_fritz: bool = False
    fritz_online: bool = False  # meldet die FRITZ!Box das Gerät als verbunden?
    alle_ips: set = field(default_factory=set)  # alle IPs, für die diese MAC im ARP-Scan geantwortet hat
    quellen: set = field(default_factory=set)


class Store:
    def __init__(self, path: str = "/data/netzwerk.db"):
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        # Spalten, die nach 0.1.0 dazugekommen sind
        vorhanden = {r["name"] for r in self.db.execute("PRAGMA table_info(devices)")}
        for spalte, typ in (("fritz_active", "INTEGER DEFAULT 0"), ("arp_last", "REAL"),
                            ("ip_modus", "TEXT DEFAULT ''"), ("ip_modus_ts", "REAL"), ("shelly_gen", "INTEGER"),
                            ("erwartung", "TEXT DEFAULT ''"), ("pause_bis", "REAL"), ("ip_bestaetigt", "TEXT DEFAULT ''")):
            if spalte not in vorhanden:
                self.db.execute(f"ALTER TABLE devices ADD COLUMN {spalte} {typ}")
        self.db.commit()

    # ------------------------------------------------------------------ Geräte
    def devices(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM devices")]

    def device(self, mac: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
            return dict(r) if r else None

    def set_device(self, mac: str, custom_name: str | None = None, ignored: bool | None = None,
                   erwartung: str | None = None, pause_bis: float | None = None,
                   ip_bestaetigt: str | None = None) -> bool:
        """erwartung: '' = überwachen, 'darf_aus' = darf ausgeschaltet sein, 'pause' = vorübergehend aus
        (bis pause_bis oder, wenn None, bis es wieder online ist)."""
        with self._lock:
            if not self.device(mac):
                return False
            if ip_bestaetigt is not None:
                if ip_bestaetigt not in ("", "reserviert", "am_geraet"):
                    return False
                self.db.execute("UPDATE devices SET ip_bestaetigt=? WHERE mac=?", (ip_bestaetigt, mac))
            if erwartung is not None:
                if erwartung not in ("", "darf_aus", "pause"):
                    return False
                self.db.execute("UPDATE devices SET erwartung=?, pause_bis=? WHERE mac=?",
                                (erwartung, pause_bis if erwartung == "pause" else None, mac))
            if custom_name is not None:
                self.db.execute("UPDATE devices SET custom_name=? WHERE mac=?", (custom_name.strip()[:80], mac))
            if ignored is not None:
                self.db.execute("UPDATE devices SET ignored=? WHERE mac=?", (1 if ignored else 0, mac))
            self.db.commit()
            return True

    def sessions(self, mac: str, seit: float) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(
                "SELECT start, ende FROM sessions WHERE mac=? AND ende >= ? ORDER BY start", (mac, seit))]

    def meta_get(self, key: str, standard: str = "") -> str:
        with self._lock:
            r = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return r["value"] if r else standard

    def meta_set(self, key: str, wert: str) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, wert))
            self.db.commit()

    def alle_sessions(self, seit: float) -> dict[str, list[dict]]:
        with self._lock:
            result: dict[str, list[dict]] = {}
            for r in self.db.execute("SELECT mac, start, ende FROM sessions WHERE ende >= ? ORDER BY start", (seit,)):
                result.setdefault(r["mac"], []).append({"start": r["start"], "ende": r["ende"]})
            return result

    def anwesenheit(self, seit: float) -> dict[str, float]:
        """Sekunden online pro MAC seit einem Zeitpunkt (aus den Sitzungen)."""
        with self._lock:
            return {r["mac"]: r["s"] or 0 for r in self.db.execute(
                "SELECT mac, SUM(ende - MAX(start, ?)) AS s FROM sessions WHERE ende >= ? GROUP BY mac", (seit, seit))}

    def events_fuer(self, mac: str, limit: int = 50) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM events WHERE mac=? OR other_mac LIKE ? ORDER BY ts DESC LIMIT ?",
                (mac, f"%{mac}%", limit))]

    def set_ip_modus(self, mac: str, modus: str, gen: int | None, now: float) -> None:
        with self._lock:
            self.db.execute("UPDATE devices SET ip_modus=?, shelly_gen=?, ip_modus_ts=? WHERE mac=?",
                            (modus, gen, now, mac))
            self.db.commit()

    def ip_history(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM ip_history")]

    def apply(self, beobachtungen: list[Beobachtung], now: float, offline_nach_s: float) -> list[dict]:
        """Übernimmt einen Durchlauf. Gibt Info-Ereignisse zurück (neues Gerät, IP-Wechsel)."""
        infos: list[dict] = []
        with self._lock:
            r = self.db.execute("SELECT value FROM meta WHERE key='letzter_scan'").fetchone()
            letzter_scan = float(r["value"]) if r else None
            for b in beobachtungen:
                mac = b.mac.lower()
                alt = self.device(mac)
                if alt is None:
                    self.db.execute(
                        "INSERT INTO devices (mac, first_seen) VALUES (?, ?)",
                        (mac, now if b.online else None),
                    )
                    alt = self.device(mac)
                    if b.online and letzter_scan is not None:  # beim allerersten Scan ist alles neu
                        infos.append({
                            "kind": "neues_geraet", "mac": mac, "ip": b.ip,
                            "text": f"Neues Gerät {b.name or b.vendor or mac} mit {b.ip or 'unbekannter IP'}",
                        })

                upd: dict = {}
                if (b.address_source == "static" and alt["address_source"] == "dhcp" and b.ip == alt["last_ip"]
                        and alt["ip_modus"] != "static" and not alt["ip_bestaetigt"]):
                    upd["ip_bestaetigt"] = "reserviert"  # FRITZ!Box: dhcp -> fest bei gleicher IP = Reservierung angehakt
                for feld in ("name", "vendor", "interface", "address_source"):
                    wert = getattr(b, feld)
                    if wert:
                        upd[feld] = wert
                if b.in_fritz:
                    upd["in_fritz"] = 1
                    upd["fritz_active"] = 1 if b.fritz_online else 0
                if "arp" in b.quellen:
                    upd["arp_last"] = now
                if b.online and alt["erwartung"] == "pause" and alt["pause_bis"] is None and (
                        alt["last_seen"] is None or now - alt["last_seen"] > offline_nach_s):
                    upd["erwartung"] = ""  # „vorübergehend aus, bis es wieder da ist“: es ist wieder da

                if b.ip and alt["last_ip"] and len(b.alle_ips) > 1 and alt["last_ip"] in b.alle_ips:
                    b.ip = alt["last_ip"]  # Gerät antwortet für mehrere IPs: bei der bisherigen bleiben
                if b.ip and b.ip != alt["last_ip"]:
                    if alt["last_ip"] and b.online:
                        infos.append({
                            "kind": "ip_wechsel", "mac": mac, "ip": b.ip,
                            "text": f"{alt['custom_name'] or b.name or alt['name'] or mac} hat die IP gewechselt: "
                                    f"{alt['last_ip']} -> {b.ip}",
                        })
                    upd["last_ip"] = b.ip

                if b.online:
                    vorher = alt["last_seen"]
                    # Eine echte Pause gab es nur, wenn das Gerät in einem Scan dazwischen fehlte.
                    # War das Add-on selbst aus, ist letzter_scan == vorher und es zählt nicht.
                    pause = (vorher is not None and now - vorher > offline_nach_s
                             and letzter_scan is not None and letzter_scan > vorher)
                    offen = self.db.execute(
                        "SELECT rowid FROM sessions WHERE mac=? ORDER BY ende DESC LIMIT 1", (mac,)).fetchone()
                    if vorher is None or pause or offen is None or now - vorher > offline_nach_s:
                        self.db.execute("INSERT INTO sessions (mac, start, ende) VALUES (?,?,?)", (mac, now, now))
                    else:
                        self.db.execute("UPDATE sessions SET ende=? WHERE rowid=?", (now, offen["rowid"]))
                    if vorher is None or pause:
                        upd["sessions"] = (alt["sessions"] or 0) + 1
                        if pause:
                            upd["gap_sum"] = (alt["gap_sum"] or 0) + (now - vorher)
                            upd["gap_count"] = (alt["gap_count"] or 0) + 1
                    if alt["first_seen"] is None:
                        upd["first_seen"] = now
                    upd["last_seen"] = now
                    if b.ip:
                        self.db.execute(
                            "INSERT INTO ip_history (ip, mac, first_seen, last_seen) VALUES (?,?,?,?) "
                            "ON CONFLICT(ip, mac) DO UPDATE SET last_seen=excluded.last_seen",
                            (b.ip, mac, now, now),
                        )
                elif b.ip and alt["last_seen"] is None:
                    # Nur aus der FRITZ!Box bekannt, nie selbst online gesehen: IP trotzdem vormerken.
                    self.db.execute(
                        "INSERT OR IGNORE INTO ip_history (ip, mac, first_seen, last_seen) VALUES (?,?,NULL,NULL)",
                        (b.ip, mac),
                    )

                if upd:
                    sets = ", ".join(f"{k}=?" for k in upd)
                    self.db.execute(f"UPDATE devices SET {sets} WHERE mac=?", (*upd.values(), mac))
            self.db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('letzter_scan', ?)", (str(now),))
            self.db.commit()
        return infos

    # -------------------------------------------------------------- Ereignisse
    def sync_events(self, aktive: list[dict], now: float) -> list[dict]:
        """Gleicht aktive Konflikte ab. Gibt neu aufgetretene zurück; verschwundene werden aufgelöst."""
        neu = []
        with self._lock:
            offen = {r["key"]: dict(r) for r in self.db.execute("SELECT * FROM events WHERE active=1 AND key != ''")}
            keys = set()
            for e in aktive:
                keys.add(e["key"])
                if e["key"] in offen:
                    if offen[e["key"]]["text"] != e["text"]:
                        self.db.execute("UPDATE events SET text=? WHERE id=?", (e["text"], offen[e["key"]]["id"]))
                    continue
                self._insert(e, now, active=1)
                neu.append(e)
            for key, row in offen.items():
                if key not in keys:
                    self.db.execute("UPDATE events SET active=0, resolved_ts=? WHERE id=?", (now, row["id"]))
            self.db.commit()
        return neu

    def log_info(self, info: dict, now: float) -> None:
        with self._lock:
            self._insert({**info, "key": "", "severity": "info"}, now, active=0)
            self.db.commit()

    def _insert(self, e: dict, now: float, active: int) -> None:
        self.db.execute(
            "INSERT INTO events (key, ts, kind, severity, ip, mac, other_mac, text, active) VALUES (?,?,?,?,?,?,?,?,?)",
            (e.get("key", ""), now, e["kind"], e.get("severity", "info"), e.get("ip", ""),
             e.get("mac", ""), e.get("other_mac", ""), e["text"], active),
        )

    def events(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM events ORDER BY active DESC, ts DESC LIMIT ?", (limit,))]

    def cleanup(self, now: float, tage: int = 90) -> None:
        with self._lock:
            self.db.execute("DELETE FROM events WHERE active=0 AND ts < ?", (now - tage * 86400,))
            self.db.execute("DELETE FROM sessions WHERE ende < ?", (now - tage * 86400,))
            self.db.commit()


def jetzt() -> float:
    return time.time()
