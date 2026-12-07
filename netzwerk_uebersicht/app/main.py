#!/usr/bin/env python3
"""Netzwerk-Übersicht – IP-Belegung, schlafende Geräte und IP-Konflikte für Home Assistant."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory

import analyse
import alarm
import aufraeumen
import empfehlung
import geraetecheck
import ha
import scanner
from netzplan import Netzplan, parse_bereich
from store import Store

VERSION = "0.9.1"
OPTIONS_PATH = os.environ.get("OPTIONS_PATH", "/data/options.json")
DB_PATH = os.environ.get("DB_PATH", "/data/netzwerk.db")
PORT = int(os.environ.get("PORT", "8471"))
INGRESS_IPS = {"172.30.32.2", "127.0.0.1"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
log = logging.getLogger("netzwerk")

DEFAULTS = {
    "fritz_host": "",
    "fritz_user": "",
    "fritz_password": "",
    "scan_intervall_sek": 120,
    "interface": "",
    "netz": "",
    "dhcp_bereich": "",
    "statischer_bereich": "",
    "reservierter_bereich": "",
    "offline_nach_min": 10,
    "verschwunden_nach_tage": 30,
    "benachrichtigung": "",
    "benachrichtigung_ab": "hoch",
    "shelly_passwort": "",
    "ausfall_melden": True,
    "telegram_dienst": "",
}
PLAN_OVERRIDE = os.environ.get("PLAN_OVERRIDE", "/data/plan.json")


def optionen() -> dict:
    opts = dict(DEFAULTS)
    try:
        with open(OPTIONS_PATH) as f:
            opts.update({k: v for k, v in json.load(f).items() if v is not None})
    except (OSError, ValueError):
        log.warning("Keine options.json gefunden, nutze Standardwerte")
    try:  # vom Aufräum-Assistenten gesetzter Bereich für feste IPs
        with open(PLAN_OVERRIDE) as f:
            ov = json.load(f)
        if ov.get("statischer_bereich"):
            opts["statischer_bereich"] = ov["statischer_bereich"]
            opts["_override"] = True
    except (OSError, ValueError):
        pass
    return opts


class Waechter:
    """Läuft im Hintergrund: scannen, merken, auswerten, an HA melden."""

    def __init__(self, opts: dict, store: Store):
        self.opts = opts
        self.store = store
        self.fritz = None  # wird beim ersten Durchlauf angelegt, wenn der Router bekannt ist
        self.fritz_ok = False  # hat die FRITZ!Box im letzten Durchlauf geantwortet?
        self.arp_ok = False  # hat der ARP-Scan im letzten Durchlauf etwas geliefert?
        self.plan: Netzplan | None = None
        self.letzter_scan: float | None = None
        self.fehler: list[str] = []
        self.hinweise: list[str] = []
        self.arp_doppelt: dict[str, set] = {}
        self.ansicht: dict = {}
        self._lock = threading.Lock()
        self._lauf = threading.Lock()
        self._aufraeumen = threading.Lock()
        self.aufraeum_log: list[dict] = []

    # ------------------------------------------------------------ Netzplan
    def _plan_bauen(self) -> tuple[Netzplan, str]:
        o = self.opts
        iface, gateway = scanner.standard_interface()
        iface = o["interface"] or iface
        self.hinweise = []
        if o["netz"]:
            netz = ipaddress.IPv4Network(o["netz"], strict=False)
        else:
            eigen = scanner.interface_netz(iface) if iface else None
            if eigen is None:
                raise RuntimeError("Konnte das Heimnetz nicht erkennen. Bitte 'netz' in der Konfiguration setzen.")
            netz = eigen.network
            if netz.prefixlen < 22:
                netz = ipaddress.IPv4Network(f"{eigen.ip}/24", strict=False)
                self.hinweise.append(f"Netz ist sehr groß, scanne nur {netz}. Mit 'netz' anpassbar.")
        router = o["fritz_host"] or gateway
        plan = Netzplan(netz=netz, router=router,
                        statisch=parse_bereich(o["statischer_bereich"]),
                        reserviert=parse_bereich(o["reservierter_bereich"]),
                        dhcp_pool=parse_bereich(o["dhcp_bereich"]))
        if self.fritz is None and router and (o["fritz_user"] or o["fritz_password"]):
            self.fritz = scanner.Fritz(router, o["fritz_user"], o["fritz_password"])
        if not plan.dhcp_pool and self.fritz:
            bereich = self.fritz.dhcp_bereich()
            if bereich:
                plan.dhcp_pool = parse_bereich(f"{bereich[0]}-{bereich[1]}")
        if not plan.dhcp_pool:
            self.hinweise.append("DHCP-Bereich unbekannt. Er wird automatisch aus der FRITZ!Box gelesen, sobald der "
                                 "FRITZ!Box-Zugang hinterlegt ist. Alternativ in der Konfiguration 'dhcp_bereich' eintragen.")
        return plan, iface

    # ------------------------------------------------------------ Durchlauf
    def durchlauf(self) -> None:
        if not self._lauf.acquire(blocking=False):
            return  # läuft schon
        try:
            self._durchlauf()
        finally:
            self._lauf.release()

    def _durchlauf(self) -> None:
        fehler = []
        now = time.time()
        try:
            plan, iface = self._plan_bauen()
        except Exception as e:
            self.fehler = [str(e)]
            log.error("Netzplan: %s", e)
            return

        arp = []
        try:
            arp = scanner.arp_scan(iface, str(plan.netz))
            eigen = scanner.interface_netz(iface)
            mac = scanner.interface_mac(iface)
            if eigen and mac:  # das eigene Gerät antwortet sich selbst nicht
                arp.append((str(eigen.ip), mac, ""))
        except Exception as e:
            arp = []
            fehler.append(f"ARP-Scan: {e}")
            log.warning("ARP-Scan: %s", e)

        fritz = []
        if self.fritz:
            try:
                fritz = self.fritz.hosts()
                self.fritz_ok = True
            except Exception as e:
                self.fritz_ok = False
                fehler.append(f"FRITZ!Box: {e}")
                log.warning("FRITZ!Box: %s", e)
        else:
            self.hinweise.append("Kein FRITZ!Box-Zugang hinterlegt, deshalb sind WLAN/LAN, DHCP/fest und der DHCP-Bereich "
                                 "unbekannt. Eintragen unter Einstellungen → Add-ons → Netzwerk-Übersicht → Konfiguration "
                                 "(fritz_user und fritz_password), danach das Add-on neu starten.")

        if not arp and not fritz:
            self.fehler = fehler or ["Keine Daten: weder ARP-Scan noch FRITZ!Box lieferten etwas."]
            return

        beob = [b for b in scanner.zusammenfuehren(arp, fritz) if not b.ip or plan.enthaelt(b.ip)]
        offline_s = self.opts["offline_nach_min"] * 60
        for info in self.store.apply(beob, now, offline_s):
            self.store.log_info(info, now)

        self.arp_ok = len(arp) > 1
        self._geraete_fragen(now)
        self.arp_doppelt = scanner.arp_doppelte(arp)
        self._doppelt_lernen()
        ansicht = self._auswerten(plan, now)
        neu = self.store.sync_events(ansicht["konflikte"] + ansicht["ausfaelle"], now)
        self._melden(neu)
        self._telegram(ansicht, now)
        ha.sensoren_senden(ansicht["statistik"], ansicht["konflikte"], ansicht["naechste_freie"], ansicht["ausfaelle"])
        self.store.cleanup(now)

        with self._lock:
            self.plan = plan
            self.letzter_scan = now
            self.fehler = fehler
            self.ansicht = ansicht
        log.info("Durchlauf: %d online, %d schlafend, %d freie IPs, %d Konflikte",
                 ansicht["statistik"]["online"], ansicht["statistik"]["schlafend"],
                 ansicht["statistik"]["ips_frei"], ansicht["statistik"]["konflikte"])

    def _doppelt_lernen(self) -> None:
        """Antworten ein „unklares“ Gerät und eines mit automatischer IP auf dieselbe IP, ist die IP beim
        unklaren Gerät am Gerät eingetragen (eine FRITZ!Box-Reservierung würde die FRITZ!Box nicht doppelt vergeben)."""
        geraete = {d["mac"]: d for d in self.store.devices()}
        for ip, macs in self.arp_doppelt.items():
            gruppe = [geraete[m] for m in macs if m in geraete]
            if not any(g.get("address_source") == "dhcp" for g in gruppe):
                continue
            for g in gruppe:
                if analyse.fest_art(g) == "unklar" and g.get("last_ip") == ip:
                    self.store.set_device(g["mac"], ip_bestaetigt="am_geraet")
                    log.info("%s: IP %s ist am Gerät fest eingetragen (Doppelbelegung)", analyse.anzeigename(g), ip)

    def _geraete_fragen(self, now: float) -> None:
        """Shellys selbst nach ihrer IP-Einstellung fragen (höchstens alle 6 Stunden pro Gerät)."""
        offline_s = self.opts["offline_nach_min"] * 60
        kandidaten = [d for d in self.store.devices()
                      if d.get("last_ip") and d.get("last_seen") and now - d["last_seen"] <= offline_s
                      and aufraeumen.ist_shelly(d) and (not d.get("ip_modus_ts") or now - d["ip_modus_ts"] > 6 * 3600)]
        if not kandidaten:
            return
        ergebnis = geraetecheck.pruefen(kandidaten)
        for d in kandidaten:
            a = ergebnis.get(d["mac"])
            # Keine Antwort: in 30 Min. nochmal versuchen, bisherigen Wert behalten
            if a is None:
                self.store.set_ip_modus(d["mac"], d.get("ip_modus") or "", d.get("shelly_gen"), now - 6 * 3600 + 1800)
            else:
                self.store.set_ip_modus(d["mac"], a["modus"], a["gen"], now)
        log.info("Shellys gefragt: %d, geantwortet: %d", len(kandidaten), len(ergebnis))

    def _auswerten(self, plan: Netzplan, now: float) -> dict:
        o = self.opts
        geraete = [analyse.geraete_status(d, now, o["offline_nach_min"] * 60, o["verschwunden_nach_tage"] * 86400)
                   for d in self.store.devices()]
        sessions = self.store.alle_sessions(now - empfehlung.FENSTER_S)
        for g in geraete:
            g["erwartet_aus"] = empfehlung.erwartet_aus(g, sessions.get(g["mac"], []), now)
        konflikte = analyse.konflikte(geraete, plan, self.arp_doppelt)
        raster = analyse.ip_raster(geraete, self.store.ip_history(), plan, konflikte)
        vorschlag = analyse.dhcp_vorschlag(geraete, plan)
        schritte = aufraeumen.schritte(geraete, plan, raster, vorschlag)
        # Ausfälle nur bewerten, wenn der ARP-Scan geklappt hat, sonst wäre plötzlich alles „weg“
        ausfaelle = empfehlung.ausfaelle(geraete, self.store.anwesenheit(now - empfehlung.FENSTER_S), now,
                                         o["offline_nach_min"] * 60) if self.arp_ok else self.ansicht.get("ausfaelle", [])
        try:
            vorgemerkt = json.loads(self.store.meta_get("reservierung_vorgemerkt", "{}"))
        except ValueError:
            vorgemerkt = {}
        try:  # IPs, die laut FRITZ!Box schon vergeben sind (vom Benutzer gemeldet)
            for ip in json.loads(self.store.meta_get("ips_gesperrt", "[]")):
                vorgemerkt.setdefault(f"gesperrt:{ip}", ip)
        except ValueError:
            pass
        empf = empfehlung.empfehlungen(geraete, plan, raster, schritte, self.store.events(500), now, vorgemerkt)
        self.store.meta_set("reservierung_vorgemerkt", json.dumps(vorgemerkt))
        nach_mac = {e["mac"]: e for e in empf}
        for g in geraete:
            g["empfehlung"] = nach_mac.get(g["mac"])
        stat = analyse.statistik(geraete, raster, konflikte)
        stat["ausfaelle"] = len(ausfaelle)
        stat["empfehlungen"] = sum(1 for e in empf if e["aktion"] != "altlast")
        relevant = [g for g in geraete if not g.get("altlast") and not g["zufalls_mac"] and not g.get("ignored")]
        stat["fest_gesamt"] = len(relevant)
        stat["fest_ok"] = sum(1 for g in relevant if g["fest_art"] == "reserviert" or (
            g["fest_art"] == "am_geraet" and g.get("last_ip") and not plan.im_dhcp_pool(g["last_ip"])))
        return {
            "geraete": geraete,
            "konflikte": konflikte,
            "ausfaelle": ausfaelle,
            "empfehlungen": empf,
            "raster": raster,
            "statistik": stat,
            "naechste_freie": {z: analyse.naechste_freie(raster, z) for z in ("statisch", "reserviert")},
            "dhcp_vorschlag": vorschlag,
            "aufraeumen": schritte,
        }

    def _melden(self, neu: list[dict]) -> None:
        stufen = {"hoch": ["hoch"], "mittel": ["hoch", "mittel"]}.get(self.opts["benachrichtigung_ab"], ["hoch"])
        for k in neu:
            if k["kind"] == "ausfall":
                log.warning("Ausfall: %s", k["text"])
                if self.opts.get("ausfall_melden", True):
                    ha.benachrichtigen(self.opts["benachrichtigung"], "Netzwerk: Gerät ausgefallen",
                                       f"{k['text']} Tipp: {k['empfehlung']}")
                continue
            log.warning("Neuer Konflikt: %s", k["text"])
            if k["severity"] in stufen:
                ha.benachrichtigen(self.opts["benachrichtigung"], "Netzwerk: IP-Konflikt", k["text"])

    def _telegram(self, ansicht: dict, now: float) -> None:
        """Nur Schwerwiegendes: akute Konflikte, Ausfälle überwachter Geräte ab 30 Min., viele auf einmal."""
        dienst = self.opts.get("telegram_dienst", "")
        if not dienst or not self.arp_ok:
            return
        try:
            gesendet = json.loads(self.store.meta_get("telegram_gesendet", "{}"))
        except ValueError:
            gesendet = {}
        nachrichten, gesendet = alarm.planen(ansicht["ausfaelle"], ansicht["konflikte"], ansicht["geraete"],
                                             gesendet, now)
        for text in nachrichten[:10]:
            if not ha.dienst_aufrufen(dienst, "Netzwerk: " + text):
                log.warning("Telegram-Dienst %s hat nicht geklappt", dienst)
        self.store.meta_set("telegram_gesendet", json.dumps(gesendet))

    def test_nachricht(self) -> bool:
        return ha.dienst_aufrufen(self.opts.get("telegram_dienst", ""),
                                  "Netzwerk-Übersicht: Testnachricht. So sehen Meldungen über Ausfälle aus. 👍")

    def ausfuehren(self, schritt_id: str) -> dict:
        """Führt genau einen Schritt des Aufräum-Assistenten aus (nur nach Klick in der Oberfläche)."""
        if not self._aufraeumen.acquire(blocking=False):
            return {"ok": False, "text": "Es läuft schon ein anderer Schritt, bitte kurz warten."}
        try:
            schritt = next((x for x in self.ansicht.get("aufraeumen", []) if x["id"] == schritt_id), None)
            if not schritt or schritt["art"] != "auto":
                return {"ok": False, "text": "Diesen Schritt gibt es nicht mehr. Seite neu laden."}
            p = schritt["params"]
            try:
                if schritt["typ"] == "shelly_ip":
                    if not self.plan:
                        raise aufraeumen.ShellyFehler("Netzplan noch nicht bereit.")
                    belegt = [g for g in self.ansicht.get("geraete", [])
                              if g.get("last_ip") == p["neu"] and g["mac"] != schritt["mac"]]
                    if belegt:
                        raise aufraeumen.ShellyFehler(f"{p['neu']} ist inzwischen belegt. Seite neu laden.")
                    text = aufraeumen.shelly_umstellen(schritt["mac"], p["alt"], p["neu"], self.plan.router,
                                                       str(self.plan.netz.netmask), self.opts.get("shelly_passwort", ""))
                elif schritt["typ"] == "dhcp_bereich":
                    if not self.fritz:
                        raise aufraeumen.ShellyFehler("Kein FRITZ!Box-Zugang hinterlegt.")
                    text = aufraeumen.dhcp_bereich_setzen(self.fritz, p["von"], p["bis"])
                    v = self.ansicht.get("dhcp_vorschlag") or {}
                    if v.get("fest_von"):
                        self._bereich_merken(f"{v['fest_von']}-{v['fest_bis']}")
                elif schritt["typ"] == "plan_anpassen":
                    self._bereich_merken(p["bereich"])
                    text = f"Erledigt: Bereich für feste IPs ist jetzt {p['bereich']}."
                else:
                    raise aufraeumen.ShellyFehler("Unbekannter Schritt.")
                ok = True
            except aufraeumen.ShellyFehler as e:
                text, ok = str(e), False
            eintrag = {"ts": time.time(), "titel": schritt["titel"], "ok": ok, "text": text}
            self.aufraeum_log.insert(0, eintrag)
            self.store.log_info({"kind": "aufraeumen", "mac": schritt.get("mac", ""), "ip": "",
                                 "text": f"Aufräumen: {schritt['titel']} – {text}"}, time.time())
            log.info("Aufräumen %s: %s", schritt["titel"], text)
            threading.Thread(target=self.durchlauf, daemon=True).start()
            return {"ok": ok, "text": text}
        finally:
            self._aufraeumen.release()

    def _bereich_merken(self, bereich: str) -> None:
        with open(PLAN_OVERRIDE, "w") as f:
            json.dump({"statischer_bereich": bereich}, f)
        self.opts["statischer_bereich"] = bereich
        self.opts["_override"] = True

    def schleife(self) -> None:
        while True:
            try:
                self.durchlauf()
            except Exception:
                log.exception("Durchlauf fehlgeschlagen")
            time.sleep(max(30, int(self.opts["scan_intervall_sek"])))

    def ansicht_neu(self) -> None:
        """Nach einer Änderung (Name, ignorieren) ohne neuen Scan neu auswerten."""
        if self.plan:
            ansicht = self._auswerten(self.plan, time.time())
            with self._lock:
                self.ansicht = ansicht

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "version": VERSION,
                "letzter_scan": self.letzter_scan,
                "fehler": self.fehler,
                "hinweise": self.hinweise,
                "plan": {**self.plan.als_dict(), "override": bool(self.opts.get("_override"))} if self.plan else None,
                "aufraeum_log": self.aufraeum_log[:50],
                "telegram": bool(self.opts.get("telegram_dienst")),
                "events": self.store.events(150),
                **self.ansicht,
            }


def app_bauen(waechter: Waechter) -> Flask:
    app = Flask(__name__)
    statisch = Path(__file__).parent / "templates"

    @app.before_request
    def nur_ingress():
        if os.environ.get("ALLOW_ALL") != "1" and request.remote_addr not in INGRESS_IPS:
            abort(403)

    @app.get("/")
    def index():
        return send_from_directory(statisch, "index.html")

    @app.get("/favicon.ico")
    def favicon():
        return "", 204

    @app.get("/api/uebersicht")
    def uebersicht():
        return jsonify(waechter.snapshot())

    @app.get("/api/geraet/<mac>")
    def geraet_details(mac: str):
        mac = mac.lower()
        snap = waechter.ansicht
        geraete = snap.get("geraete", [])
        g = next((x for x in geraete if x["mac"] == mac), None)
        if g is None:
            abort(404)
        now = time.time()
        sessions = waechter.store.sessions(mac, now - 7 * 86400)
        events = waechter.store.events_fuer(mac)
        return jsonify({
            "geraet": g,
            "sessions": sessions,
            "events": events,
            "ips": [h for h in waechter.store.ip_history() if h["mac"] == mac],
            "diagnose": analyse.diagnose(g, geraete, sessions, events, now, waechter.fritz_ok),
            "jetzt": now,
        })

    @app.post("/api/geraet/<mac>")
    def geraet(mac: str):
        daten = request.get_json(silent=True) or {}
        erw, bis = daten.get("erwartung"), None
        if erw == "pause" and daten.get("pause_tage"):
            bis = time.time() + float(daten["pause_tage"]) * 86400
        ok = waechter.store.set_device(mac.lower(), daten.get("custom_name"), daten.get("ignored"), erw, bis,
                                       daten.get("ip_bestaetigt"))
        if not ok:
            abort(404)
        waechter.ansicht_neu()
        return jsonify({"ok": True})

    @app.post("/api/ip_sperren")
    def ip_sperren():
        ip = str((request.get_json(silent=True) or {}).get("ip", ""))
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            abort(400)
        liste = json.loads(waechter.store.meta_get("ips_gesperrt", "[]") or "[]")
        if ip not in liste:
            liste.append(ip)
        waechter.store.meta_set("ips_gesperrt", json.dumps(liste))
        try:  # Vormerkung für dieses Ziel aufheben, damit das Gerät eine neue IP bekommt
            vm = json.loads(waechter.store.meta_get("reservierung_vorgemerkt", "{}"))
            waechter.store.meta_set("reservierung_vorgemerkt", json.dumps({m: i for m, i in vm.items() if i != ip}))
        except ValueError:
            pass
        waechter.ansicht_neu()
        return jsonify({"ok": True})

    @app.post("/api/ausblenden")
    def ausblenden():
        macs = (request.get_json(silent=True) or {}).get("macs") or []
        n = sum(1 for m in macs[:500] if waechter.store.set_device(str(m).lower(), ignored=True))
        waechter.ansicht_neu()
        return jsonify({"ok": True, "anzahl": n})

    @app.post("/api/aufraeumen")
    def aufraeumen_schritt():
        daten = request.get_json(silent=True) or {}
        if not daten.get("bestaetigt") or not daten.get("id"):
            abort(400)
        return jsonify(waechter.ausfuehren(daten["id"]))

    @app.post("/api/telegram_test")
    def telegram_test():
        if not waechter.opts.get("telegram_dienst"):
            return jsonify({"ok": False, "text": "Kein telegram_dienst in der Konfiguration eingetragen."})
        ok = waechter.test_nachricht()
        return jsonify({"ok": ok, "text": "Testnachricht verschickt." if ok else "Der Dienst hat nicht geantwortet, siehe Add-on-Log."})

    @app.post("/api/scan")
    def scan_jetzt():
        threading.Thread(target=waechter.durchlauf, daemon=True).start()
        return jsonify({"ok": True})

    return app


def main() -> None:
    opts = optionen()
    log.info("Netzwerk-Übersicht %s startet", VERSION)
    store = Store(DB_PATH)
    waechter = Waechter(opts, store)
    threading.Thread(target=waechter.schleife, daemon=True).start()
    from waitress import serve
    serve(app_bauen(waechter), host="0.0.0.0", port=PORT, threads=4)


if __name__ == "__main__":
    main()
