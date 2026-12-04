import ipaddress

import analyse
import scanner
from netzplan import Netzplan, ist_zufalls_mac, parse_bereich
from store import Beobachtung, Store

OFF = 600          # offline nach 10 Min.
WEG = 30 * 86400   # verschwunden nach 30 Tagen


def plan(**kw):
    return Netzplan(
        netz=ipaddress.IPv4Network("192.168.0.0/24"), router="192.168.0.1",
        statisch=parse_bereich(kw.get("statisch", "192.168.0.2-49")),
        reserviert=parse_bereich(kw.get("reserviert", "192.168.0.50-192.168.0.149")),
        dhcp_pool=parse_bereich(kw.get("dhcp", "192.168.0.150-192.168.0.249")),
    )


def auswerten(store, p, now, doppelt=None):
    geraete = [analyse.geraete_status(d, now, OFF, WEG) for d in store.devices()]
    konf = analyse.konflikte(geraete, p, doppelt or {})
    raster = analyse.ip_raster(geraete, store.ip_history(), p, konf)
    return geraete, konf, raster


# ---------------------------------------------------------------- Netzplan
def test_parse_bereich_und_zonen():
    assert parse_bereich("192.168.0.2-49, 192.168.0.250") == [
        (int(ipaddress.IPv4Address("192.168.0.2")), int(ipaddress.IPv4Address("192.168.0.49"))),
        (int(ipaddress.IPv4Address("192.168.0.250")),) * 2,
    ]
    p = plan()
    assert p.zone("192.168.0.1") == "router"
    assert p.zone("192.168.0.10") == "statisch"
    assert p.zone("192.168.0.60") == "reserviert"
    assert p.zone("192.168.0.200") == "dhcp"
    assert p.zone("192.168.0.252") == ""
    assert p.ueberschneidungen() == []


def test_ueberschneidung_mit_fritz_standardpool():
    p = plan(dhcp="192.168.0.20-192.168.0.200")
    w = p.ueberschneidungen()
    assert len(w) == 1 and "DHCP-Bereich" in w[0]   # Reservierungen dürfen im DHCP-Bereich liegen


def test_zufalls_mac():
    assert ist_zufalls_mac("da:a1:19:00:00:01")
    assert not ist_zufalls_mac("b8:27:eb:00:00:01")


# ----------------------------------------------------------------- Scanner
def test_parse_arp_scan_mit_duplikat():
    text = ("192.168.0.1\t2c:91:ab:00:00:01\tAVM GmbH\n"
            "192.168.0.42\taa:bb:cc:00:00:01\tShelly\n"
            "192.168.0.42\taa:bb:cc:00:00:02\t(Unknown) (DUP: 2)\n"
            "Ending arp-scan\n")
    treffer = scanner.parse_arp_scan(text)
    assert treffer[2] == ("192.168.0.42", "aa:bb:cc:00:00:02", "")
    assert scanner.arp_doppelte(treffer) == {"192.168.0.42": {"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"}}


def test_fritz_und_arp_zusammenfuehren():
    fritz = scanner.fritz_normalisieren([
        {"ip": "192.168.0.150", "name": "Handy", "mac": "AA:00:00:00:00:01", "status": True,
         "interface_type": "802.11", "address_source": "DHCP", "lease_time_remaining": 100},
        {"ip": "192.168.0.10", "name": "NAS", "mac": "AA:00:00:00:00:02", "status": False,
         "interface_type": "Ethernet", "address_source": "Static", "lease_time_remaining": 0},
    ])
    beob = {b.mac: b for b in scanner.zusammenfuehren([("192.168.0.10", "aa:00:00:00:00:02", "Synology")], fritz)}
    assert beob["aa:00:00:00:00:01"].interface == "wlan" and beob["aa:00:00:00:00:01"].address_source == "dhcp"
    nas = beob["aa:00:00:00:00:02"]
    assert nas.online and nas.interface == "lan" and nas.address_source == "static" and nas.vendor == "Synology"


# ---------------------------------------------------- Gedächtnis / Status
def test_schlafend_und_wiederkehrend():
    s = Store(":memory:")
    sensor = "aa:00:00:00:00:10"
    t = 1_000_000.0
    for i in range(3):  # alle 6 Stunden kurz online, dazwischen Scans ohne den Sensor
        s.apply([Beobachtung(mac=sensor, ip="192.168.0.60", online=True)], t + i * 21600, OFF)
        s.apply([], t + i * 21600 + 3600, OFF)
    jetzt = t + 2 * 21600 + 3600
    g = analyse.geraete_status(s.device(sensor), jetzt, OFF, WEG)
    assert g["status"] == "schlafend"
    assert g["wiederkehrend"] and round(g["rhythmus_s"]) == 21600
    g = analyse.geraete_status(s.device(sensor), jetzt + 40 * 86400, OFF, WEG)
    assert g["status"] == "verschwunden"


def test_addon_pause_zaehlt_nicht_als_schlaf():
    s = Store(":memory:")
    nas = "aa:00:00:00:00:11"
    s.apply([Beobachtung(mac=nas, ip="192.168.0.10", online=True)], 1000, OFF)
    s.apply([Beobachtung(mac=nas, ip="192.168.0.10", online=True)], 1000 + 86400, OFF)  # Add-on war einen Tag aus
    assert s.device(nas)["gap_count"] == 0


def test_neues_geraet_und_ip_wechsel_als_info():
    s = Store(":memory:")
    assert s.apply([Beobachtung(mac="aa:00:00:00:00:21", ip="192.168.0.159", online=True)], 500, OFF) == []
    infos = s.apply([Beobachtung(mac="aa:00:00:00:00:20", ip="192.168.0.160", online=True)], 1000, OFF)
    assert infos[0]["kind"] == "neues_geraet"
    infos = s.apply([Beobachtung(mac="aa:00:00:00:00:20", ip="192.168.0.161", online=True)], 2000, OFF)
    assert infos[0]["kind"] == "ip_wechsel"


# --------------------------------------------------------------- Konflikte
def test_doppelte_ip():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:00:01", ip="192.168.0.42", online=True),
             Beobachtung(mac="aa:00:00:00:00:02", ip="192.168.0.43", online=True)], 1000, OFF)
    _, konf, raster = auswerten(s, plan(), 1000, {"192.168.0.42": {"aa:00:00:00:00:01", "aa:00:00:00:00:02"}})
    assert [k["kind"] for k in konf] == ["doppelt"]
    assert next(k for k in raster if k["ip"] == "192.168.0.42")["status"] == "konflikt"


def test_feste_ip_eines_schlafenden_geraets_uebernommen():
    s = Store(":memory:")
    tuer = Beobachtung(mac="aa:00:00:00:00:30", ip="192.168.0.170", online=True, name="Tür Keller",
                       address_source="static", in_fritz=True)
    s.apply([tuer], 1000, OFF)
    s.apply([], 4000, OFF)
    s.apply([Beobachtung(mac="aa:00:00:00:00:30", ip="192.168.0.170", online=True)], 1000 + 7200, OFF)  # kam zurück
    # Tür schläft, Laptop bekommt per DHCP dieselbe IP
    s.apply([Beobachtung(mac="aa:00:00:00:00:31", ip="192.168.0.170", online=True, name="Laptop",
                         address_source="dhcp")], 20000, OFF)
    s.set_ip_modus("aa:00:00:00:00:30", "static", 2, 20000)   # am Gerät nachgesehen: feste IP
    geraete, konf, raster = auswerten(s, plan(), 20000)
    arten = sorted(k["kind"] for k in konf)
    assert arten == ["statisch_im_pool", "uebernahme"]
    ueb = next(k for k in konf if k["kind"] == "uebernahme")
    assert ueb["severity"] == "hoch" and "Tür Keller" in ueb["text"] and "Laptop" in ueb["text"]
    assert next(k for k in raster if k["ip"] == "192.168.0.170")["status"] == "konflikt"


def test_private_handy_mac_loest_keine_uebernahme_aus():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="da:00:00:00:00:01", ip="192.168.0.180", online=True, address_source="dhcp")], 1000, OFF)
    s.apply([], 3000, OFF)
    s.apply([Beobachtung(mac="da:00:00:00:00:01", ip="192.168.0.180", online=True)], 5000, OFF)
    s.apply([Beobachtung(mac="aa:00:00:00:00:40", ip="192.168.0.180", online=True, address_source="dhcp")], 20000, OFF)
    _, konf, _ = auswerten(s, plan(), 20000)
    assert konf == []


def test_alter_fritz_eintrag_ohne_sichtung_ist_kein_konflikt():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:00:50", ip="192.168.0.190", online=False, address_source="dhcp", in_fritz=True),
             Beobachtung(mac="aa:00:00:00:00:51", ip="192.168.0.190", online=True, address_source="dhcp")], 1000, OFF)
    _, konf, _ = auswerten(s, plan(), 1000)
    assert konf == []


def test_events_werden_aufgeloest():
    s = Store(":memory:")
    k = {"key": "doppelt:192.168.0.42", "kind": "doppelt", "severity": "hoch", "ip": "192.168.0.42", "text": "x"}
    assert len(s.sync_events([k], 1000)) == 1
    assert s.sync_events([k], 1100) == []          # bleibt offen, keine neue Meldung
    s.sync_events([], 1200)
    ev = s.events()
    assert ev[0]["active"] == 0 and ev[0]["resolved_ts"] == 1200


# ------------------------------------------------------------------- Raster
def test_raster_frei_nie_benutzt_und_naechste_freie():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:00:60", ip="192.168.0.2", online=True, address_source="static")], 1000, OFF)
    s.apply([Beobachtung(mac="aa:00:00:00:00:61", ip="192.168.0.3", online=True)], 1000, OFF)
    geraete, konf, raster = auswerten(s, plan(), 1000 + WEG + 10)   # .3 ist inzwischen verschwunden
    nach = {k["ip"]: k for k in raster}
    assert len(raster) == 254
    assert nach["192.168.0.3"]["status"] == "frei_benutzt"
    assert nach["192.168.0.4"]["status"] == "nie_benutzt"
    assert analyse.naechste_freie(raster, "statisch") == "192.168.0.4"
    geraete, konf, raster = auswerten(s, plan(), 1000)
    assert analyse.naechste_freie(raster, "statisch") == "192.168.0.4"
    assert analyse.naechste_freie(raster, "reserviert") == "192.168.0.50"
    stat = analyse.statistik(geraete, raster, konf)
    assert stat["online"] == 2 and stat["ips_frei"] == 252


# ------------------------------------------------------- Sitzungen / Diagnose
def test_sitzungen_und_diagnose_offline():
    s = Store(":memory:")
    kam = "aa:00:00:00:00:70"
    b = lambda online, fa: Beobachtung(mac=kam, ip="192.168.0.70", online=online, name="Gartenkamera",  # noqa: E731
                                       interface="wlan", in_fritz=True, fritz_online=fa, quellen={"fritz"})
    t = 100_000.0
    for i in range(5):            # online, 30 Min. weg, wieder online ...
        s.apply([b(True, True)], t, OFF); t += 120
        s.apply([b(True, True)], t, OFF); t += 1800
        s.apply([b(False, False)], t, OFF); t += 120
    sess = s.sessions(kam, 0)
    assert len(sess) == 5 and sess[0]["ende"] - sess[0]["start"] == 120
    jetzt = t + 3600
    geraete = [analyse.geraete_status(d, jetzt, OFF, WEG) for d in s.devices()]
    g = geraete[0]
    assert g["fritz_active"] == 0
    texte = analyse.diagnose(g, geraete, sess, s.events_fuer(kam), jetzt, True)
    alles = " ".join(texte)
    assert "nicht mehr erreichbar" in alles
    assert "Auch die FRITZ!Box sieht es nicht mehr" in alles
    assert "schwachen Empfang" in alles


def test_diagnose_ip_inzwischen_vergeben():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:00:80", ip="192.168.0.80", online=True, name="Kamera")], 1000, OFF)
    s.apply([], 2000, OFF)
    s.apply([Beobachtung(mac="aa:00:00:00:00:81", ip="192.168.0.80", online=True, name="Tablet")], 5000, OFF)
    geraete = [analyse.geraete_status(d, 5000, OFF, WEG) for d in s.devices()]
    kam = next(g for g in geraete if g["mac"] == "aa:00:00:00:00:80")
    texte = analyse.diagnose(kam, geraete, s.sessions(kam["mac"], 0), [], 5000, False)
    assert any("benutzt inzwischen Tablet" in t for t in texte)


def test_migration_alter_datenbank(tmp_path):
    import sqlite3
    pfad = str(tmp_path / "alt.db")
    db = sqlite3.connect(pfad)
    db.execute("CREATE TABLE devices (mac TEXT PRIMARY KEY, name TEXT DEFAULT '', custom_name TEXT DEFAULT '', "
               "vendor TEXT DEFAULT '', first_seen REAL, last_seen REAL, last_ip TEXT DEFAULT '', interface TEXT DEFAULT '', "
               "address_source TEXT DEFAULT '', sessions INTEGER DEFAULT 0, gap_sum REAL DEFAULT 0, gap_count INTEGER DEFAULT 0, "
               "in_fritz INTEGER DEFAULT 0, ignored INTEGER DEFAULT 0)")
    db.execute("INSERT INTO devices (mac, last_seen) VALUES ('aa:00:00:00:00:90', 10)")
    db.commit(); db.close()
    s = Store(pfad)
    assert "fritz_active" in s.device("aa:00:00:00:00:90")
    s.apply([Beobachtung(mac="aa:00:00:00:00:90", ip="192.168.0.90", online=True)], 20, OFF)
    assert len(s.sessions("aa:00:00:00:00:90", 0)) == 1


def test_gleicher_name_neue_mac_ist_keine_uebernahme():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:01:01", ip="192.168.0.233", online=False, name="shelly-bad",
                         address_source="static", in_fritz=True),
             Beobachtung(mac="aa:00:00:00:01:02", ip="192.168.0.233", online=True, name="shelly-bad",
                         address_source="static", in_fritz=True)], 1000, OFF)
    _, konf, _ = auswerten(s, plan(), 1000)
    assert "uebernahme" not in [k["kind"] for k in konf]


def test_dhcp_vorschlag_wie_bei_daniel():
    p = plan(dhcp="192.168.0.20-192.168.0.254")
    s = Store(":memory:")
    beob = [Beobachtung(mac=f"aa:00:00:00:02:{i:02x}", ip=f"192.168.0.{20 + i}", online=True, address_source="dhcp")
            for i in range(58)]
    for i, ip in enumerate([40, 47, 131, 159, 185, 200, 233, 251]):
        beob.append(Beobachtung(mac=f"aa:00:00:00:03:{i:02x}", ip=f"192.168.0.{ip}", online=True,
                                address_source="static", name=f"fest{ip}"))
    s.apply(beob, 1000, OFF)
    s.set_ip_modus("aa:00:00:00:03:04", "static", 2, 1000)   # .185 hat die IP am Gerät
    geraete = [analyse.geraete_status(d, 1000, OFF, WEG) for d in s.devices()]
    v = analyse.dhcp_vorschlag(geraete, p)
    assert v["dhcp_bis"] == "192.168.0.149" and v["fest_von"] == "192.168.0.150"
    assert [x["ip"] for x in v["umziehen"]] == ["192.168.0.40", "192.168.0.47", "192.168.0.131"]
    konf = analyse.konflikte(geraete, p, {})
    assert all(k.get("empfehlung") and k.get("titel") for k in konf)
    raster = analyse.ip_raster(geraete, s.ip_history(), p, konf)
    assert next(k for k in raster if k["ip"] == "192.168.0.185")["status"] == "risiko"


def test_fritz_static_ohne_nachsehen_ist_bitte_pruefen_und_reserviert_ist_sauber():
    s = Store(":memory:")
    s.apply([Beobachtung(mac="aa:00:00:00:04:01", ip="192.168.0.160", online=True, name="iobroker", address_source="static"),
             Beobachtung(mac="e8:68:e7:00:04:02", ip="192.168.0.161", online=True, name="shelly-x", address_source="static")],
            1000, OFF)
    s.set_ip_modus("e8:68:e7:00:04:02", "dhcp", 1, 1000)        # Shelly holt IP per DHCP -> FRITZ!Box-Reservierung
    geraete, konf, _ = auswerten(s, plan(), 1000)
    assert [(k["kind"], k["mac"]) for k in konf] == [("pruefen", "aa:00:00:00:04:01")]
    assert next(g for g in geraete if g["mac"] == "e8:68:e7:00:04:02")["fest_art"] == "reserviert"


def test_sonos_mit_mehreren_ips_ist_kein_ip_wechsel():
    s = Store(":memory:")
    s.apply(scanner.zusammenfuehren([("192.168.0.80", "aa:00:00:00:05:01", "Sonos")], []), 1000, OFF)
    beob = scanner.zusammenfuehren([("192.168.0.81", "aa:00:00:00:05:01", "Sonos"),
                                    ("192.168.0.80", "aa:00:00:00:05:01", "Sonos")], [])
    assert s.apply(beob, 1100, OFF) == []
    assert s.device("aa:00:00:00:05:01")["last_ip"] == "192.168.0.80"
