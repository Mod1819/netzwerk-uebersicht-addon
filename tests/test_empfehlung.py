import ipaddress

import analyse
import aufraeumen
import empfehlung
from netzplan import Netzplan, parse_bereich
from store import Beobachtung, Store

OFF, WEG = 600, 30 * 86400
H = 3600


def plan():
    return Netzplan(netz=ipaddress.IPv4Network("192.168.0.0/24"), router="192.168.0.1",
                    statisch=parse_bereich("192.168.0.150-192.168.0.254"), reserviert=[],
                    dhcp_pool=parse_bereich("192.168.0.20-192.168.0.149"))


def auswerten(s, p, now):
    geraete = [analyse.geraete_status(d, now, OFF, WEG) for d in s.devices()]
    konf = analyse.konflikte(geraete, p, {})
    raster = analyse.ip_raster(geraete, s.ip_history(), p, konf)
    schritte = aufraeumen.schritte(geraete, p, raster, analyse.dhcp_vorschlag(geraete, p))
    return geraete, raster, schritte


def test_ausfall_dauerhaftes_geraet_und_ip_uebernahme():
    p, s = plan(), Store(":memory:")
    wasch = "bc:ff:4d:fc:bb:6b"
    for t in range(0, 24 * H, 120):  # 24 Std. immer da
        s.apply([Beobachtung(mac=wasch, ip="192.168.0.40", online=True, address_source="static", name="Waschmaschine",
                             in_fritz=True)], t, OFF)
    s.set_ip_modus(wasch, "static", 1, 0)
    now = 24 * H + 2 * H
    for t in range(24 * H, now + 1, 120):  # danach weg; Türkamera bekommt .40
        s.apply([Beobachtung(mac="08:9b:27:c0:5f:6d", ip="192.168.0.40", online=True, address_source="dhcp",
                             name="Türkamera"),
                 Beobachtung(mac=wasch, ip="192.168.0.40", online=False, address_source="static", name="Waschmaschine",
                             in_fritz=True)], t, OFF)
    geraete, raster, schritte = auswerten(s, p, now)
    aus = empfehlung.ausfaelle(geraete, s.anwesenheit(now - empfehlung.FENSTER_S), now, OFF)
    assert [a["mac"] for a in aus] == [wasch]
    assert "Türkamera" in aus[0]["text"] and aus[0]["art"] == "dauerhaft"

    em = {e["mac"]: e for e in empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), now)}
    w = em[wasch]
    assert w["aktion"] == "umziehen" and w["ziel_ip"] == "192.168.0.150" and "Sobald" in w["wie"]
    k = em["08:9b:27:c0:5f:6d"]  # sitzt auf der festen IP der Waschmaschine: woanders reservieren
    assert k["aktion"] == "reservieren" and k["ziel_ip"] not in ("192.168.0.40", None)


def test_kurz_weg_ist_kein_ausfall_und_handy_wird_ignoriert():
    p, s = plan(), Store(":memory:")
    for t in range(0, 12 * H, 120):
        s.apply([Beobachtung(mac="00:11:22:00:00:01", ip="192.168.0.21", online=True),
                 Beobachtung(mac="da:00:00:00:00:02", ip="192.168.0.22", online=True)], t, OFF)  # private MAC
    now = 12 * H + 11 * 60
    geraete, _, _ = auswerten(s, p, now)
    assert empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF) == []
    now = 12 * H + 40 * 60
    geraete, _, _ = auswerten(s, p, now)
    assert [a["mac"] for a in empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF)] == ["00:11:22:00:00:01"]


def test_rhythmus_geraet_erst_bei_doppelter_pause():
    p, s = plan(), Store(":memory:")
    mac = "00:11:22:00:00:05"
    t = 0
    for _ in range(8):  # 10 Min. wach, 2 Std. Schlaf
        for x in range(t, t + 600, 120):
            s.apply([Beobachtung(mac=mac, ip="192.168.0.30", online=True)], x, OFF)
        for x in range(t + 600, t + 600 + 2 * H, 120):
            s.apply([], x, OFF)
        t += 600 + 2 * H
    letzte = t - 2 * H - 120
    geraete, _, _ = auswerten(s, p, letzte + 3 * H)
    assert empfehlung.ausfaelle(geraete, s.anwesenheit(0), letzte + 3 * H, OFF) == []
    geraete, _, _ = auswerten(s, p, letzte + 5 * H)
    aus = empfehlung.ausfaelle(geraete, s.anwesenheit(0), letzte + 5 * H, OFF)
    assert aus and aus[0]["art"] == "rhythmus"


def test_reservieren_nach_ip_wechsel_behaelt_aktuelle_ip():
    p, s = plan(), Store(":memory:")
    mac = "00:11:22:00:00:07"
    s.apply([Beobachtung(mac=mac, ip="192.168.0.60", online=True, address_source="dhcp", name="Gartenkamera")], 0, OFF)
    s.apply([], 1200, OFF)
    s.apply([Beobachtung(mac=mac, ip="192.168.0.61", online=True, address_source="dhcp", name="Gartenkamera")], 2400, OFF)
    for i in s.apply([Beobachtung(mac=mac, ip="192.168.0.61", online=True, address_source="dhcp", name="Gartenkamera")], 2500, OFF):
        s.log_info(i, 2500)
    s.log_info({"kind": "ip_wechsel", "mac": mac, "ip": "192.168.0.61", "text": "x"}, 2400)
    geraete, raster, schritte = auswerten(s, p, 2500)
    em = empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 2500)
    assert len(em) == 1 and em[0]["aktion"] == "reservieren" and em[0]["ziel_ip"] == "192.168.0.61"


def test_manuelle_geraete_bekommen_verschiedene_ziel_ips():
    p, s = plan(), Store(":memory:")
    beob = [Beobachtung(mac=f"aa:00:00:00:01:{i:02x}", ip=f"192.168.0.{40 + i}", online=True, address_source="static",
                        name=f"PC{i}") for i in range(3)]
    s.apply(beob, 0, OFF)
    for b in beob:
        s.set_ip_modus(b.mac, "static", None, 0)
    geraete, raster, schritte = auswerten(s, p, 0)
    em = empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 0)
    ziele = [e["ziel_ip"] for e in em]
    assert ziele == ["192.168.0.150", "192.168.0.151", "192.168.0.152"]
    assert all(x["params"].get("ziel") in ziele for x in schritte if x["typ"] == "anleitung")


def _dauerhaft(s, mac, von, bis, ip="192.168.0.93"):
    for t in range(von, bis, 120):
        s.apply([Beobachtung(mac=mac, ip=ip, online=True, name="wled")], t, OFF)


def test_darf_aus_und_pause_unterdruecken_ausfall():
    p, s = plan(), Store(":memory:")
    mac = "00:11:22:00:00:20"
    _dauerhaft(s, mac, 0, 10 * H)
    now = 11 * H
    geraete, _, _ = auswerten(s, p, now)
    assert len(empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF)) == 1
    s.set_device(mac, erwartung="darf_aus")
    geraete, _, _ = auswerten(s, p, now)
    assert empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF) == []
    s.set_device(mac, erwartung="pause", pause_bis=now + H)
    geraete, _, _ = auswerten(s, p, now)
    assert empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF) == []
    geraete, _, _ = auswerten(s, p, now + 2 * H)  # Pause abgelaufen
    assert len(empfehlung.ausfaelle(geraete, s.anwesenheit(0), now + 2 * H, OFF)) == 1


def test_pause_bis_wieder_da_endet_von_selbst():
    s = Store(":memory:")
    mac = "00:11:22:00:00:21"
    _dauerhaft(s, mac, 0, H)
    s.set_device(mac, erwartung="pause")
    s.apply([], 3 * H, OFF)
    assert s.device(mac)["erwartung"] == "pause"
    s.apply([Beobachtung(mac=mac, ip="192.168.0.93", online=True)], 4 * H, OFF)
    assert s.device(mac)["erwartung"] == ""


def test_tagesrhythmus_wird_gelernt():
    p, s = plan(), Store(":memory:")
    mac = "00:11:22:00:00:22"
    tag = 86400
    _dauerhaft(s, mac, 7 * H, 23 * H)              # Tag 1: 7–23 Uhr an
    _dauerhaft(s, mac, tag + 7 * H, tag + 23 * H + 1800)  # Tag 2: geht 23:30 aus
    for now, erwartet in ((tag + 23 * H + 3 * H, 0),     # 2:30 nachts: normal
                          (tag + 24 * H + 9 * H, 1)):    # 9 Uhr morgens noch nicht zurück: Ausfall
        geraete, _, _ = auswerten(s, p, now)
        sess = s.alle_sessions(0)
        aus = empfehlung.ausfaelle(geraete, s.anwesenheit(0), now, OFF, sess)
        assert len(aus) == erwartet, now


def test_telegram_planen():
    import alarm
    g = lambda mac, st="offline": {"mac": mac, "status": st, "anzeigename": mac, "last_ip": "192.168.0.9"}  # noqa: E731
    a = lambda mac, seit: {"key": f"ausfall:{mac}", "name": mac, "seit": seit, "text": "weg", "empfehlung": "Strom"}  # noqa: E731
    now = 10000
    # erst nach 30 Min.
    n, ges = alarm.planen([a("m1", now - 600)], [], [g("m1")], {}, now)
    assert n == [] and ges == {}
    n, ges = alarm.planen([a("m1", now - 2000)], [], [g("m1")], {}, now)
    assert len(n) == 1 and "m1" in n[0] and "ausfall:m1" in ges
    n, ges = alarm.planen([a("m1", now - 2000)], [], [g("m1")], ges, now + 120)
    assert n == []  # nicht doppelt
    n, ges = alarm.planen([], [], [g("m1", "online")], ges, now + 240)
    assert len(n) == 1 and n[0].startswith("✅") and ges == {}
    # viele auf einmal -> eine Sammelnachricht
    viele = [a(f"m{i}", now - 2000) for i in range(6)]
    n, ges = alarm.planen(viele, [], [g(f"m{i}") for i in range(6)], {}, now)
    assert len(n) == 1 and "Netzwerkstörung" in n[0] and len(ges) == 6
    # darf-aus gesetzt (Ausfall verschwindet, Gerät offline): keine „wieder da“-Nachricht
    n, ges = alarm.planen([], [], [g(f"m{i}") for i in range(6)], ges, now + 60)
    assert n == [] and ges == {}


def test_reservierung_wird_erkannt_und_altlasten():
    p, s = plan(), Store(":memory:")
    mac = "00:11:22:00:00:30"
    s.apply([Beobachtung(mac=mac, ip="192.168.0.60", online=True, address_source="dhcp", name="Kamera")], 0, OFF)
    s.apply([Beobachtung(mac="00:11:22:00:00:31", ip="192.168.0.61", online=False, address_source="static",
                         name="alt", in_fritz=True)], 0, OFF)
    geraete, raster, schritte = auswerten(s, p, 100)
    em = {e["mac"]: e for e in empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 100)}
    assert em[mac]["aktion"] == "reservieren" and not em[mac]["dringend"]
    assert em["00:11:22:00:00:31"]["aktion"] == "altlast"
    assert not any(k["kind"] == "pruefen" for k in analyse.konflikte(geraete, p, {}))
    # Daniel hakt in der FRITZ!Box „immer gleiche IP“ an: FRITZ meldet jetzt static bei gleicher IP
    s.apply([Beobachtung(mac=mac, ip="192.168.0.60", online=True, address_source="static", name="Kamera")], 200, OFF)
    geraete, raster, schritte = auswerten(s, p, 200)
    g = next(x for x in geraete if x["mac"] == mac)
    assert g["fest_art"] == "reserviert"
    em = {e["mac"]: e for e in empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 200)}
    assert mac not in em


def test_vorgeschlagene_reservierungs_ip_bleibt_gesperrt():
    p, s = plan(), Store(":memory:")
    # Shelly mit fester IP .40, zwei DHCP-Geräte, die auf fremden festen IPs sitzen würden
    s.apply([Beobachtung(mac="00:11:22:00:00:40", ip="192.168.0.40", online=True, address_source="dhcp", name="Kamera")], 0, OFF)
    s.apply([Beobachtung(mac="00:11:22:00:00:41", ip="192.168.0.40", online=False, address_source="static", name="Shelly")], 0, OFF)
    s.set_device("00:11:22:00:00:41", ip_bestaetigt="am_geraet")
    geraete, raster, schritte = auswerten(s, p, 10)
    vm = {"00:11:22:00:00:99": "192.168.0.20"}   # früher einem anderen Gerät vorgeschlagen
    em = {e["mac"]: e for e in empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 10, vm)}
    ziel = em["00:11:22:00:00:40"]["ziel_ip"]
    assert ziel and ziel != "192.168.0.20" and vm["00:11:22:00:00:40"] == ziel
    em = {e["mac"]: e for e in empfehlung.empfehlungen(geraete, p, raster, schritte, s.events(500), 20, vm)}
    assert em["00:11:22:00:00:40"]["ziel_ip"] == ziel   # stabil
