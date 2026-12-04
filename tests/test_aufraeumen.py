import ipaddress

import pytest

import analyse
import aufraeumen
from netzplan import Netzplan, parse_bereich
from store import Beobachtung, Store

OFF, WEG = 600, 30 * 86400


def daniel_netz():
    p = Netzplan(netz=ipaddress.IPv4Network("192.168.0.0/24"), router="192.168.0.1",
                 statisch=parse_bereich("192.168.0.2-49"), reserviert=[],
                 dhcp_pool=parse_bereich("192.168.0.20-192.168.0.254"))
    s = Store(":memory:")
    beob = [Beobachtung(mac=f"aa:00:00:00:02:{i:02x}", ip=f"192.168.0.{20 + i}", online=True, address_source="dhcp")
            for i in range(58)]
    beob += [
        Beobachtung(mac="e8:68:e7:00:00:28", ip="192.168.0.128", online=True, address_source="static", name="shelly-waschmaschine"),
        Beobachtung(mac="aa:00:00:00:03:01", ip="192.168.0.130", online=True, address_source="static", name="Iobroker"),
        Beobachtung(mac="e8:68:e7:00:00:31", ip="192.168.0.131", online=False, address_source="static", name="shelly-offline", in_fritz=True),
        Beobachtung(mac="e8:68:e7:00:00:99", ip="192.168.0.200", online=True, address_source="static", name="shelly-tv"),
    ]
    s.apply(beob, 1000, OFF)
    geraete = [analyse.geraete_status(d, 1000, OFF, WEG) for d in s.devices()]
    konf = analyse.konflikte(geraete, p, {})
    raster = analyse.ip_raster(geraete, s.ip_history(), p, konf)
    return p, geraete, raster, analyse.dhcp_vorschlag(geraete, p)


def test_schritte_planen():
    p, geraete, raster, v = daniel_netz()
    st = aufraeumen.schritte(geraete, p, raster, v)
    ids = [x["id"] for x in st]
    assert ids[0] == "dhcp_bereich" and st[0]["params"] == {"von": v["dhcp_von"], "bis": v["dhcp_bis"]}
    shelly = next(x for x in st if x["id"] == "shelly:e8:68:e7:00:00:28")
    assert shelly["art"] == "auto" and shelly["params"]["alt"] == "192.168.0.128"
    assert ipaddress.IPv4Address(shelly["params"]["neu"]) >= ipaddress.IPv4Address(v["fest_von"])
    assert shelly["params"]["neu"] != "192.168.0.200"           # belegte IP wird nicht vergeben
    assert next(x for x in st if x["id"] == "manuell:aa:00:00:00:03:01")["art"] == "manuell"   # kein Shelly
    assert "offline" in next(x for x in st if x["id"] == "manuell:e8:68:e7:00:00:31")["aenderung"]
    assert not any("e8:68:e7:00:00:99" in x["id"] for x in st)   # liegt schon im neuen festen Bereich


class Antwort:
    def __init__(self, daten, status=200):
        self.daten, self.status_code = daten, status

    def json(self):
        return self.daten

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(response=self)


def test_shelly_gen2_umstellen(monkeypatch):
    gesendet = []
    monkeypatch.setattr(aufraeumen.time, "sleep", lambda s: None)
    monkeypatch.setattr(aufraeumen.requests, "get",
                        lambda url, **kw: Antwort({"mac": "E868E7000028", "gen": 2, "auth_en": False}))

    def post(url, json=None, **kw):
        gesendet.append((url, json))
        if url.endswith("WiFi.GetConfig"):
            return Antwort({"sta": {"enable": True, "ip": "192.168.0.128"}, "sta1": {"enable": False}})
        return Antwort({"id": 1, "result": {"restart_required": False}})
    monkeypatch.setattr(aufraeumen.requests, "post", post)
    text = aufraeumen.shelly_umstellen("e8:68:e7:00:00:28", "192.168.0.128", "192.168.0.150", "192.168.0.1", "255.255.255.0")
    assert "192.168.0.150" in text
    cfg = gesendet[1][1]["params"]["config"]["sta"]
    assert cfg == {"ipv4mode": "static", "ip": "192.168.0.150", "netmask": "255.255.255.0",
                   "gw": "192.168.0.1", "nameserver": "192.168.0.1"}


def test_shelly_falsche_mac_bricht_ab(monkeypatch):
    monkeypatch.setattr(aufraeumen.requests, "get", lambda url, **kw: Antwort({"mac": "AABBCCDDEEFF", "gen": 2}))
    monkeypatch.setattr(aufraeumen.requests, "post", lambda *a, **k: pytest.fail("darf nichts senden"))
    with pytest.raises(aufraeumen.ShellyFehler, match="anderes Gerät"):
        aufraeumen.shelly_umstellen("e8:68:e7:00:00:28", "192.168.0.128", "192.168.0.150", "192.168.0.1", "255.255.255.0")


def test_shelly_gen1_mit_passwortschutz_ohne_passwort(monkeypatch):
    monkeypatch.setattr(aufraeumen.requests, "get",
                        lambda url, **kw: Antwort({"mac": "E868E7000028", "type": "SHSW-1", "auth": True}))
    with pytest.raises(aufraeumen.ShellyFehler, match="Passwort"):
        aufraeumen.shelly_umstellen("e8:68:e7:00:00:28", "192.168.0.128", "192.168.0.150", "192.168.0.1", "255.255.255.0")


def test_shelly_gen1_umstellen(monkeypatch):
    aufrufe = []
    monkeypatch.setattr(aufraeumen.time, "sleep", lambda s: None)

    def get(url, params=None, **kw):
        aufrufe.append((url, params))
        return Antwort({"mac": "E868E7000028", "type": "SHSW-1", "auth": False})
    monkeypatch.setattr(aufraeumen.requests, "get", get)
    aufraeumen.shelly_umstellen("e8:68:e7:00:00:28", "192.168.0.128", "192.168.0.151", "192.168.0.1", "255.255.255.0")
    url, params = aufrufe[1]
    assert url.endswith("/settings/sta") and params["ipv4_method"] == "static" and params["ip"] == "192.168.0.151"


def test_schritte_wenn_dhcp_bereich_schon_verkleinert():
    p, geraete, raster, _ = daniel_netz()
    p.dhcp_pool = parse_bereich("192.168.0.20-192.168.0.149")
    konf = analyse.konflikte(geraete, p, {})
    raster = analyse.ip_raster(geraete, [], p, konf)
    v = analyse.dhcp_vorschlag(geraete, p)
    assert v is None
    st = aufraeumen.schritte(geraete, p, raster, v)
    ids = [x["id"] for x in st]
    assert "dhcp_bereich" not in ids
    assert ids[0] == "plan_anpassen" and st[0]["params"]["bereich"] == "192.168.0.150-192.168.0.254"
    shelly = next(x for x in st if x["id"] == "shelly:e8:68:e7:00:00:28")
    assert ipaddress.IPv4Address(shelly["params"]["neu"]) >= ipaddress.IPv4Address("192.168.0.150")
