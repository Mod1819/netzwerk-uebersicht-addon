# Changelog

## 0.2.1
- Keine Übernahme-Warnung mehr, wenn dasselbe Gerät (gleicher Name) mit neuer MAC auftaucht

## 0.2.0
- Gerätenamen direkt auf den Kacheln im IP-Raster, Infos beim Drüberfahren mit der Maus
- Neue Ansicht „Liste nach Bereichen“ zum Aufklappen (feste IPs, Reservierungen, DHCP-Pool)
- Erklärung, was die Bereiche bedeuten
- Gerätedetails per Klick: seit wann offline, mögliche Ursache, Erreichbarkeit der letzten 7 Tage, frühere IPs, Ereignisse
- Verständlichere Hinweise, wo der FRITZ!Box-Zugang eingetragen wird

## 0.1.0
- Erste Version: IP-Raster, Geräteliste (WLAN/LAN, DHCP/fest), schlafende und wiederkehrende Geräte
- Konflikterkennung: doppelte IP, IP eines schlafenden Geräts übernommen, feste IP im DHCP-Pool
- Datenquellen: ARP-Scan und FRITZ!Box (TR-064), DHCP-Bereich wird aus der FRITZ!Box gelesen
- Sensoren in Home Assistant und Benachrichtigung bei neuen Konflikten
