# Netzwerk-Übersicht — Home Assistant Add-on

> Welche IPs sind belegt, frei oder wurden nie benutzt? Welche Geräte sind online, schlafen oder kommen regelmäßig wieder?
> Und vor allem: Wo schnappt sich ein Gerät die IP eines schlafenden Geräts?

---

## Was macht dieses Add-on?

Das Add-on scannt regelmäßig dein Heimnetz und fragt die **FRITZ!Box** nach ihrer Geräteliste. Es merkt sich jedes Gerät
mit IP-Historie und Rhythmus und zeigt dir alles in einer Seite in der HA-Seitenleiste.

### Features

- 🟩 **IP-Raster** – alle Adressen des Netzes als Kacheln: online, schlafend, offline (IP belegt), Konflikt, frei, nie benutzt
- 📋 **Geräteliste** – WLAN oder LAN, DHCP oder feste IP, zuletzt gesehen, Hersteller, eigener Name
- 😴 **Schlafende und wiederkehrende Geräte** – z. B. Tür-Sensoren, mit gelerntem Rhythmus („ca. alle 6 Std.“)
- 🚨 **Konflikterkennung**
  - zwei Geräte antworten gleichzeitig auf dieselbe IP
  - ein Gerät benutzt die IP eines schlafenden Geräts
  - ein Gerät hat eine feste IP mitten im DHCP-Bereich der FRITZ!Box (die häufigste Ursache)
- ⛔ **Ausfall-Überwachung** – meldet Geräte, die sonst fast immer da sind (oder sich im festen Rhythmus melden), aber jetzt länger als üblich fehlen, mit „seit wann“ und Grund. Geräte mit Zeitschaltung werden erkannt (Tagesrhythmus) oder pro Gerät auf „darf aus sein“ / „vorübergehend aus“ gestellt
- 💡 **Empfehlungen pro Gerät** – konkrete Ziel-IP zum Umziehen, welche Geräte in der FRITZ!Box reserviert werden sollten, was zu prüfen ist
- 🗺️ **IP-Plan** – Bereiche für feste IPs, Reservierungen und DHCP-Pool, mit „nächste freie IP“
- 📡 **Sensoren in HA** und **Push-Benachrichtigung** bei neuen Konflikten

---

## Installation

1. **Home Assistant öffnen** → Einstellungen → Add-ons → Add-on Store
2. Oben rechts auf **⋮ → Repositories** klicken
3. URL einfügen: `https://github.com/Mod1819/netzwerk-uebersicht-addon`
4. **Netzwerk-Übersicht** suchen und installieren
5. In der **Konfiguration** den FRITZ!Box-Zugang eintragen (siehe unten), dann starten
6. In der Seitenleiste erscheint **Netzwerk**

Updates kommen wie gewohnt über den Add-on Store.

---

## Einrichtung

### FRITZ!Box vorbereiten

1. **Heimnetz → Netzwerk → Netzwerkeinstellungen**: „Zugriff für Anwendungen zulassen“ aktivieren.
2. **System → FRITZ!Box-Benutzer**: einen Benutzer anlegen (z. B. `homeassistant`) mit dem Recht **„FRITZ!Box Einstellungen“**.
   Du kannst auch den Benutzer nehmen, den die FRITZ!Box-Integration in HA schon nutzt.

### Optionen

| Option | Bedeutung |
|---|---|
| `fritz_host` | IP der FRITZ!Box. Leer = Standard-Gateway |
| `fritz_user` / `fritz_password` | FRITZ!Box-Benutzer |
| `scan_intervall_sek` | Wie oft gescannt wird (Standard 120) |
| `statischer_bereich` | Bereich für Geräte mit fest eingestellter IP, z. B. `192.168.0.2-192.168.0.49` |
| `reservierter_bereich` | Bereich für FRITZ!Box-Reservierungen („immer die gleiche IP“), z. B. `192.168.0.50-192.168.0.149` |
| `dhcp_bereich` | Nur nötig, wenn die FRITZ!Box ihn nicht verrät. Wird sonst automatisch gelesen |
| `offline_nach_min` | Ab wann ein Gerät als offline gilt (Standard 10) |
| `verschwunden_nach_tage` | Ab wann ein Gerät als verschwunden gilt und seine IP als frei (Standard 30) |
| `benachrichtigung` | Notify-Dienst, z. B. `notify.mobile_app_dein_handy`. Leer = keine Push |
| `benachrichtigung_ab` | `hoch` = nur echte Konflikte, `mittel` = auch Risiken |
| `telegram_dienst` | HA-Dienst für schwerwiegende Meldungen per Telegram, z. B. `rest_command.telegram_daniel` (bekommt `message`) oder `telegram_bot.send_message`. Leer = aus |
| `ausfall_melden` | Push, wenn ein sonst immer erreichbares Gerät ausfällt (Standard an, braucht `benachrichtigung`) |
| `interface` / `netz` | Nur bei Sonderfällen, sonst automatisch |

Mehrere Bereiche gehen mit Komma: `192.168.0.2-49, 192.168.0.250-254`.

---

## Damit es keine Konflikte mehr gibt

1. **DHCP-Pool verkleinern**: in der FRITZ!Box unter Heimnetz → Netzwerk → Netzwerkeinstellungen → IPv4-Einstellungen,
   z. B. auf `192.168.0.150` bis `192.168.0.249`.
2. **Feste IPs nur außerhalb des Pools**: Server, Proxmox, NAS usw. in den statischen Bereich.
3. **Smart-Home-Geräte reservieren** statt am Gerät eine IP einzutragen: in der FRITZ!Box beim Gerät
   „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“. Dann vergibt die FRITZ!Box die Adresse nie an ein
   anderes Gerät, auch wenn der Sensor schläft.
4. Das Add-on zeigt dir unter **Warnungen**, welche Geräte noch falsch liegen, und im **IP-Plan** die nächste freie Adresse.

---

## Sensoren in Home Assistant

| Entity | Inhalt |
|---|---|
| `sensor.netzwerk_geraete_online` | Geräte online (Attribute: `wlan`, `lan`) |
| `sensor.netzwerk_geraete_schlafend` | schlafende Geräte |
| `sensor.netzwerk_freie_ips` | freie IPs (Attribute: `nie_benutzt`, `naechste_statisch`, `naechste_reserviert`) |
| `sensor.netzwerk_ip_konflikte` | Anzahl Konflikte (Attribut: `konflikte` mit Texten) |
| `sensor.netzwerk_ausfaelle` | Geräte, die gerade länger als üblich fehlen (Attribut: `geraete`) |
| `binary_sensor.netzwerk_ip_konflikt` | an, sobald ein Konflikt besteht |

---

## Gut zu wissen

- Das Add-on braucht `host_network` und Rechte für Netzwerk-Scans (ARP), sonst sieht es dein Heimnetz nicht.
- Die Weboberfläche ist nur über Home Assistant (Ingress) erreichbar, nicht direkt im Netz.
- Schlafende Geräte lernt das Add-on mit der Zeit. Nach ein paar Tagen sind Rhythmus und Konflikte aussagekräftig.
- Handys mit privater WLAN-Adresse (zufällige MAC) werden markiert und lösen keine Übernahme-Warnungen aus.

---

## Lizenz

© 2026 Mod1819 — Alle Rechte vorbehalten.
Dieses Add-on darf für den **persönlichen, nicht-kommerziellen** Gebrauch kostenlos genutzt werden.
Kommerzielle Nutzung, Weiterverteilung und Modifikation sind ohne ausdrückliche Genehmigung nicht gestattet.
