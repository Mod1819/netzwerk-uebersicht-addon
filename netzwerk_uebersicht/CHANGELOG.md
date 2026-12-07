# Changelog

## 0.9.1
- Vorgeschlagene Reservierungs-IPs werden gemerkt und keinem anderen Gerät mehr angeboten (die FRITZ!Box hält eine eingetragene Reservierung frei, auch wenn das Gerät sie noch nicht benutzt)
- Neuer Link „IP ist belegt? Andere IP“ im Aufräumplan, falls die FRITZ!Box eine vorgeschlagene IP ablehnt

## 0.9.0
- Neuer Tab „Aufräumplan“ (statt „Empfehlungen“): nummerierte Schritte mit Fortschrittsbalken „X von Y Geräten haben eine sichere feste IP“
  1. Akute Konflikte, 2. feste IPs am Gerät umziehen (mit Klick-Anleitung für Gen1-Shellys), 3. wichtige Geräte reservieren,
  4. unklare feste IPs per Knopf klären („Ist reserviert“ / „Ist am Gerät fest“), 5. restliche Geräte reservieren, 6. alte Einträge ausblenden
- Reservierungen in der FRITZ!Box werden erkannt (Gerät wechselt bei gleicher IP von DHCP auf „fest“) oder per „Erledigt“ bestätigt
- Doppelt belegte IP: das Gerät mit der eingetragenen IP wird erkannt, die Warnung sagt konkret, wer was tun muss
- Alte FRITZ!Box-Einträge (nie gesehen, 14 Tage weg, Handys mit privater MAC) erzeugen keine Warnungen mehr
- Ausfälle und Telegram-Test stehen jetzt im Tab Warnungen

## 0.8.0
- Telegram (oder jeder andere HA-Dienst mit `message`) für schwerwiegende Meldungen: Option `telegram_dienst`, z. B. `rest_command.telegram_daniel` oder `telegram_bot.send_message`
  - akute IP-Konflikte
  - Ausfälle von überwachten Geräten, wenn sie 30 Minuten bestehen (geplante Abschaltungen nie)
  - Netzwerkstörung: 5 oder mehr Geräte gleichzeitig weg = eine Sammelnachricht statt vieler einzelner
  - „wieder da“ bzw. „Konflikt behoben“, wenn es sich erledigt hat
- Button „Testnachricht schicken“ im Tab Empfehlungen

## 0.7.0
- Pro Gerät einstellbar, ob ein Ausfall gemeldet wird: „Überwachen“, „Darf aus sein (Timer/Shelly)“, „Vorübergehend aus“ (1 Tag, 1 Woche oder bis es wieder da ist, danach automatisch wieder überwacht). Auswahl in der Geräteliste, im Gerätefenster und direkt an jeder Ausfallmeldung
- Tagesrhythmus wird gelernt: Geht ein Gerät etwa zur selben Uhrzeit aus wie an einem Vortag (±1,5 Std.), ist das keine Störung. Gemeldet wird erst, wenn es nicht wie gewohnt zurückkommt
- Geplant ausgeschaltete Geräte erscheinen im IP-Raster schraffiert als „aus (geplant)“; ihre IP gilt weiter als belegt
- Ausfall-Überwachung greift jetzt auch bei Geräten, die nur meistens (ab 60 %) an sind

## 0.6.1
- Reservierungs-Empfehlung schlägt keine IP mehr vor, die bei einem anderen (auch schlafenden) Gerät vermutlich fest eingetragen ist
- Ausfälle werden schon nach 3 Stunden Beobachtung bewertet (vorher 6)

## 0.6.0
- Neuer Tab „Empfehlungen“
  - Gerade ausgefallen: Geräte, die sonst fast immer da sind oder sich im festen Rhythmus melden, jetzt aber länger als üblich fehlen, mit „seit wann“, Grund und was zu tun ist
  - Pro Gerät eine konkrete Ziel-IP zum Umziehen (jede nur einmal vergeben, dieselbe wie im Aufräum-Assistenten)
  - Welche Geräte in der FRITZ!Box reserviert werden sollten (IP gewechselt, IP verloren, sitzt auf der festen IP eines anderen Geräts)
- Ausfälle landen im Verlauf (mit Ende, wenn das Gerät zurück ist), als Sensor `sensor.netzwerk_ausfaelle` und optional als Push (`ausfall_melden`)
- Fehlalarm behoben: Geräte, die auf mehrere IPs antworten (z. B. Sonos), meldeten ständig einen IP-Wechsel

## 0.5.0
- Das Add-on fragt jeden Shelly selbst, ob seine IP am Gerät fest eingetragen ist oder per DHCP kommt.
  Die FRITZ!Box meldet nämlich auch Reservierungen („immer die gleiche IP“) als „fest“.
- Reservierte Geräte gelten als sauber: keine Warnung, der Assistent fasst sie nicht an
- Geräte, die nicht abgefragt werden können, stehen unter „Bitte prüfen“ statt unter „Risiko“
- Assistent stellt nur noch Shellys ab Gen2 automatisch um, Gen1 als Anleitung (die Gen1-Schnittstelle lehnt die Änderung ab)

## 0.4.1
- Assistent funktioniert auch, wenn der DHCP-Bereich in der FRITZ!Box schon verkleinert wurde: Shellys ziehen dann in den Bereich oberhalb davon
- Neuer Schritt: Bereich für feste IPs im Add-on passend zur FRITZ!Box setzen

## 0.4.0
- Neuer Tab „Aufräumen“: Assistent gegen IP-Konflikte, jeder Schritt nur nach Klick und Bestätigung
  - DHCP-Bereich der FRITZ!Box verkleinern (über TR-064)
  - Shellys (Gen1 und Gen2+) über ihre lokale Schnittstelle auf eine freie feste IP außerhalb des DHCP-Bereichs umstellen, mit Prüfung der MAC vorher und der Erreichbarkeit danach
  - Alles andere als Anleitung zum Selbermachen
- Neue Option `shelly_passwort` für Shellys mit Passwortschutz

## 0.3.0
- Jede Warnung mit Überschrift in Klartext, Erklärung und „Was tun?“ für genau dieses Gerät
- Rot = akuter Konflikt, orange = Risiko (feste IP im automatischen Bereich, noch kein Streit)
- Tab IP-Plan: konkreter Vorschlag, wie der DHCP-Bereich der FRITZ!Box aufgeteilt werden sollte, inkl. Liste der Geräte, die umziehen müssen
- Reservierungen dürfen im DHCP-Bereich liegen, dafür gibt es keine Warnung mehr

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
