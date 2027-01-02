# inbox-cleanup · MailGuard 0.5 Alpha

MailGuard prüft neue Nachrichten mehrerer IMAP-Postfächer, verschiebt Treffer in den Spamordner und sendet auf Wunsch einen gemeinsamen Tagesbericht.

**Vibe coded · KI-gestützt entwickelt.** Experimenteller IMAP-Filter mit deutscher Weboberfläche für ein privates, vertrauenswürdiges Netzwerk. Kein unabhängiges Sicherheitsaudit. Zuerst mit einem Testpostfach und im Simulationsmodus betreiben.

## Installation mit fertigem Docker-Image

MailGuard ist für Linux auf AMD64 und ARM64 verfügbar. Docker lädt das passende Image aus der [GitHub Container Registry](https://github.com/users/smashzap-labs/packages/container/package/inbox-cleanup). Für die Installation auf der Synology brauchst du weder Git noch Web Station oder einen lokalen Build.

**Du hast MailGuard schon eingerichtet?** Gehe direkt zu [Updates](#updates). Deine Benutzer und Einstellungen liegen im Volume `state`.

### Zugriff wählen

| Einsatz | Compose-Datei | Aufruf |
|---|---|---|
| Synology im privaten LAN | [compose.synology-lan.yaml](compose.synology-lan.yaml) | HTTP über die NAS-IP, z. B. `http://192.168.178.100:8098` |
| Synology mit HTTPS-Reverse-Proxy | [compose.synology.yaml](compose.synology.yaml) | HTTPS über den eingerichteten Hostnamen |
| Docker Desktop auf demselben PC | [compose.synology.yaml](compose.synology.yaml) | [http://localhost:8098](http://localhost:8098) |

**HTTP im LAN** überträgt Anmeldedaten, Sitzung und eingegebene Postfachkennwörter unverschlüsselt. Beschränke TCP-Port 8098 auf vertrauenswürdige Geräte und richte keine Portweiterleitung im Router ein. Die IP-Bindung allein filtert keine Quelladressen. Für HTTPS bleibt das Secure-Attribut des Sitzungscookies aktiv.

### Synology Container Manager

1. Installiere **Container Manager** im Paket-Zentrum. Lege in der File Station einen eigenen Ordner an, etwa `docker/inbox-cleanup`.
2. Öffne **Container Manager → Projekt → Erstellen**. Wähle den Namen `inbox-cleanup` und den angelegten Projektordner.
3. Wähle als Quelle den Editor für `docker-compose.yml`. Für direkten LAN-Zugriff kopiere die folgende Vorlage hinein und ersetze **192.168.178.100** durch die feste LAN-Adresse deiner Synology. Alternativ kannst du die passende Datei aus der Tabelle als `docker-compose.yml` hochladen.
4. Lass das Webportal über Web Station deaktiviert. Schließe den Assistenten ab und starte das Projekt. Der erste Start lädt das Image herunter. Prüfe unter **Container**, ob der Dienst läuft.
5. Lege im laufenden Container das [erste Benutzerkonto](#benutzer-anlegen) an.

```yaml
# Nur für ein vertrauenswürdiges LAN. Beispiel-IP durch die LAN-IP des NAS ersetzen.
services:
  mailguard:
    image: ghcr.io/smashzap-labs/inbox-cleanup:0.5.3
    restart: unless-stopped
    environment:
      SECURE_COOKIES: "false"
    ports:
      - "192.168.178.100:8098:8098"
    volumes:
      - state:/data
    security_opt:
      - no-new-privileges:true
    cap_drop: [ALL]
    read_only: true
    tmpfs:
      - /tmp
volumes:
  state:
```

**Alternative mit HTTPS** – Verwende die Vorlage `compose.synology.yaml`. Sie bindet den Port an `127.0.0.1`. Richte in DSM unter **Systemsteuerung → Anmeldeportal → Erweitert → Reverse Proxy** eine HTTPS-Quelle mit internem Hostnamen und passendem Zertifikat ein. Das Ziel ist HTTP auf `127.0.0.1`, Port `8098`. Öffne den HTTPS-Hostnamen im Browser. Beschränke den Zugriff auf LAN oder VPN.

### Docker Compose über das Terminal

Speichere die gewählte Vorlage als `docker-compose.yml` in einem eigenen Ordner. Öffne dort ein Terminal. Verwende unter Windows Docker Desktop mit Linux-Containern.

```sh
docker compose pull
docker compose up -d
docker compose ps
```

### Benutzer anlegen

MailGuard hat keine voreingestellten Zugangsdaten. Wähle **einen** der beiden Wege und ersetze `demo` durch deinen gewünschten Benutzernamen. Er darf 1 bis 48 Buchstaben, Ziffern, Punkte, Unterstriche oder Bindestriche enthalten.

**In DSM** öffnest du unter **Container** den laufenden MailGuard-Container des Projekts. Öffne dessen Terminal und starte bei Bedarf eine Shell mit `/bin/sh`. Gib dort ein:

```sh
cd /app
python app.py adduser demo
```

**Auf dem Docker-Host** führst du im Projektordner stattdessen diesen Befehl aus:

```sh
docker compose exec mailguard python app.py adduser demo
```

Gib das Passwort zweimal ein. Die Eingabe bleibt unsichtbar. Ab Version **0.5.1** sind mindestens **8 Zeichen** erforderlich. Version 0.5.0 verlangt noch 12. Verwende ein langes, einzigartiges Passwort. Sobald „Konto angelegt.“ erscheint, kannst du dich unter der gewählten Adresse anmelden. Wiederhole den Befehl mit einem anderen Namen für jeden weiteren Benutzer.

### MailGuard-Passwort ändern

Ab **0.5.2** verwaltest du bestehende Konten im Terminal des laufenden Containers. Ersetze in den Beispielen `demo` durch den genauen Benutzernamen. Beide Verwaltungsbefehle funktionieren **ohne bisheriges Passwort** und stehen nur über die Kommandozeile zur Verfügung. Beschränke den Zugriff auf das Container-Terminal auf vertrauenswürdige Administratoren. Wer dort Befehle ausführen kann, kann ein Konto löschen oder das Passwort neu setzen und sich anschließend mit diesem Konto anmelden.

Im Container-Terminal unter DSM ausführen:

```sh
cd /app
python app.py passwd demo
```

Alternativ im Projektordner auf dem Docker-Host:

```sh
docker compose exec mailguard python app.py passwd demo
```

1. Prüfe den angezeigten Benutzernamen.
2. Gib das neue Passwort mit mindestens acht Zeichen zweimal verdeckt ein.
3. Melde dich nach der Bestätigung im Browser erneut an. Alle bisherigen Sitzungen dieses Kontos verlieren den Zugriff. Regeln, Postfächer und gespeicherte Mailserver-Kennwörter bleiben erhalten.

Auch bei einem vergessenen Passwort verwendest du `passwd`. Der Befehl `adduser` überschreibt kein bestehendes Konto.

### Benutzer löschen

**Die Löschung ist dauerhaft.** Sie entfernt das lokale MailGuard-Konto einschließlich der Regeln, gespeicherten Zugangsdaten, Ordnerlisten, Berichts- und Prüfstände. Andere Benutzer sowie die Postfächer und E-Mails beim Anbieter bleiben erhalten. Bereits erstellte Exporte und Sicherungen bleiben ebenfalls bestehen. Falls du die Konfiguration später wieder benötigst, exportiere sie vor der Löschung.

Im Container-Terminal unter DSM ausführen:

```sh
cd /app
python app.py deluser demo
```

Alternativ im Projektordner auf dem Docker-Host:

```sh
docker compose exec mailguard python app.py deluser demo
```

Tippe den Benutzernamen zur Bestätigung exakt ein. Es wird kein Passwort abgefragt. Eine abweichende Eingabe bricht den Vorgang ab. Passwortänderung und Löschung warten gegebenenfalls auf laufende Prüfungen dieses Kontos. Nach der Erfolgsmeldung ist kein Container-Neustart nötig.

### Gespeicherte Mailserver-Passwörter aktualisieren

- **IMAP** – Ändere das Passwort beim Mailanbieter. Öffne danach in MailGuard **Postfächer → Bearbeiten**, trage das neue Passwort ein, klicke auf **Verbindung testen & übernehmen** und speichere die Änderungen.
- **SMTP** – Aktualisiere das Kennwort separat im Passwortfeld unter **Tagesbericht** und speichere. Das gilt auch, wenn IMAP und SMTP beim Anbieter dasselbe Kennwort verwenden.

### Erste Inbetriebnahme

Neue Benutzer starten in der Simulation. Richte unter [Postfächer und Simulation](#postfächer-und-simulation) zunächst ein Testpostfach ein. Prüfe das Ergebnis von „Jetzt simulieren“ und die Anzeige „Letzte Prüfung“, bevor du auf Live umstellst. Die automatische Prüfung setzt beim ersten Zugriff einen Startpunkt. Sende die Testmail für den Live-Betrieb erst anschließend.

## Updates

Für ein Update von 0.5.2 auf 0.5.3 änderst du im **bestehenden Projekt** nur die Image-Zeile unter `services.mailguard`:

```yaml
image: ghcr.io/smashzap-labs/inbox-cleanup:0.5.3
```

1. Wähle die gewünschte veröffentlichte Versionsnummer in der [Registry](https://github.com/users/smashzap-labs/packages/container/package/inbox-cleanup). Sichere deine Konfiguration vor dem Update.
2. Öffne in DSM **Container Manager → Projekt → inbox-cleanup → Details → YAML-Konfigurationen**. Ersetze die bisherige Image-Zeile. Behalte den Projektnamen, alle Port- und Cookie-Einstellungen und insbesondere `state:/data` bei.
3. Speichere und bestätige die erneute Bereitstellung. Docker lädt die fehlende Version und erstellt den Container neu. Ein bloßer Neustart übernimmt keine geänderte Image-Version. **Projekt und Volume nicht löschen oder bereinigen.**
4. Prüfe den Image-Tag in den Containerdetails und melde dich erneut an. Benutzer und Regeln bleiben erhalten. Ein JSON-Import ist für das Update nicht erforderlich.

Alternativ bearbeitest du die Compose-Datei auf dem Host und führst im selben Verzeichnis `docker compose pull` und `docker compose up -d` aus.

## Funktionsweise

- Ein Prozess mit FastAPI, statischem HTML und JavaScript, SQLite und Hintergrundprüfung. Nur eine Instanz mit einem Worker starten.
- Getrennte Anmeldungen, Regeln, Postfächer und Tagesberichte. Nur der NAS-Administrator legt lokale Konten an. Alle Nutzer müssen vertrauenswürdig sein, da sie die Zielserver angeben. Kein öffentlicher Betrieb.
- Zehn Minuten Pause zwischen Prüfrunden. Beim ersten erfolgreichen Zugriff und nach Wechsel von UIDVALIDITY beginnt die Beobachtung ab der nächsten UID. Nachrichten, die davor eintreffen, bleiben außen vor. Die automatische Simulation verbraucht Prüfstände wie der Live-Betrieb. Die manuelle Simulation arbeitet unabhängig davon.
- Automatisch wird ausschließlich INBOX gefiltert, auch neue bereits gelesene Mails. Ein erneutes Verschieben in INBOX kann eine neue UID erzeugen. Vor der Rückholung die Regel ändern. Keine Löschfunktion. Der Provider kann Spam automatisch löschen.
- Regeln vergleichen Kopfzeilen einschließlich Anzeigenamen ohne Beachtung der Großschreibung. Absender sind fälschbar. Bei „alle“ gilt UND, bei „eine“ ODER. Punkte summieren sich, „Erlauben“ und „Spam“ entscheiden sofort. Ohne passende Regeln wird nichts verschoben. Der letzte Treffer pro Konto erscheint mit UID und Regelnamen.
- Ab der eingestellten Stunde in Europe/Berlin je Nutzer eine Textmail mit Absender und Betreff aus allen eingestellten Spamordnern. Auch direkt vom Provider aussortierte Nachrichten werden erfasst. Kein Lesen von Anhängen oder Nachrichtentexten. Der Spamordner wird beim Start initialisiert, anschließend beim Bericht nur lesend abgefragt. In derselben Runde neu verschobene Treffer erscheinen im nächsten Bericht. Simulation unterbindet Verschieben, aber nicht den Versand.
- Bei SMTP-Fehler erneuter Versuch im nächsten Durchlauf. Fehlende Konten werden bei Teilfehlern im Bericht genannt. Deren Nachrichten werden nach erfolgreicher Wiederverbindung im nächsten fälligen Bericht nachgeholt. Bei Abbruch direkt nach Versand sind Duplikate möglich.

## Regeln und Punkte

Alle Listen und festen Regeln gelten für alle Postfächer desselben Benutzers. Bestehende Konten behalten ihre Einstellungen. Neue Konten starten mit dem allgemeinen Regelprofil in der Simulation. Die Reihenfolge gilt für Simulation und Live-Betrieb.

1. **Whitelist** erlaubt passende Absender bei bestätigtem DMARC-Pass. Ohne Bestätigung geht die Prüfung weiter.
2. **Blacklist** verschiebt passende Absender direkt in den Spamordner.
3. **Individuelle Regeln** können Punkte hinzufügen oder abziehen und mit „Spam“ oder „Erlauben“ sofort entscheiden.
4. **Feste Regeln** vergeben je Prüfung höchstens einmal Punkte. Ohne direkte Entscheidung zählt die Summe ab dem eingestellten Grenzwert als Spam.

Die Listen prüfen die vollständige Absenderadresse ohne Anzeigenamen. `*@example.org` erfasst die Hauptdomain, `*@*.example.org` die Subdomains. `?` ersetzt ein Zeichen, `*` beliebig viele. Beide Listen, einzelne Einträge und sämtliche Regeln lassen sich ausschalten.

### Allgemeines Regelprofil

Unter **Regeln → Regelprofil übernehmen** das mitgelieferte Profil in den aktuellen Entwurf laden. Anschließend simulieren und bei Bedarf speichern. Bestehende individuelle Regeln mit gleichem Namen bleiben erhalten, fehlende werden angehängt. Die Anwendung ergänzt eigene Domainlisten um die Profilwerte. Sie setzt den Grenzwert auf 50 und aktiviert alle elf festen Prüfungen mit ihren Profilwerten. Dazu gehören 176 geschützte Domains für den Ähnlichkeitsvergleich und DNS-Abfragen der Absenderdomains. Eigene Adressen, Whitelist, Blacklist, Postfächer und Zugangsdaten bleiben erhalten. Bis zum Speichern gilt im Hintergrund der bisherige Modus.

Das Profil enthält 26 individuelle Regeln. Der Gmail-Vorfilter vergibt 40 Punkte für „@gmail.com“ oder „@googlemail.com“ im From-Feld. Damit reichen 10 weitere Punkte für Spam. Auch Endungen wie .shop und .email bringen jeweils 40 Punkte. Die Regel „Insta Social Media Accounts“ stuft bestimmte Instagram-Empfehlungen und Rückblicke direkt als Spam ein. Prüfe diese Treffer vor dem Live-Betrieb in der Simulation. Persönliche Adressen sind im Profil nicht hinterlegt.

| Filter | Konfiguration |
|---|---|
| Host Europe · Spam-Level | Der Schalter zählt jedes Plus aus einem eindeutigen `X-HE-Spam-Level` als einen Punkt. `+++` ergibt drei Punkte. Ein fehlender, mehrfacher, ungültiger oder mit `/` belegter Header ergibt null. Betreffmarkierungen und X-HE-Spam-Score werden dafür nicht ausgewertet. Das Signal gilt für alle Konten und wird nicht auf seine Herkunft überprüft. |
| Domain und Endung | Domainmuster oder Endungen, jeweils ein Eintrag pro Zeile |
| Absendermuster | Ziffernanteil, zufällig wirkender Name vor dem @ und Bindestriche. Die Sensibilität skaliert den Beitrag bis zum Maximum. |
| Wegwerf-Mail | Lokale, editierbare Startliste von Wegwerf-Mail-Domains einschließlich Subdomains |
| Ähnlichkeit | Geschützte Domains. Höhere Sensibilität senkt die Ähnlichkeitsschwelle. Echte Domains samt Subdomains sind ausgenommen. |
| Unicode | Heuristik für optisch ähnliche Unicode-Zeichen, einschließlich dekodierter Punycode-Domains. Keine vollständige Zeichenliste. |
| DNS | Nur eine DNS-Antwort NXDOMAIN ergibt Punkte. Der konfigurierte DNS-Resolver sieht angefragte Domains. Fehlende MX-Einträge oder Zeitüberschreitungen ergeben keine Punkte. |
| Eigene Adresse | Eigene Adresse und bestätigtes DMARC-Fail. Ergänze bei separaten Logins und Aliasen die tatsächlichen Adressen. |

**Vertrauenswürdiger Prüfserver** ist die Kennung vor dem ersten Semikolon im obersten Authentication-Results-Header (authserv-id). Nur setzen, wenn der Provider diesen Header zuverlässig selbst setzt und gefälschte Ergebnisse mit seiner Kennung entfernt. Ein passender Name allein genügt nicht als Nachweis. MailGuard übernimmt nur ein eindeutiges DMARC-Ergebnis mit zur Absenderdomain passendem header.from. DMARC bestätigt die Domain, nicht das einzelne Postfach. Ohne sichere Zuordnung das Feld leer lassen. Dann erfolgt weder eine automatische Freigabe über die Whitelist noch eine Wertung für eine gefälschte eigene Adresse.

## Postfächer und Simulation

1. Unter Postfächer Server, Login und Kennwort eintragen. „Verbindung testen & übernehmen“ prüft den IMAP-Zugriff und lädt die Ordner. MailGuard schlägt den vom Server markierten Junk-Ordner oder einen Ordner namens Spam oder Junk vor. Ziel prüfen und im Dropdown auswählen.
2. Beim Speichern werden neue und geänderte Zugänge sowie ihr Zielordner erneut geprüft. Bei einem Fehler bleibt die vorherige Konfiguration aktiv. Über „Bearbeiten“ die gesperrten Zugangsdaten ändern. „Ordner aktualisieren“ erneuert die lokal zwischengespeicherte Liste. Bei Server- oder Loginwechsel ist ein neues Kennwort erforderlich.
3. Unter „Simulation über alle Ordner“ 1 bis 500 Nachrichten je Konto wählen (Standard 50). „Jetzt simulieren“ prüft die neuesten Nachrichten aus allen lesbaren IMAP-Ordnern zusammen mit den aktuellen Formularregeln, auch vor dem Speichern. Alle Nachrichten erscheinen mit Ergebnis. Ein Klick zeigt Treffer, Einzelpunkte, Zwischensummen, offene Prüfungen und die abschließende Entscheidung. Der manuelle Durchlauf ändert keine Lesemarkierungen, verschiebt nichts und versendet keinen Bericht. Der gespeicherte Hintergrundmodus läuft weiter. Um Live-Verschiebungen zu stoppen, zuerst Simulation speichern.
4. Zum dauerhaften Übernehmen der Anzahl „Änderungen speichern“ wählen. Fehler je Konto stehen unter „Letzte Prüfung“. Die Ansicht mit „Aktualisieren“ neu laden.

Spamordner aus der IMAP-Liste wählen. IMAP über TLS auf 993, im Live-Modus ist MOVE erforderlich. Die Anzeige dekodiert IMAP-Ordnernamen in Modified UTF-7. Ein gültiges Spamziel vor Live-Betrieb im Bericht prüfen.

SMTP optional auf Port 465 mit direktem TLS. Als Absender eine gültige E-Mail-Adresse eintragen. Für einen abweichenden Benutzernamen (etwa bei Host Europe) den optionalen SMTP-Login ausfüllen. Ohne Angabe verwendet MailGuard wie bisher die Absenderadresse zur Anmeldung. Nach Wechsel von Server oder Anmeldename das SMTP-Passwort erneut eingeben. Für Gmail ist derzeit ein unterstütztes App-Passwort erforderlich, kein OAuth. Konten ohne diese Möglichkeit sind noch nicht kompatibel. Siehe [Google-Hilfe](https://support.google.com/mail/answer/185833?hl=de).

### Auswahl der Nachrichten

Die manuelle Simulation berücksichtigt auch Spam, Papierkorb, Archiv, Gesendet, Entwürfe und eigene Unterordner, sofern sie über IMAP sichtbar sind. Das Limit gilt für das gesamte Postfach. So liefert ein Konto mit leerem Posteingang weiterhin Ergebnisse. Pro Konto erscheint bei identischer Message-ID nur die neueste Kopie. Ohne Message-ID bleiben Nachrichten separat. Sortiert wird nach dem internen IMAP-Datum (INTERNALDATE), das beim Import oder Verschieben vom ursprünglichen Versanddatum abweichen kann.

Die Anwendung liest nur Kopfzeilen und Datumsangaben. Für die Auswahl kann sie mehr Nachrichten abrufen als anschließend bewertet werden. Viele Ordner können den Test verlängern. Bei einem nicht lesbaren Ordner erscheint ein Hinweis. „Spam“ und „Kein Spam“ zeigen die Regelentscheidung. Der tatsächliche Ordner steht darunter. Der Hintergrunddienst prüft weiterhin nur neue Eingänge und liest Spam für den Tagesbericht.

## Private Daten und Wiederherstellung

„Gespeicherten Stand exportieren“ erzeugt pro Nutzer eine JSON-Datei mit Kontonamen, Servern, Ordnern, Adressen, Regeln, Betriebsart und Berichtsoptionen. **Die Datei enthält personenbezogene Daten und gehört ausschließlich in eine private Sicherung außerhalb von Git.** Keine Zugangspasswörter, Schlüssel, Sitzungen, Nachrichten oder Prüfstände. Niemals Geheimnisse in Regelnamen oder Suchtexte eintragen.

Nach Neuinstallation Benutzer neu anlegen, anmelden, eigene JSON-Datei als Entwurf laden, alle Server und die Berichtsadresse prüfen, Kennwörter neu eingeben, Verbindungen testen und speichern. Der Import ersetzt die eigene Konfiguration und startet in Simulation mit neuen Prüfständen. Während des Ausfalls eingegangene Mails manuell prüfen.

Das Docker-Volume state enthält die Datenbank und den lokalen Schlüssel. Passwörter sind mit Fernet verschlüsselt, der Schlüssel liegt im selben Volume. NAS-Administratoren mit Volume-Zugriff können die Daten lesen. Datenbank, Volume, Exporte, echte Testdaten und Logs niemals veröffentlichen. Die Git- und Docker-Listen lassen nur explizit freigegebene Dateien zu. Neue Quelltexte entsprechend ergänzen. Bei Updates denselben Projektnamen und das Volume behalten.

## Entwicklung

Python 3.12 mit Zeitzonendaten. In einer virtuellen Umgebung ausführen.

```sh
python -m pip install -r requirements.txt
python -m unittest -v
```

Die Tests verwenden künstliche Daten und simulierte Mailserver. Docker-Build, Synology, echte IMAP-Server und Browser müssen vor Produktivbetrieb separat geprüft werden. Keine automatische Spamerkennung, keine OAuth-Anmeldung, keine verschachtelten Regelgruppen, keine Analyse von Mailinhalten und keine Statistik-Historie in dieser Alpha.

### Lokaler Build mit Docker Desktop

Linux-Container aktivieren. In PowerShell mit Git und Docker Desktop ausführen.

```powershell
git clone https://github.com/smashzap-labs/inbox-cleanup.git
cd inbox-cleanup
docker compose up -d --build
docker compose exec mailguard python app.py adduser demo
```

[http://localhost:8098](http://localhost:8098) in Edge oder Chrome öffnen. Für lokale Entwicklung genau localhost verwenden, damit der Browser das Secure-Cookie akzeptiert. Nach Änderungen erneut `docker compose up -d --build` ausführen. Die lokale compose.yaml baut aus dem Arbeitsverzeichnis. Mit `docker compose down` stoppen. Das Volume bleibt erhalten.

## Automatischer Container-Build

[GitHub Actions](https://github.com/smashzap-labs/inbox-cleanup/actions/workflows/container.yml) testet bei jedem Push auf main das AMD64-Image und den Start der Weboberfläche. Danach veröffentlicht die Pipeline ein gemeinsames Image für Linux AMD64 und ARM64 in der [GitHub Container Registry](https://github.com/users/smashzap-labs/packages/container/package/inbox-cleanup). Manuell über „Run workflow“ auf main starten. Das integrierte GITHUB_TOKEN benötigt Schreibzugriff auf Packages.

Nach der ersten Veröffentlichung in den Package settings die Sichtbarkeit prüfen. Für Downloads ohne Anmeldung muss das Paket öffentlich sein. Der Tag latest verweist auf den letzten erfolgreichen Build. Für einen bestimmten Stand kann in Compose statt latest der Tag sha- gefolgt von der vollständigen Commit-ID stehen.

### Versionierte Images

Die erste feste Version ist `ghcr.io/smashzap-labs/inbox-cleanup:0.5.0`. Die Datei VERSION enthält die Startversion. Jeder weitere Commit auf der Hauptlinie von main erhöht die Patchnummer um eins. Bei mehreren Commits pro Push oder fehlgeschlagenen Builds können Nummern übersprungen werden. Für eine neue Versionsreihe VERSION beispielsweise auf 0.6.0 setzen. Ein erneuter Lauf überschreibt bereits veröffentlichte Versionsnummern nicht.

Die veröffentlichte Version steht in der Zusammenfassung des erfolgreichen Actions-Laufs und in der Registry. Die Synology-Vorlagen verwenden einen festen Tag. Für ein Update im bestehenden Projekt die image-Zeile auf den gewünschten veröffentlichten Tag ändern und erneut bereitstellen. Portbindung, Umgebungsvariablen und Volume beibehalten. Wer dem jeweils neuesten Build folgen möchte, kann weiterhin latest verwenden.
