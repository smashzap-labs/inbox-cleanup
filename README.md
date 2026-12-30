# inbox-cleanup · MailGuard 0.5 Alpha

connects via imap to e-mail servers and puts spam mails into spam folder based on individual criteria

**Vibe coded · KI-gestützt entwickelt.** Experimenteller IMAP-Filter mit deutscher Weboberfläche für ein privates, vertrauenswürdiges Netzwerk. Kein unabhängiges Sicherheitsaudit. Zuerst mit einem Testpostfach und im Simulationsmodus betreiben.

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

Unter **Regeln → Regelprofil übernehmen** das mitgelieferte Profil in den aktuellen Entwurf laden. Anschließend simulieren und bei Bedarf speichern. Bestehende individuelle Regeln mit gleichem Namen bleiben erhalten, fehlende werden angehängt. Die Anwendung ergänzt eigene Domainlisten um die Profilwerte. Sie setzt den Grenzwert auf 50 und aktiviert die acht im Profil enthaltenen festen Prüfungen mit ihren Profilwerten. Sonstige Prüfungen, Postfächer und Zugangsdaten bleiben erhalten. Bis zum Speichern gilt im Hintergrund der bisherige Modus.

Die 22 individuellen Regeln sind bewusst streng. Beispielsweise reichen .shop oder .email als Domainendung bereits für 50 Punkte. Prüfe deshalb erwünschte Shop-Mails und Newsletter. Das allgemeine Profil enthält keine persönlichen Empfänger- oder Antwortadressen.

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

**Vertrauenswürdiger Prüfserver** ist die Kennung vor dem ersten Semikolon im obersten Authentication-Results-Header (authserv-id). Nur setzen, wenn der Provider diesen Header zuverlässig selbst setzt und gefälschte Ergebnisse mit seiner Kennung entfernt. Ein passender Name allein genügt nicht als Nachweis. MailGuard übernimmt nur ein eindeutiges DMARC-Ergebnis mit zur Absenderdomain passendem header.from. DMARC bestätigt die Domain, nicht das einzelne Postfach. Ohne sichere Zuordnung das Feld leer lassen. Dann erfolgt weder eine automatische Freigabe über die Whitelist noch eine Wertung durch Regel 15.

## Postfächer und Simulation

1. Unter Postfächer Server, Login und Kennwort eintragen. „Verbindung testen & übernehmen“ prüft den IMAP-Zugriff und lädt die Ordner. MailGuard schlägt den vom Server markierten Junk-Ordner oder einen Ordner namens Spam oder Junk vor. Ziel prüfen und im Dropdown auswählen.
2. Beim Speichern werden neue und geänderte Zugänge sowie ihr Zielordner erneut geprüft. Bei einem Fehler bleibt die vorherige Konfiguration aktiv. Über „Bearbeiten“ die gesperrten Zugangsdaten ändern. „Ordner aktualisieren“ erneuert die lokal zwischengespeicherte Liste. Bei Server- oder Loginwechsel ist ein neues Kennwort erforderlich.
3. Unter „Simulation über alle Ordner“ 1 bis 500 Nachrichten je Konto wählen (Standard 50). „Jetzt simulieren“ prüft die neuesten Nachrichten aus allen lesbaren IMAP-Ordnern zusammen mit den aktuellen Formularregeln, auch vor dem Speichern. Alle Nachrichten erscheinen mit Ergebnis. Ein Klick zeigt Treffer, Einzelpunkte, Zwischensummen, offene Prüfungen und die abschließende Entscheidung. Der manuelle Durchlauf ändert keine Lesemarkierungen, verschiebt nichts und versendet keinen Bericht. Der gespeicherte Hintergrundmodus läuft weiter. Um Live-Verschiebungen zu stoppen, zuerst Simulation speichern.
4. Zum dauerhaften Übernehmen der Anzahl „Änderungen speichern“ wählen. Fehler je Konto stehen unter „Letzte Prüfung“. Die Ansicht mit „Aktualisieren“ neu laden.

### Auswahl der Nachrichten

Die manuelle Simulation berücksichtigt auch Spam, Papierkorb, Archiv, Gesendet, Entwürfe und eigene Unterordner, sofern sie über IMAP sichtbar sind. Das Limit gilt für das gesamte Postfach. So liefert ein Konto mit leerem Posteingang weiterhin Ergebnisse. Pro Konto erscheint bei identischer Message-ID nur die neueste Kopie. Ohne Message-ID bleiben Nachrichten separat. Sortiert wird nach dem internen IMAP-Datum (INTERNALDATE), das beim Import oder Verschieben vom ursprünglichen Versanddatum abweichen kann.

Die Anwendung liest nur Kopfzeilen und Datumsangaben. Für die Auswahl kann sie mehr Nachrichten abrufen als anschließend bewertet werden. Viele Ordner können den Test verlängern. Bei einem nicht lesbaren Ordner erscheint ein Hinweis. „Spam“ und „Kein Spam“ zeigen die Regelentscheidung. Der tatsächliche Ordner steht darunter. Der Hintergrunddienst prüft weiterhin nur neue Eingänge und liest Spam für den Tagesbericht.

## Windows · Docker Desktop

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

Die veröffentlichte Version steht in der Zusammenfassung des erfolgreichen Actions-Laufs und in der Registry. Die Synology-Vorlagen bleiben auf 0.5.0 fixiert. Für ein Update im bestehenden Projekt die image-Zeile auf den gewünschten veröffentlichten Tag ändern und erneut bereitstellen. Portbindung, Umgebungsvariablen und Volume beibehalten. Wer dem jeweils neuesten Build folgen möchte, kann weiterhin latest verwenden.

## Synology Container Manager

1. [compose.synology.yaml](https://raw.githubusercontent.com/smashzap-labs/inbox-cleanup/main/compose.synology.yaml) als docker-compose.yml speichern. Auf dem NAS sind weder Git noch ein lokaler Build nötig.
2. Unter Projekt → Erstellen den Projektordner wählen, die YAML-Datei hochladen und starten. Bei vorhandener Installation im gleichen Projekt die YAML-Konfiguration aktualisieren und das Volume state behalten. Nicht das Projekt löschen. Für spätere Updates das aktuelle Image herunterladen und das Projekt damit neu bereitstellen. Ein Neustart allein lädt keine Updates. Alternativ per SSH im Projektordner mit der als docker-compose.yml gespeicherten Datei ausführen.

   ```sh
   docker compose pull
   docker compose up -d
   ```

3. In der interaktiven Konsole des laufenden Containers im Verzeichnis /app für jeden Nutzer einmal `python app.py adduser NAME` aufrufen. NAME durch einen frei gewählten Login ersetzen. Alternativ vom Projektordner per SSH ausführen.

   ```sh
   docker compose exec mailguard python app.py adduser NAME
   ```

   Das Kennwort wird verdeckt abgefragt. Keine Kennwörter als Kommandozeilenargumente verwenden.
4. DSM-Reverse-Proxy mit internem HTTPS-Host und gültigem Zertifikat auf HTTP 127.0.0.1 Port 8098 einrichten. Erreichbarkeit auf LAN oder VPN begrenzen. Keine Router-Portfreigabe. Die Standardkonfiguration verwendet Secure-Cookies und bindet nur an die Loopback-Adresse. Für direkten HTTP-Zugriff siehe die LAN-Variante unten.
5. Anmelden, Postfächer und Regeln speichern. Spamordner aus der IMAP-Liste wählen. IMAP über TLS auf 993, im Live-Modus ist MOVE erforderlich. Die Anzeige dekodiert IMAP-Ordnernamen in Modified UTF-7. Ein gültiges Spamziel vor Live-Betrieb im Bericht prüfen.
6. SMTP optional auf Port 465 mit direktem TLS. Als Absender eine gültige E-Mail-Adresse eintragen. Für einen abweichenden Benutzernamen (etwa bei Host Europe) den optionalen SMTP-Login ausfüllen. Ohne Angabe verwendet MailGuard wie bisher die Absenderadresse zur Anmeldung. Nach Wechsel von Server oder Anmeldename das SMTP-Passwort erneut eingeben. Für Gmail ist derzeit ein unterstütztes App-Passwort erforderlich, kein OAuth. Konten ohne diese Möglichkeit sind noch nicht kompatibel. Siehe [Google-Hilfe](https://support.google.com/mail/answer/185833?hl=de).
7. Erste Prüfung abwarten, Status aktualisieren, eine harmlose Testmail mit eindeutigem Betreff schicken und die passende Testregel in der Simulation kontrollieren. Erst danach mit einer weiteren neuen Testmail Live prüfen. Im Fehlerfall Host, Zugangsdaten, Ordner und Serverunterstützung kontrollieren.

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

## Synology im privaten LAN ohne Reverse Proxy

Die [LAN-Vorlage](compose.synology-lan.yaml) ist für den direkten Zugriff über HTTP gedacht. Vor dem Einsatz die Beispieladresse 192.168.178.100 durch die tatsächliche, möglichst feste IPv4-Adresse der Synology im Heimnetz ersetzen. Bei einem bestehenden Projekt die folgenden beiden Abschnitte unter `services.mailguard` in die bisherige YAML übernehmen. Die alte Portzuordnung ersetzen, alle übrigen Einstellungen und das Volume behalten.

```yaml
    environment:
      SECURE_COOKIES: "false"
    ports:
      - "192.168.178.100:8098:8098"
```

Im Container Manager das aktuelle Image herunterladen und das bestehende Projekt mit der geänderten YAML neu bereitstellen. Aufruf im Browser über http://192.168.178.100:8098 mit der eigenen NAS-Adresse. Bei einem schon vorhandenen Secure-Cookie gegebenenfalls die Website-Daten für diesen Host löschen oder ein privates Fenster verwenden.

HTTP überträgt Anmeldedaten, Sitzung und Eingaben inklusive Postfachkennwörtern unverschlüsselt. Zugriff auf TCP 8098 am Netzwerk auf vertrauenswürdige Geräte beschränken, keine Portweiterleitung einrichten. Die IP-Bindung allein filtert keine Quelladressen. Nur der explizite Wert `false` deaktiviert das Secure-Attribut. HttpOnly und SameSite=Strict bleiben gesetzt. Für HTTPS die ursprüngliche Loopback-Zuordnung wiederherstellen und SECURE_COOKIES entfernen.
