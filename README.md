# PAPER AUTHENTICATOR

**RFC 6238, aber aus totem Baum.**

Du hast einen YubiKey? Schön für dich. Du hast einen selbstgehosteten Vault? Super. Du willst morgens um 06:15 Uhr im Halbschlaf einen 6-stelligen Code eintippen, ohne auf einen Bildschirm zu starren, der dir erst mal drei Benachrichtigungen zeigt? Dann druck dir halt ein Nachschlagebuch.

Dieses Tool nimmt deinen Base32-Key (verdeckt eingegeben, damit nicht jeder hinter dir mitliest), rechnet alle 30 Sekunden einen TOTP-Code aus und spuckt ein PDF mit Inhaltsverzeichnis und Tagesregister aus.

Funktioniert offline. Braucht keinen Strom. Kostet Toner.

---

## Was dieses Ding macht (und was nicht)

* **Kein Electron.** Es ist ein einzelnes Python-Skript.
* **Kein Docker-Compose-Stack.** Es braucht genau eine externe Bibliothek (`reportlab`) und sonst nur die Python-Standardbibliothek.
* **Kein Cloud-Sync.** Dein Secret verlässt deinen Rechner nicht – außer über dein Druckerkabel auf A4-Papier.
* **Kein Zauber.** Es berechnet standardkonforme 6-stellige TOTP-Codes (`HMAC-SHA1`, 30-Sekunden-Intervall, RFC 6238) für bis zu 90 Tage am Stück und setzt sie in ein Querformat-PDF.

## Installation

Python 3.9+ reicht (wegen `zoneinfo`).

```bash
pip install reportlab
```

## Benutzung

Einfach starten. Das Skript fragt dich unsichtbar (`getpass`) nach deinem Base32-Secret. Wenn du einfach `Enter` drückst, nimmt es den offiziellen RFC-6238-Demo-Key (`12345678901234567890`) – praktisch zum Testen, katastrophal für echte Accounts.

```bash
python paper_authenticator.py
```

### Optionen, falls du weißt, was du tust

```bash
# Nur eine Woche drucken, statt direkt 600 Seiten Papier zu vernichten
python paper_authenticator.py --days 7 --output wochenbuch.pdf

# Startzeitpunkt und Zeitzone explizit festlegen (ISO 8601)
python paper_authenticator.py --start "2026-12-05T18:00:00+01:00" --timezone "Europe/Berlin"

# Key direkt übergeben (landet dann halt in deiner Shell-History, selbst schuld)
python paper_authenticator.py --secret DEINBASE32SCHLUESSEL
```

| Flag | Standard | Erklärung |
| :--- | :--- | :--- |
| `--output` | `PAPER_AUTHENTICATOR_30_TAGE.pdf` | Dateiname des fertigen PDFs. |
| `--days` | `30` | Laufzeit in Tagen (`1` bis `90`). 30 Tage ergeben 86.400 Codes auf 600 Code-Seiten. |
| `--start` | Aktuelle Systemzeit | Startzeitpunkt im ISO-8601-Format inklusive Zeitzone. |
| `--timezone` | `Europe/Berlin` | IANA-Zeitzone für die gedruckten Uhrzeiten. |
| `--secret` | Interaktive Abfrage | Base32-Key als Argument. Ohne Flag wird verdeckt gefragt. |

## Sicherheit (lies das wenigstens kurz)

1. **Das Buch ist dein Secret.** Wer das Ding in die Finger bekommt, kann sich in den jeweiligen 30-Sekunden-Fenstern überall dort einloggen, wofür der Key gilt. Leg es nicht auf den Küchentisch.
2. **PDF nach dem Drucken löschen.** Lass die unverschlüsselte Datei nicht einfach in `~/Downloads` vergammeln.
3. **Deine Uhr muss stimmen.** TOTP hängt an der UTC-Zeit. Wenn deine Armbanduhr oder dein Rechner zwei Minuten nachgeht, blätterst du umsonst.
4. **Demo-Key ≠ Produktiv-Key.** Wenn du beim Start einfach `Enter` drückst, stehen im PDF öffentlich bekannte Test-Codes. Benutze das nicht für deinen Haupt-Account, außer du magst Überraschungen.

## Lizenz

Mach damit, was du willst. Wenn du dir damit den Toner leer druckst, ist das dein Problem.
