#!/usr/bin/env python3
"""
PAPER AUTHENTICATOR — druckbares TOTP-Nachschlagebuch

Erzeugt ein druckbares Nachschlagebuch mit einem sechsstelligen TOTP-Code pro
30-Sekunden-Zeitfenster (HMAC-SHA1, RFC 6238).

Beim Start wird interaktiv (verdeckt) nach dem Base32-Schlüssel gefragt,
sofern kein Key per --secret übergeben wurde.

Beispiel:
  python paper_authenticator.py
  python paper_authenticator.py --days 7 --output wochenbuch.pdf
  python paper_authenticator.py --start "2026-12-05T18:00:00+01:00"

Benötigt:
  python -m pip install reportlab
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import math
import struct
import sys
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Öffentlich bekannter RFC-6238-Testschlüssel. Nur für Demonstrationen!
DEMO_SECRET = b"12345678901234567890"

NAVY = colors.HexColor("#101B2D")
INK = colors.HexColor("#18263A")
MUTED = colors.HexColor("#64748B")
PALE = colors.HexColor("#EEF2F7")
GRID = colors.HexColor("#D7DEE8")
ACCENT = colors.HexColor("#315C85")
WHITE = colors.white

PAGE = landscape(A4)
PAGE_W, PAGE_H = PAGE
LEFT = RIGHT = 12 * mm
TOP = 13 * mm
BOTTOM = 13 * mm

# 4 Spalten × 36 Zeilen = 144 Codes je Seite.
COLS = 4
ROWS = 36
PER_PAGE = COLS * ROWS
DAY_SECONDS = 24 * 60 * 60
STEP = 30
CODES_PER_DAY = DAY_SECONDS // STEP
PAGES_PER_DAY = math.ceil(CODES_PER_DAY / PER_PAGE)


def parse_secret(value: str) -> bytes:
    cleaned = value.strip().replace(" ", "").replace("-", "").upper()
    if not cleaned:
        raise ValueError("Der Schlüssel darf nicht leer sein.")
    cleaned += "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        secret = base64.b32decode(cleaned, casefold=True)
    except Exception as exc:
        raise ValueError(
            "Ungültiger Base32-Schlüssel (erlaubt sind A–Z und 2–7)."
        ) from exc
    if not secret:
        raise ValueError("Der Schlüssel darf nicht leer sein.")
    return secret


def prompt_secret() -> tuple[bytes, bool]:
    """Fragt interaktiv nach dem Base32-Key. Rückgabe: (secret_bytes, is_demo)."""
    if not sys.stdin.isatty():
        return DEMO_SECRET, True

    print("TOTP-Schlüssel (Base32) eingeben (Eingabe ist unsichtbar).")
    print("Leer lassen + [Enter] für den öffentlichen DEMO-Schlüssel:")

    while True:
        try:
            raw = getpass.getpass("Base32-Key: ")
        except (EOFError, KeyboardInterrupt):
            print("\nAbgebrochen.")
            raise SystemExit(1)

        if not raw.strip():
            print("-> Verwende DEMO-Schlüssel.\n")
            return DEMO_SECRET, True

        try:
            secret = parse_secret(raw)
            print("-> Eigener Schlüssel akzeptiert.\n")
            return secret, False
        except ValueError as err:
            print(f"Fehler: {err} Bitte erneut versuchen.")


def parse_start(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Ungültiges ISO-Datum.") from exc
    if dt.tzinfo is None:
        raise argparse.ArgumentTypeError(
            "Bitte eine Zeitzone angeben, z. B. +01:00 oder Z."
        )
    return dt.astimezone(timezone.utc)


def totp(secret: bytes, unix_time: int) -> str:
    counter = int(unix_time // STEP)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


def make_styles():
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "CoverKicker",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#9FB5CC"),
            alignment=TA_CENTER,
            tracking=2,
        ),
        "cover_title": ParagraphStyle(
            "CoverTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=31,
            leading=36,
            textColor=WHITE,
            alignment=TA_CENTER,
        ),
        "cover_sub": ParagraphStyle(
            "CoverSub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=12,
            leading=18,
            textColor=colors.HexColor("#C8D4E2"),
            alignment=TA_CENTER,
        ),
        "h1": ParagraphStyle(
            "H1x",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=19,
            leading=23,
            textColor=INK,
            spaceAfter=5 * mm,
        ),
        "h2": ParagraphStyle(
            "H2x",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=ACCENT,
            spaceBefore=2 * mm,
            spaceAfter=2 * mm,
        ),
        "body": ParagraphStyle(
            "Bodyx",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=INK,
            spaceAfter=2.5 * mm,
        ),
        "small": ParagraphStyle(
            "Smallx",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=7.5,
            leading=10,
            textColor=MUTED,
        ),
        "toc": ParagraphStyle(
            "TOCx",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=INK,
        ),
        "code_cell": ParagraphStyle(
            "CodeCell",
            parent=base["BodyText"],
            fontName="Courier",
            fontSize=7.5,
            leading=8.5,
            textColor=INK,
            alignment=TA_CENTER,
            spaceBefore=0,
            spaceAfter=0,
        ),
    }


def add_page_number(canvas, doc):
    canvas.saveState()
    w, _ = PAGE
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.45)
    canvas.line(LEFT, 9 * mm, w - RIGHT, 9 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(LEFT, 5.5 * mm, "PAPER AUTHENTICATOR  /  VERTRAULICH")
    canvas.drawRightString(w - RIGHT, 5.5 * mm, f"SEITE {doc.page:03d}")
    canvas.restoreState()


def make_cover(styles, start_local, end_local, days):
    title = Table(
        [
            [Paragraph("FIELD EDITION  /  VOL. 01", styles["cover_kicker"])],
            [Spacer(1, 13 * mm)],
            [Paragraph("PAPER<br/>AUTHENTICATOR", styles["cover_title"])],
            [Spacer(1, 5 * mm)],
            [Paragraph("Das analoge TOTP-Nachschlagebuch", styles["cover_sub"])],
            [Spacer(1, 17 * mm)],
            [
                Paragraph(
                    f"{days} TAGE&nbsp;&nbsp;·&nbsp;&nbsp;30 SEKUNDEN&nbsp;&nbsp;·&nbsp;&nbsp;6 STELLEN",
                    styles["cover_kicker"],
                )
            ],
            [Spacer(1, 12 * mm)],
            [
                Paragraph(
                    f"{start_local.strftime('%d.%m.%Y %H:%M')} — "
                    f"{end_local.strftime('%d.%m.%Y %H:%M')}",
                    styles["cover_sub"],
                )
            ],
            [Spacer(1, 19 * mm)],
            [
                Paragraph(
                    "OFFLINE CODE INDEX  /  HMAC-SHA1  /  RFC 6238",
                    styles["cover_kicker"],
                )
            ],
        ],
        colWidths=[PAGE_W - 2 * LEFT],
        hAlign="CENTER",
    )
    title.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("BOX", (0, 0), (-1, -1), 0, NAVY),
                ("LEFTPADDING", (0, 0), (-1, -1), 15 * mm),
                ("RIGHTPADDING", (0, 0), (-1, -1), 15 * mm),
                ("TOPPADDING", (0, 0), (-1, -1), 5 * mm),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5 * mm),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    return title


def build(args, secret: bytes, demo: bool):
    try:
        tz = ZoneInfo(args.timezone)
    except ZoneInfoNotFoundError:
        raise SystemExit(f"Unbekannte Zeitzone: {args.timezone}")

    if args.start:
        start_utc = parse_start(args.start)
    else:
        now_ts = int(datetime.now(timezone.utc).timestamp())
        start_utc = datetime.fromtimestamp(now_ts - (now_ts % STEP), tz=timezone.utc)

    total_seconds = args.days * DAY_SECONDS
    total_codes = total_seconds // STEP
    total_pages = args.days * PAGES_PER_DAY

    start_local = start_utc.astimezone(tz)
    end_local = (start_utc + timedelta(seconds=total_seconds)).astimezone(tz)

    doc = SimpleDocTemplate(
        args.output,
        pagesize=PAGE,
        rightMargin=RIGHT,
        leftMargin=LEFT,
        topMargin=TOP,
        bottomMargin=BOTTOM,
        title=f"PAPER AUTHENTICATOR — {args.days} Tage",
        author="PAPER AUTHENTICATOR",
        subject="Gedrucktes TOTP-Codeverzeichnis",
    )
    styles = make_styles()
    story = []

    # COVER
    story.append(Spacer(1, 4 * mm))
    story.append(make_cover(styles, start_local, end_local, args.days))
    story.append(Spacer(1, 7 * mm))
    story.append(
        Paragraph(
            "Ein gedrucktes Verzeichnis zeitgebundener Einmalpasswörter. "
            "Die Uhrzeit ist Teil des Codes: Verwende ausschließlich den Eintrag "
            "für das gerade aktuelle 30-Sekunden-Fenster.",
            ParagraphStyle("coverNote", parent=styles["small"], alignment=TA_CENTER),
        )
    )
    story.append(PageBreak())

    # LESEANLEITUNG
    story.append(Paragraph("LESEANLEITUNG", styles["h1"]))
    story.append(Paragraph("So verwendest du das Buch", styles["h2"]))
    story.append(
        Paragraph(
            "1. Stelle sicher, dass deine Uhr korrekt geht und zur angegebenen "
            "Zeitzone passt.<br/>"
            "2. Suche im Tagesregister das heutige Datum und öffne den angegebenen "
            "Seitenbereich.<br/>"
            "3. Suche die aktuelle Uhrzeit. Jeder Eintrag gilt exakt 30 Sekunden, "
            "beginnend mit der angegebenen Sekunde.<br/>"
            "4. Trage den sechsstelligen Code ein, bevor das Zeitfenster endet.",
            styles["body"],
        )
    )
    story.append(Paragraph("Technische Daten", styles["h2"]))
    info = [
        ["Verfahren", "TOTP nach RFC 6238"],
        ["HMAC", "SHA-1"],
        ["Codeformat", "6 Dezimalstellen"],
        ["Zeitintervall", "30 Sekunden"],
        ["Laufzeit", f"{args.days} Tage"],
        ["Einträge", f"{total_codes:,}".replace(",", ".")],
        ["Zeitzone", args.timezone],
        ["Start", start_local.strftime("%d.%m.%Y %H:%M:%S %Z")],
        ["Ende", end_local.strftime("%d.%m.%Y %H:%M:%S %Z")],
    ]
    info_tbl = Table(info, colWidths=[43 * mm, 115 * mm], hAlign="LEFT")
    info_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), PALE),
                ("TEXTCOLOR", (0, 0), (-1, -1), INK),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.35, GRID),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(info_tbl)
    story.append(Spacer(1, 5 * mm))
    warning = (
        "<b>SICHERHEIT:</b> Dieses Buch enthält verwendbare Einmalcodes. "
        "Wer eine Kopie besitzt, kann sie in den jeweiligen Zeitfenstern "
        "einsetzen. Behandle Ausdruck und PDF wie ein Authenticator-Geheimnis. "
        "Der Standard-Demo-Schlüssel ist öffentlich bekannt und darf niemals "
        "für echte Konten verwendet werden."
        if demo
        else "<b>SICHERHEIT:</b> Dieses Buch enthält verwendbare Einmalcodes für "
        "dein Konto. Wer eine Kopie besitzt, kann sie in den jeweiligen "
        "Zeitfenstern einsetzen. Bewahre Ausdruck und PDF sicher auf."
    )
    warn_style = ParagraphStyle(
        "Warn",
        parent=styles["body"],
        backColor=colors.HexColor("#FFF4DF"),
        borderColor=colors.HexColor("#E7C98D"),
        borderWidth=0.6,
        borderPadding=8,
        leading=13,
    )
    story.append(Paragraph(warning, warn_style))
    story.append(PageBreak())

    # INHALTSVERZEICHNIS
    story.append(Paragraph("INHALTSVERZEICHNIS", styles["h1"]))
    register_pages = math.ceil(args.days / 34)
    first_code_page = 4 + register_pages

    toc_data = [
        [
            Paragraph("<b>ABSCHNITT</b>", styles["toc"]),
            Paragraph("<b>SEITE</b>", styles["toc"]),
        ],
        [Paragraph("Cover", styles["toc"]), "1"],
        [Paragraph("Leseanleitung & technische Daten", styles["toc"]), "2"],
        [Paragraph("Inhaltsverzeichnis", styles["toc"]), "3"],
        [
            Paragraph("Tagesregister", styles["toc"]),
            "4" if register_pages == 1 else f"4–{3 + register_pages}",
        ],
        [
            Paragraph(
                f"Codeverzeichnis — Tag 1 bis Tag {args.days}", styles["toc"]
            ),
            f"{first_code_page}–{first_code_page + total_pages - 1}",
        ],
    ]
    toc_tbl = Table(toc_data, colWidths=[145 * mm, 25 * mm], hAlign="LEFT")
    toc_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), PALE),
                ("TEXTCOLOR", (0, 0), (-1, -1), INK),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.35, GRID),
                ("ALIGN", (1, 0), (1, -1), "RIGHT"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(toc_tbl)
    story.append(Spacer(1, 8 * mm))
    story.append(
        Paragraph(
            "Das Codeverzeichnis ist chronologisch aufgebaut. Pro Tag werden "
            f"{CODES_PER_DAY:,} Zeitfenster in {PAGES_PER_DAY} Seiten "
            "abgebildet.".replace(",", "."),
            styles["body"],
        )
    )
    story.append(PageBreak())

    # TAGESREGISTER
    story.append(Paragraph("TAGESREGISTER", styles["h1"]))
    register_data = [
        [
            Paragraph("<b>TAG</b>", styles["toc"]),
            Paragraph("<b>DATUM</b>", styles["toc"]),
            Paragraph("<b>ZEITRAUM</b>", styles["toc"]),
            Paragraph("<b>CODESEITEN</b>", styles["toc"]),
        ]
    ]
    for day in range(args.days):
        day_start = start_utc + timedelta(days=day)
        day_end = day_start + timedelta(days=1)
        local_a = day_start.astimezone(tz)
        local_b = (day_end - timedelta(seconds=STEP)).astimezone(tz)
        p1 = first_code_page + day * PAGES_PER_DAY
        p2 = p1 + PAGES_PER_DAY - 1
        register_data.append(
            [
                f"{day + 1:02d}",
                local_a.strftime("%a, %d.%m.%Y"),
                f"{local_a.strftime('%H:%M:%S')} – {local_b.strftime('%H:%M:%S')}",
                f"{p1}–{p2}",
            ]
        )
    reg_tbl = Table(
        register_data,
        colWidths=[18 * mm, 52 * mm, 65 * mm, 30 * mm],
        repeatRows=1,
        hAlign="LEFT",
    )
    reg_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), PALE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, colors.HexColor("#F7F9FC")]),
                ("TEXTCOLOR", (0, 0), (-1, -1), INK),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.35, GRID),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(reg_tbl)
    story.append(PageBreak())

    # CODE-SEITEN
    usable_w = PAGE_W - LEFT - RIGHT
    col_w = usable_w / COLS
    code_style = styles["code_cell"]
    tbl_style = TableStyle(
        [
            ("GRID", (0, 0), (-1, -1), 0.25, GRID),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [WHITE, colors.HexColor("#F8FAFC")]),
            ("TEXTCOLOR", (0, 0), (-1, -1), INK),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 2),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]
    )

    for day in range(args.days):
        day_start = start_utc + timedelta(days=day)
        day_label = day_start.astimezone(tz).strftime("%d.%m.%Y")

        for page_in_day in range(PAGES_PER_DAY):
            page_first_index = page_in_day * PER_PAGE
            page_last_index = min(page_first_index + PER_PAGE, CODES_PER_DAY)
            page_start_dt = day_start + timedelta(seconds=page_first_index * STEP)
            page_end_dt = day_start + timedelta(seconds=(page_last_index - 1) * STEP)

            local_start = page_start_dt.astimezone(tz)
            local_end = page_end_dt.astimezone(tz)

            story.append(
                Paragraph(f"TAG {day + 1:02d}  /  {day_label}", styles["h1"])
            )
            story.append(
                Paragraph(
                    f"Codefenster {local_start.strftime('%H:%M:%S')} – "
                    f"{local_end.strftime('%H:%M:%S')}  ·  "
                    f"Seite {page_in_day + 1:02d} von {PAGES_PER_DAY:02d}",
                    styles["small"],
                )
            )
            story.append(Spacer(1, 2 * mm))

            rows = []
            for r in range(ROWS):
                row = []
                for c in range(COLS):
                    local_idx = page_first_index + r * COLS + c
                    if local_idx < page_last_index:
                        dt_utc = day_start + timedelta(seconds=local_idx * STEP)
                        local_dt = dt_utc.astimezone(tz)
                        code = totp(secret, int(dt_utc.timestamp()))
                        row.append(
                            Paragraph(
                                f'{local_dt.strftime("%H:%M:%S")}&nbsp;&nbsp;'
                                f"<b>{code}</b>",
                                code_style,
                            )
                        )
                    else:
                        row.append("")
                rows.append(row)

            code_tbl = Table(
                rows,
                colWidths=[col_w] * COLS,
                rowHeights=[11.6] * ROWS,
                hAlign="LEFT",
            )
            code_tbl.setStyle(tbl_style)
            story.append(code_tbl)

            if not (day == args.days - 1 and page_in_day == PAGES_PER_DAY - 1):
                story.append(PageBreak())

    print("Generiere PDF (das kann bei 30 Tagen ein paar Sekunden dauern)...")
    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    print(f"PDF erstellt: {args.output}")
    print(
        f"Einträge: {total_codes:,} | Code-Seiten: {total_pages} | "
        f"Gesamtseiten: {first_code_page + total_pages - 1}".replace(",", ".")
    )


def main():
    parser = argparse.ArgumentParser(
        description="Erstellt PAPER AUTHENTICATOR als PDF."
    )
    parser.add_argument("--output", default="PAPER_AUTHENTICATOR_30_TAGE.pdf")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument(
        "--start",
        default=None,
        help="Startzeit ISO 8601 mit Zeitzone (Standard: aktuelle Zeit)",
    )
    parser.add_argument(
        "--timezone",
        default="Europe/Berlin",
        help="IANA-Zeitzone, Standard: Europe/Berlin",
    )
    parser.add_argument(
        "--secret",
        default=None,
        help="Optionaler Base32-TOTP-Schlüssel (ohne Angabe erfolgt interaktive Abfrage)",
    )
    args = parser.parse_args()
    if not 1 <= args.days <= 90:
        parser.error("--days muss zwischen 1 und 90 liegen.")

    if args.secret is not None:
        try:
            secret = parse_secret(args.secret)
            demo = False
        except ValueError as err:
            parser.error(str(err))
    else:
        secret, demo = prompt_secret()

    build(args, secret, demo)


if __name__ == "__main__":
    main()
