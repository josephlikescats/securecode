"""Build the plain-English SecureCode guide as a PDF.

No LaTeX, no network, no image assets: every diagram is drawn as vector
graphics with ReportLab, so the file regenerates from this source alone.

    .\\.venv\\Scripts\\python.exe demo/scripts/build_guide.py

Output: demo/guide/SecureCode-Complete-Guide.pdf
"""

from __future__ import annotations

import math
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    ListFlowable,
    ListItem,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

# ---------------------------------------------------------------- palette ----

INK = colors.HexColor("#1B2430")
MUTED = colors.HexColor("#5B6B7C")
RULE = colors.HexColor("#C9D4DF")
CARD = colors.HexColor("#F2F6FA")
CARD2 = colors.HexColor("#E4ECF4")
BLUE = colors.HexColor("#1F5FA8")
BLUE_L = colors.HexColor("#DCE8F6")
TEAL = colors.HexColor("#0F7B6C")
TEAL_L = colors.HexColor("#D8EFEA")
RED = colors.HexColor("#B3261E")
RED_L = colors.HexColor("#FBE2E0")
AMBER = colors.HexColor("#8A5A00")
AMBER_L = colors.HexColor("#FBEED3")
VIOLET = colors.HexColor("#5B3FA8")
VIOLET_L = colors.HexColor("#E8E2F8")

PAGE_W, PAGE_H = LETTER
MARGIN = 0.72 * inch
CONTENT_W = PAGE_W - 2 * MARGIN

# ----------------------------------------------------------------- styles ----

_base = getSampleStyleSheet()

S = {
    "title": ParagraphStyle(
        "title", parent=_base["Title"], fontName="Helvetica-Bold",
        fontSize=29, leading=33, textColor=INK, spaceAfter=6,
    ),
    "subtitle": ParagraphStyle(
        "subtitle", parent=_base["Normal"], fontName="Helvetica",
        fontSize=13, leading=18, textColor=MUTED, alignment=TA_CENTER,
    ),
    "h1": ParagraphStyle(
        "h1", parent=_base["Normal"], fontName="Helvetica-Bold",
        fontSize=17.5, leading=21, textColor=INK, spaceBefore=4, spaceAfter=8,
    ),
    "h2": ParagraphStyle(
        "h2", parent=_base["Normal"], fontName="Helvetica-Bold",
        fontSize=12.5, leading=15.5, textColor=BLUE, spaceBefore=12, spaceAfter=5,
    ),
    "h3": ParagraphStyle(
        "h3", parent=_base["Normal"], fontName="Helvetica-BoldOblique",
        fontSize=10.5, leading=13, textColor=INK, spaceBefore=9, spaceAfter=3,
    ),
    "body": ParagraphStyle(
        "body", parent=_base["Normal"], fontName="Helvetica",
        fontSize=10, leading=14.4, textColor=INK, spaceAfter=7,
    ),
    "lead": ParagraphStyle(
        "lead", parent=_base["Normal"], fontName="Helvetica",
        fontSize=11.5, leading=16.5, textColor=INK, spaceAfter=9,
    ),
    "bullet": ParagraphStyle(
        "bullet", parent=_base["Normal"], fontName="Helvetica",
        fontSize=10, leading=14, textColor=INK, spaceAfter=3,
    ),
    "code": ParagraphStyle(
        "code", parent=_base["Code"], fontName="Courier",
        fontSize=8.2, leading=10.6, textColor=INK,
        backColor=colors.HexColor("#F6F8FB"),
        borderPadding=(7, 7, 7, 7), borderWidth=0.6, borderColor=RULE,
        spaceBefore=3, spaceAfter=9, leftIndent=0,
    ),
    "code_sm": ParagraphStyle(
        "code_sm", parent=_base["Code"], fontName="Courier",
        fontSize=7.3, leading=9.4, textColor=INK,
        backColor=colors.HexColor("#F6F8FB"),
        borderPadding=(7, 7, 7, 7), borderWidth=0.6, borderColor=RULE,
        spaceBefore=3, spaceAfter=9, leftIndent=0,
    ),
    "caption": ParagraphStyle(
        "caption", parent=_base["Normal"], fontName="Helvetica-Oblique",
        fontSize=8.6, leading=11, textColor=MUTED, alignment=TA_CENTER,
        spaceBefore=4, spaceAfter=12,
    ),
    "cell": ParagraphStyle(
        "cell", parent=_base["Normal"], fontName="Helvetica",
        fontSize=8.4, leading=11, textColor=INK,
    ),
    "cellhead": ParagraphStyle(
        "cellhead", parent=_base["Normal"], fontName="Helvetica-Bold",
        fontSize=8.4, leading=11, textColor=colors.white,
    ),
    "cellcode": ParagraphStyle(
        "cellcode", parent=_base["Normal"], fontName="Courier",
        fontSize=7.5, leading=9.8, textColor=INK,
    ),
    "toc1": ParagraphStyle(
        "toc1", parent=_base["Normal"], fontName="Helvetica-Bold",
        fontSize=10.5, leading=16, textColor=INK,
    ),
    "toc2": ParagraphStyle(
        "toc2", parent=_base["Normal"], fontName="Helvetica",
        fontSize=9.2, leading=13, textColor=MUTED, leftIndent=16,
    ),
}


def esc(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def P(text, style="body"):
    return Paragraph(text, S[style])


def H1(text):
    return Paragraph(text, S["h1"])


def H2(text):
    return Paragraph(text, S["h2"])


def H3(text):
    return Paragraph(text, S["h3"])


def code(text, small=False):
    return Preformatted(text.strip("\n"), S["code_sm"] if small else S["code"])


def cap(text):
    return Paragraph(text, S["caption"])


def bullets(items, numbered=False):
    kids = []
    for i, t in enumerate(items):
        kw = {"leftIndent": 18}
        if numbered:
            kw["value"] = i + 1
        kids.append(ListItem(Paragraph(t, S["bullet"]), **kw))
    return ListFlowable(
        kids,
        bulletType="1" if numbered else "bullet",
        bulletFontName="Helvetica", bulletFontSize=9,
        leftIndent=16, bulletColor=BLUE, spaceBefore=2, spaceAfter=9,
    )


def table(rows, widths, head=True, code_cols=(), fs=None):
    data = []
    for r, row in enumerate(rows):
        out = []
        for c, cell in enumerate(row):
            if r == 0 and head:
                out.append(Paragraph(esc(cell), S["cellhead"]))
            elif c in code_cols:
                out.append(Paragraph(esc(cell), S["cellcode"]))
            else:
                out.append(Paragraph(str(cell), S["cell"]))
        data.append(out)
    t = Table(data, colWidths=widths, repeatRows=1 if head else 0, hAlign="LEFT")
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
    ]
    if head:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), INK))
        for i in range(1, len(rows)):
            if i % 2 == 0:
                cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F6F8FB")))
    t.setStyle(TableStyle(cmds))
    return t


TONES = {
    "info": (BLUE, BLUE_L),
    "good": (TEAL, TEAL_L),
    "warn": (AMBER, AMBER_L),
    "stop": (RED, RED_L),
    "opt": (VIOLET, VIOLET_L),
}


def callout(title, text, tone="info"):
    accent, fill = TONES[tone]
    inner = [
        Paragraph('<font color="#%s"><b>%s</b></font>' % (accent.hexval()[2:], title),
                  S["bullet"]),
        Spacer(1, 3),
        Paragraph(text, S["bullet"]),
    ]
    t = Table([[inner]], colWidths=[CONTENT_W], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), fill),
        ("LINEBEFORE", (0, 0), (0, -1), 3, accent),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return KeepTogether([t, Spacer(1, 10)])


# ------------------------------------------------------- drawing utilities ----


def dbox(d, x, y, w, h, lines, fill=CARD, stroke=INK, fs=8.4, lead=None,
         text_col=INK, bold_first=True, dash=None, radius=4):
    r = Rect(x, y, w, h, fillColor=fill, strokeColor=stroke, strokeWidth=0.9,
             rx=radius, ry=radius)
    if dash:
        r.strokeDashArray = dash
    d.add(r)
    lead = lead or fs + 2.6
    n = len(lines)
    top = y + h / 2 + (n * lead) / 2 - fs * 0.95
    for i, ln in enumerate(lines):
        d.add(String(x + w / 2, top - i * lead, ln, textAnchor="middle",
                     fontName="Helvetica-Bold" if (i == 0 and bold_first) else "Helvetica",
                     fontSize=fs, fillColor=text_col))
    return (x + w / 2, y + h / 2)


def dlabel(d, x, y, text, fs=7.4, col=MUTED, anchor="middle", bold=False):
    d.add(String(x, y, text, textAnchor=anchor, fontSize=fs, fillColor=col,
                 fontName="Helvetica-Bold" if bold else "Helvetica"))


def arrow(d, x1, y1, x2, y2, col=None, w=1.0, head=5.0, dash=None):
    col = col or MUTED
    ang = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
    ln = Line(x1, y1, bx, by, strokeColor=col, strokeWidth=w)
    if dash:
        ln.strokeDashArray = dash
    d.add(ln)
    spread = 0.42
    d.add(Polygon([
        x2, y2,
        x2 - head * 1.25 * math.cos(ang - spread), y2 - head * 1.25 * math.sin(ang - spread),
        x2 - head * 1.25 * math.cos(ang + spread), y2 - head * 1.25 * math.sin(ang + spread),
    ], fillColor=col, strokeColor=col))


def elbow(d, x1, y1, x2, y2, col=None, w=1.0, via_y=None, dash=None):
    """Right-angle connector: down/up from (x1,y1) to via_y, across, then to (x2,y2)."""
    col = col or MUTED
    via_y = via_y if via_y is not None else (y1 + y2) / 2
    for a, b, c, e in ((x1, y1, x1, via_y), (x1, via_y, x2, via_y)):
        ln = Line(a, b, c, e, strokeColor=col, strokeWidth=w)
        if dash:
            ln.strokeDashArray = dash
        d.add(ln)
    arrow(d, x2, via_y, x2, y2, col=col, w=w, dash=dash)


def fig(drawing, caption):
    return KeepTogether([drawing, cap(caption)])
