"""Entry point: render the SecureCode guide to PDF.

    .\\.venv\\Scripts\\python.exe demo/guide/build.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from reportlab.lib import colors                      # noqa: E402
from reportlab.lib.pagesizes import LETTER            # noqa: E402
from reportlab.platypus import (                      # noqa: E402
    BaseDocTemplate, Frame, PageTemplate,
)

from kit import BLUE, CONTENT_W, MARGIN, MUTED, RULE  # noqa: E402
import content                                        # noqa: E402

PAGE_W, PAGE_H = LETTER
TITLE = "SecureCode - The Complete Guide"


class Guide(BaseDocTemplate):
    """Two page templates (bare title page, then furnished pages) plus TOC wiring."""

    def __init__(self, path, **kw):
        super().__init__(path, pagesize=LETTER,
                         leftMargin=MARGIN, rightMargin=MARGIN,
                         topMargin=MARGIN, bottomMargin=MARGIN + 6,
                         title=TITLE, author="SecureCode",
                         subject="Architecture, mechanics and demo runbook",
                         **kw)
        frame = Frame(MARGIN, MARGIN + 6, CONTENT_W,
                      PAGE_H - 2 * MARGIN - 12, id="body",
                      leftPadding=0, rightPadding=0,
                      topPadding=0, bottomPadding=0)
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[frame], onPage=_cover),
            PageTemplate(id="body", frames=[frame], onPage=_furniture),
        ])

    def afterFlowable(self, flowable):
        name = getattr(flowable, "style", None)
        if name is None:
            return
        text = flowable.getPlainText() if hasattr(flowable, "getPlainText") else ""
        if name.name == "h1":
            self.notify("TOCEntry", (0, text, self.page))
        elif name.name == "h2":
            self.notify("TOCEntry", (1, text, self.page))


def _cover(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(BLUE)
    canvas.setLineWidth(3)
    canvas.line(MARGIN, PAGE_H - MARGIN + 10, PAGE_W - MARGIN, PAGE_H - MARGIN + 10)
    canvas.line(MARGIN, MARGIN - 16, PAGE_W - MARGIN, MARGIN - 16)
    canvas.restoreState()


def _furniture(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.5)
    canvas.line(MARGIN, PAGE_H - MARGIN + 14, PAGE_W - MARGIN, PAGE_H - MARGIN + 14)
    canvas.setFont("Helvetica", 7.6)
    canvas.setFillColor(MUTED)
    canvas.drawString(MARGIN, PAGE_H - MARGIN + 20, TITLE)
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - MARGIN + 20,
                           "verified 16 October 2026")
    canvas.line(MARGIN, MARGIN - 6, PAGE_W - MARGIN, MARGIN - 6)
    canvas.setFont("Helvetica-Bold", 8.4)
    canvas.setFillColor(colors.HexColor("#1B2430"))
    canvas.drawCentredString(PAGE_W / 2, MARGIN - 18, str(doc.page))
    canvas.restoreState()


def main():
    out = HERE / "SecureCode-Complete-Guide.pdf"
    doc = Guide(str(out))
    flow = content.story()
    # The first flowable set is the cover; switch templates right after it.
    doc.multiBuild(flow)
    size = out.stat().st_size
    print("wrote %s  (%d pages, %.0f KB)" % (out, doc.page, size / 1024))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
