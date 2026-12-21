"""Vector diagrams for the SecureCode guide. Each function returns a Drawing."""

from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors

from kit import (
    AMBER, AMBER_L, BLUE, BLUE_L, CARD, CARD2, CONTENT_W, INK, MUTED, RED,
    RED_L, RULE, TEAL, TEAL_L, VIOLET, VIOLET_L, arrow, dbox, dlabel, elbow,
)

W = CONTENT_W


# ----------------------------------------------------------------- fig 1 -----

def three_doors():
    """Big picture: three ways in, one engine, several ways out."""
    d = Drawing(W, 200)

    dlabel(d, W / 2, 188, "THREE WAYS IN", fs=8, col=MUTED, bold=True)
    doors = [
        ("Browser", "dashboard", "paste or upload code", BLUE),
        ("HTTP API", "FastAPI", "POST /api/v1/scan", BLUE),
        ("Command line", "the CI gate", "python -m src.cli.main", BLUE),
    ]
    bw, gp = (W - 2 * 22) / 3, 22
    for i, (a, b, c, col) in enumerate(doors):
        x = i * (bw + gp)
        dbox(d, x, 142, bw, 40, [a, b], fill=BLUE_L, stroke=col, fs=8.6)
        dlabel(d, x + bw / 2, 133, c, fs=6.8, col=MUTED)
        arrow(d, x + bw / 2, 129, W / 2, 114, col=col, w=0.9)

    dbox(d, W * 0.15, 76, W * 0.70, 36,
         ["THE TAINT ENGINE  (src/analysis)"],
         fill=INK, stroke=INK, fs=10, text_col=colors.white)
    dlabel(d, W / 2, 83, "parse the code  >  follow untrusted values  >  "
                         "report where they reach something dangerous",
           fs=6.8, col=colors.HexColor("#C9D4DF"))

    outs = [
        ("Findings on screen", "flow, severity, suggested fix", TEAL),
        ("JSON / SARIF / JUnit", "for CI and code scanning", TEAL),
        ("Exit code 0 / 1 / 2", "pass, fail, could not scan", TEAL),
    ]
    for i, (a, b, col) in enumerate(outs):
        x = i * (bw + gp)
        arrow(d, W / 2, 74, x + bw / 2, 46, col=col, w=0.9)
        dbox(d, x, 4, bw, 42, [a, b], fill=TEAL_L, stroke=col, fs=8.2)
    # the label sits on top of the fan-out, so give it an opaque backing
    d.add(Rect(W / 2 - 108, 54, 216, 12, fillColor=colors.white,
               strokeColor=colors.white))
    dlabel(d, W / 2, 57, "SAME ANSWER, DIFFERENT PACKAGING", fs=7.6,
           col=MUTED, bold=True)
    return d


# ----------------------------------------------------------------- fig 2 -----

def taint_idea():
    """Source -> propagation -> sink, vulnerable above, safe below."""
    d = Drawing(W, 225)

    # --- vulnerable lane
    dlabel(d, 0, 214, "VULNERABLE", fs=8.5, col=RED, anchor="start", bold=True)
    y = 164
    steps = [
        ("SOURCE", "input()", "untrusted", RED),
        ("CARRIED", "user_id", "assignment", RED),
        ("CARRIED", '"...id = " + user_id', "concatenation", RED),
        ("SINK", "cursor.execute(arg 0)", "runs as SQL", RED),
    ]
    bw = (W - 3 * 26) / 4
    for i, (a, b, c, col) in enumerate(steps):
        x = i * (bw + 26)
        fill = RED_L if i in (0, 3) else colors.HexColor("#FDF0EF")
        dbox(d, x, y, bw, 44, [a, b, c], fill=fill, stroke=col, fs=7.5, lead=10.0)
        if i < 3:
            arrow(d, x + bw + 3, y + 22, x + bw + 23, y + 22, col=col, w=1.3)
    dlabel(d, W / 2, y - 12,
           "the value the attacker controls decides what SQL the database runs",
           fs=7.6, col=RED)

    # --- divider
    d.add(Line(0, 140, W, 140, strokeColor=RULE, strokeWidth=0.6,
               strokeDashArray=[3, 3]))

    # --- safe lane
    dlabel(d, 0, 128, "FIXED", fs=8.5, col=TEAL, anchor="start", bold=True)
    y = 78
    steps = [
        ("SOURCE", "input()", "still untrusted", TEAL),
        ("CARRIED", "user_id", "assignment", TEAL),
        ("ARG 1", "(user_id,)", "passed as data", TEAL),
        ("SINK", "cursor.execute(arg 0)", "arg 0 is constant", TEAL),
    ]
    for i, (a, b, c, col) in enumerate(steps):
        x = i * (bw + 26)
        fill = TEAL_L if i in (0, 3) else colors.HexColor("#EEF8F5")
        dbox(d, x, y, bw, 44, [a, b, c], fill=fill, stroke=col, fs=7.5, lead=10.0)
        if i < 3:
            arrow(d, x + bw + 3, y + 22, x + bw + 23, y + 22, col=col, w=1.3)
    dlabel(d, W / 2, y - 12,
           "the value still arrives, but it can no longer change the SQL structure",
           fs=7.6, col=TEAL)

    # --- the punchline box
    dbox(d, 0, 2, W, 54, [], fill=CARD, stroke=RULE)
    dlabel(d, W / 2, 41, "The word execute appears in BOTH versions.", fs=9.5,
           col=INK, bold=True)
    dlabel(d, W / 2, 27, "A text search cannot tell them apart. "
                         "Which argument receives the untrusted value can.",
           fs=8.4, col=MUTED)
    dlabel(d, W / 2, 12, "That is the whole idea behind this project.",
           fs=8.4, col=BLUE, bold=True)
    return d


# ----------------------------------------------------------------- fig 3 -----

def architecture():
    """The full runtime: browser path on the left, CLI path on the right."""
    d = Drawing(W, 500)
    half = W / 2 - 14
    rx = W / 2 + 14

    dbox(d, 0, 466, half, 26, ["BROWSER / API PATH"], fill=BLUE, stroke=BLUE,
         fs=9, text_col=colors.white)
    dbox(d, rx, 466, half, 26, ["COMMAND-LINE PATH"], fill=INK, stroke=INK,
         fs=9, text_col=colors.white)

    # ---------------- left column
    lx = half / 2
    left = [
        (430, 30, ["React dashboard", "ScanPage.tsx"], BLUE_L, BLUE),
        (386, 30, ["Axios client", "api/client.ts"], CARD, MUTED),
        (342, 30, ["FastAPI + Pydantic", "src/api/main.py"], BLUE_L, BLUE),
        (298, 30, ["VulnerabilityDetector", "compatibility wrapper"], CARD, MUTED),
    ]
    for y, h, lines, fill, stroke in left:
        dbox(d, 0, y, half, h, lines, fill=fill, stroke=stroke, fs=8)
    for y in (430, 386, 342):
        arrow(d, lx, y - 2, lx, y - 12, col=MUTED, w=0.9)

    # ---------------- right column
    cx = rx + half / 2
    right = [
        (430, 30, ["CLI", "src/cli/main.py"], CARD2, INK),
        (386, 30, ["File selection", "src/scan/select.py  (+ --diff-base)"], CARD, MUTED),
        (342, 30, ["Scan runner", "src/scan/runner.py"], CARD2, INK),
        (298, 30, ["Whole-program summaries (Python)", "src/analysis/program.py"],
         CARD, MUTED),
    ]
    for y, h, lines, fill, stroke in right:
        dbox(d, rx, y, half, h, lines, fill=fill, stroke=stroke, fs=8)
    for y in (430, 386, 342):
        arrow(d, cx, y - 2, cx, y - 12, col=MUTED, w=0.9)

    # ---------------- the shared engine
    dbox(d, 0, 214, W, 68, [], fill=colors.HexColor("#EEF3F9"), stroke=INK)
    dlabel(d, W / 2, 270, "SHARED ANALYSIS CORE   src/analysis/", fs=9.5,
           col=INK, bold=True)
    inner = [
        ("Python adapter", "standard-library ast"),
        ("JS / TS / TSX adapter", "tree-sitter"),
        ("Rule catalogue", "41 sinks, 12 CWEs"),
        ("TaintFinding (IR)", "source + sink + flow"),
    ]
    iw = (W - 5 * 10) / 4
    for i, (a, b) in enumerate(inner):
        dbox(d, 10 + i * (iw + 10), 224, iw, 36, [a, b], fill=colors.white,
             stroke=RULE, fs=7.4, lead=9.6)
    arrow(d, lx, 296, lx, 286, col=BLUE, w=1.1)
    arrow(d, cx, 296, cx, 286, col=INK, w=1.1)

    # ---------------- outputs
    arrow(d, lx, 212, lx, 198, col=BLUE, w=1.1)
    arrow(d, cx, 212, cx, 198, col=INK, w=1.1)

    outs_l = [
        (160, ["API response JSON", "findings + flow + fingerprints"], BLUE_L, BLUE),
        (118, ["SQLite scan history", "src/api/history.py"], CARD, MUTED),
        (76, ["Deterministic fix suggestion", "src/analysis/remediate.py"], CARD, MUTED),
        (34, ["Generated regression test", "src/models/test_generator.py"], CARD, MUTED),
    ]
    for y, lines, fill, stroke in outs_l:
        dbox(d, 0, y, half, 30, lines, fill=fill, stroke=stroke, fs=7.6, lead=9.6)
    for y in (160, 118, 76):
        arrow(d, lx, y - 2, lx, y - 12, col=MUTED, w=0.8)

    outs_r = [
        (160, ["ScanReport", "src/report/model.py"], CARD2, INK),
        (118, ["The gate: severity, baseline, provenance", "exit 0 / 1 / 2"], CARD2, INK),
        (76, ["table / JSON / SARIF / JUnit / GitLab", "src/report/"], CARD, MUTED),
        (34, ["OPTIONAL model layer + oracle", "src/agent/   (never gates)"],
         VIOLET_L, VIOLET),
    ]
    for y, lines, fill, stroke in outs_r:
        dbox(d, rx, y, half, 30, lines, fill=fill, stroke=stroke, fs=7.6, lead=9.6,
             dash=[2, 2] if y == 34 else None)
    for y in (160, 118, 76):
        arrow(d, cx, y - 2, cx, y - 12, col=MUTED, w=0.8)
    return d


# ----------------------------------------------------------------- fig 4 -----

def browser_sequence():
    """What happens between the click and the result."""
    d = Drawing(W, 330)
    steps = [
        ("1", "You paste code and click Scan", "ScanPage.tsx holds mode, language, filename, source"),
        ("2", "Axios POSTs JSON", '{code, language, file_path}  ->  POST /api/v1/scan'),
        ("3", "FastAPI validates", "non-empty source, max 1,000,000 characters"),
        ("4", "The wrapper picks a language", "a known file extension beats the dropdown"),
        ("5", "The adapter parses and tracks", "ast or tree-sitter, then taint + summaries"),
        ("6", "Sink rules are checked", "is the DANGEROUS ARGUMENT tainted?"),
        ("7", "Findings are built", "source, sink, every flow step, CWE, severity"),
        ("8", "Saved to SQLite", "the whole response, so history survives restarts"),
        ("9", "Browser renders the flow", "expand a card for the path and the diff"),
        ("10", "A second call asks for a fix", "POST /api/v1/fix/suggest  (a proposal only)"),
    ]
    y = 300
    for i, (n, title, sub) in enumerate(steps):
        colr = BLUE if i < 8 else TEAL
        d.add(Rect(0, y - 20, 22, 22, fillColor=colr, strokeColor=colr, rx=3, ry=3))
        d.add(String(11, y - 13.5, n, textAnchor="middle", fontSize=9,
                     fontName="Helvetica-Bold", fillColor=colors.white))
        dbox(d, 30, y - 20, W - 30, 22, [], fill=CARD if i % 2 == 0 else colors.white,
             stroke=RULE, radius=3)
        d.add(String(39, y - 9.5, title, fontSize=8.6, fontName="Helvetica-Bold",
                     fillColor=INK))
        d.add(String(W - 9, y - 9.5, sub, textAnchor="end", fontSize=7.6,
                     fontName="Helvetica", fillColor=MUTED))
        if i < len(steps) - 1:
            arrow(d, 11, y - 22, 11, y - 28, col=RULE, w=0.9, head=3)
        y -= 30
    return d


# ----------------------------------------------------------------- fig 5 -----

def cross_file():
    """One flow across three modules, and what per-file mode loses."""
    d = Drawing(W, 262)
    bw = (W - 2 * 30) / 3

    dlabel(d, 0, 248, "WHOLE-PROGRAM (the default)", fs=8.5, col=TEAL,
           anchor="start", bold=True)
    mods = [
        ("routes.py", "user_id = input()", "line 6  SOURCE", RED),
        ("service.py", "find_user(user_id)", "just passes it along", AMBER),
        ("repository.py", 'execute("... " + user_id)', "line 6  SINK", RED),
    ]
    for i, (a, b, c, col) in enumerate(mods):
        x = i * (bw + 30)
        dbox(d, x, 188, bw, 50, [a, b, c], fill=CARD, stroke=col, fs=7.8, lead=10.6)
        if i < 2:
            arrow(d, x + bw + 4, 213, x + bw + 26, 213, col=TEAL, w=1.3)
    dlabel(d, W / 2, 174,
           "the engine publishes a SUMMARY of each function, so a caller in one file "
           "can reuse what the engine learned about a callee in another",
           fs=7.6, col=MUTED)
    dbox(d, 0, 140, W, 24, [], fill=TEAL_L, stroke=TEAL, radius=3)
    dlabel(d, W / 2, 148, "1 CRITICAL finding, confirmed source, "
                          "crosses 2 files, confidence 0.90   >   exit code 1",
           fs=8.4, col=TEAL, bold=True)

    d.add(Line(0, 126, W, 126, strokeColor=RULE, strokeWidth=0.6,
               strokeDashArray=[3, 3]))

    dlabel(d, 0, 110, "--no-whole-program (one file at a time)", fs=8.5,
           col=AMBER, anchor="start", bold=True)
    mods2 = [
        ("routes.py", "input() goes", "somewhere unknown", MUTED),
        ("service.py", "nothing dangerous", "in this file", MUTED),
        ("repository.py", "a parameter reaches SQL", "but who calls it?", AMBER),
    ]
    for i, (a, b, c, col) in enumerate(mods2):
        x = i * (bw + 30)
        dbox(d, x, 50, bw, 50, [a, b, c], fill=colors.white, stroke=col, fs=7.8,
             lead=10.6, dash=[2, 2])
        if i < 2:
            d.add(Line(x + bw + 4, 75, x + bw + 26, 75, strokeColor=RULE,
                       strokeWidth=1.0, strokeDashArray=[2, 2]))
    dbox(d, 0, 2, W, 38, [], fill=AMBER_L, stroke=AMBER, radius=3)
    dlabel(d, W / 2, 26, "Same finding, but the source is UNCONFIRMED "
                         "(confidence 0.60) and does not fail the build",
           fs=8.4, col=AMBER, bold=True)
    dlabel(d, W / 2, 12, "It is still printed. "
                         "Not gating is a policy choice, not a disappearance.",
           fs=7.8, col=MUTED)
    return d


# ----------------------------------------------------------------- fig 6 -----

def gate():
    """How a finding becomes an exit code."""
    d = Drawing(W, 300)

    dbox(d, W / 2 - 80, 266, 160, 26, ["A finding exists"], fill=CARD2, stroke=INK, fs=9)
    arrow(d, W / 2, 264, W / 2, 252, col=MUTED)

    qs = [
        ("Is it at or above --fail-on?", "no  >  does not gate (default: high)"),
        ("Did the engine find it?", "no, the model proposed it  >  never gates"),
        ("Is the source confirmed?", "no, it came from a parameter  >  does not gate"),
        ("Is it absent from the baseline?", "no, it is accepted backlog  >  does not gate"),
        ("Is it free of triage suppression?", "no, --triage-suppress applied  >  does not gate"),
    ]
    y = 222
    for i, (q, no) in enumerate(qs):
        dbox(d, 0, y, W * 0.47, 28, [q], fill=BLUE_L, stroke=BLUE, fs=8.2)
        arrow(d, W * 0.47 + 3, y + 14, W * 0.555, y + 14, col=MUTED, w=0.8)
        dbox(d, W * 0.56, y, W * 0.44, 28, [no], fill=colors.white, stroke=RULE,
             fs=7.6, bold_first=False)
        if i < len(qs) - 1:
            arrow(d, W * 0.235, y - 2, W * 0.235, y - 10, col=MUTED, w=0.9)
        y -= 36
    arrow(d, W * 0.235, y + 34 - 36, W * 0.235, 70, col=TEAL, w=1.2)

    dbox(d, 0, 36, W * 0.47, 32, ["ALL YES  >  the build fails", "exit code 1"],
         fill=RED_L, stroke=RED, fs=8.6)
    dbox(d, W * 0.56, 36, W * 0.44, 32,
         ["ANY NO  >  reported, not gating", "exit code 0"], fill=TEAL_L,
         stroke=TEAL, fs=8.6)
    dbox(d, 0, 0, W, 26, [], fill=AMBER_L, stroke=AMBER, radius=3)
    dlabel(d, W / 2, 9, "exit code 2 is different: the scan could not be performed at all "
                        "(bad path, bad baseline, unresolvable git ref)",
           fs=7.8, col=AMBER)
    return d


# ----------------------------------------------------------------- fig 7 -----

def model_layer():
    """The optional model layer and the oracle that polices it."""
    d = Drawing(W, 300)

    dbox(d, 0, 258, W, 28, ["THE ENGINE RUNS FIRST, ALWAYS"], fill=INK,
         stroke=INK, fs=9.5, text_col=colors.white)
    arrow(d, W / 2, 256, W / 2, 244, col=INK)

    lanes = [
        ("TRIAGE", "is this finding real?", "capped at 40 findings", VIOLET),
        ("DISCOVERY", "anything my rules miss?", "capped at 12 files", VIOLET),
        ("REPAIR", "propose a patch", "10 findings, 2 tries each", VIOLET),
    ]
    bw = (W - 2 * 20) / 3
    for i, (a, b, c, col) in enumerate(lanes):
        x = i * (bw + 20)
        dbox(d, x, 192, bw, 48, [a, b, c], fill=VIOLET_L, stroke=col, fs=8,
             lead=10.6, dash=[2, 2])

    # repair -> oracle
    arrow(d, 2 * (bw + 20) + bw / 2, 190, 2 * (bw + 20) + bw / 2, 174, col=VIOLET)
    dbox(d, W * 0.30, 128, W * 0.70, 44, [], fill=CARD, stroke=INK)
    dlabel(d, W * 0.65, 160, "THE ORACLE   src/agent/oracle.py", fs=9, col=INK, bold=True)
    dlabel(d, W * 0.65, 146, "applies the patch to an IN-MEMORY COPY, then re-reads it "
                             "with the same engine", fs=7.6, col=MUTED)
    dlabel(d, W * 0.65, 135, "nothing is ever written to your working tree",
           fs=7.6, col=RED)

    checks = [
        ("1.", "the file", "still parses"),
        ("2.", "the target", "finding is gone"),
        ("3.", "no new finding", "appeared"),
        ("4.", "no unrelated", "finding changed"),
        ("5.", "the function", "still exists"),
        ("6.", "the body was", "not gutted"),
    ]
    cw = (W - 5 * 8) / 6
    for i, t in enumerate(checks):
        dbox(d, i * (cw + 8), 80, cw, 36, list(t), fill=colors.white,
             stroke=RULE, fs=6.6, lead=8.6, radius=3)
    arrow(d, W * 0.65, 126, W * 0.65, 118, col=INK, w=0.9)

    arrow(d, W * 0.25, 78, W * 0.25, 62, col=TEAL, w=1.1)
    arrow(d, W * 0.75, 78, W * 0.75, 62, col=RED, w=1.1)
    dbox(d, 0, 24, W * 0.47, 38,
         ["ALL SIX PASS  >  ACCEPTED",
          "emitted as a diff and a SARIF fix,",
          "for you to review"],
         fill=TEAL_L, stroke=TEAL, fs=7.8, lead=10.0)
    dbox(d, W * 0.53, 24, W * 0.47, 38,
         ["ANY CHECK FAILS  >  REJECTED",
          "with the reason, which usually tells",
          "you something about the code"],
         fill=RED_L, stroke=RED, fs=7.8, lead=10.0)
    dbox(d, 0, 0, W, 20, [], fill=AMBER_L, stroke=AMBER, radius=3)
    dlabel(d, W / 2, 6, "No model output can ever fail your build. "
                        "The gate only ever looks at engine findings.",
           fs=8, col=AMBER, bold=True)
    return d


# ----------------------------------------------------------------- fig 8 -----

def identities():
    """Four different IDs that people confuse for each other."""
    d = Drawing(W, 210)
    rows = [
        ("Scan UUID", "a fresh random UUID", "look up one scan response",
         "changes every scan", CARD),
        ("API rule_line", "rule id + sink line", "link a UI finding to its fix",
         "moves when lines move", CARD),
        ("CLI stable_key", "rule, callee, argument, function,\nsource symbol, symbol chain",
         "baselines and SARIF fingerprints", "survives reformatting and renames", TEAL_L),
        ("Legacy af_...", "templated locations, invariant,\npatch signature, example inputs",
         "the attack verification contract", "its source is the SINK line, not the real source",
         RED_L),
    ]
    y = 168
    headers = ["IDENTITY", "BUILT FROM", "USED FOR", "WHAT TO WATCH OUT FOR"]
    xs = [0, W * 0.17, W * 0.46, W * 0.68]
    ws = [W * 0.17, W * 0.29, W * 0.22, W * 0.32]
    for i, h in enumerate(headers):
        dbox(d, xs[i], 184, ws[i] - 4, 20, [h], fill=INK, stroke=INK, fs=7.6,
             text_col=colors.white, radius=2)
    for name, built, used, watch, fill in rows:
        h = 40 if "\n" in built else 30
        y -= h + 5
        for i, txt in enumerate((name, built, used, watch)):
            lines = txt.split("\n")
            dbox(d, xs[i], y, ws[i] - 4, h, lines, fill=fill if i == 0 else colors.white,
                 stroke=RULE, fs=7.2, lead=9.4, bold_first=(i == 0), radius=2)
    return d


# ----------------------------------------------------------------- fig 9 -----

def screens():
    """Mock-up of the two screens you will actually point at."""
    d = Drawing(W, 300)
    half = W / 2 - 10

    # ---- the scan page
    dbox(d, 0, 274, half, 22, ["127.0.0.1:3000/scan"], fill=INK, stroke=INK,
         fs=8, text_col=colors.white, radius=3)
    dbox(d, 0, 96, half, 174, [], fill=colors.white, stroke=RULE)
    dlabel(d, 10, 254, "Paste code   |   Upload   |   GitHub repo", fs=7.4,
           col=MUTED, anchor="start")
    d.add(Line(10, 248, half - 10, 248, strokeColor=RULE, strokeWidth=0.5))
    dbox(d, 10, 222, 58, 20, ["Python"], fill=CARD, stroke=RULE, fs=6.8, radius=2)
    dbox(d, 74, 222, 86, 20, ["sql_case.py"], fill=CARD, stroke=RULE, fs=6.8,
         radius=2)
    dbox(d, half - 68, 222, 58, 20, ["Scan"], fill=BLUE, stroke=BLUE, fs=7.4,
         text_col=colors.white, radius=2)
    dbox(d, 10, 148, half - 20, 66, [], fill=colors.HexColor("#F6F8FB"), stroke=RULE,
         radius=2)
    for i, ln in enumerate([
        "def lookup_user():",
        '    user_id = input("User ID: ")',
        "    cursor = sqlite3.connect(...).cursor()",
        '    cursor.execute("... id = " + user_id)',
    ]):
        d.add(String(16, 200 - i * 12, ln, fontSize=6.4, fontName="Courier",
                     fillColor=INK))
    dbox(d, 10, 104, half - 20, 38, [], fill=RED_L, stroke=RED, radius=2)
    d.add(String(17, 130, "CRITICAL   SQL injection   CWE-89   py-sqli", fontSize=7,
                 fontName="Helvetica-Bold", fillColor=RED))
    d.add(String(17, 120, "input() L6 > assign > concat > execute arg 0, L8",
                 fontSize=6.4, fontName="Courier", fillColor=INK))
    d.add(String(17, 110, "[ v expand for the flow and the suggested diff ]", fontSize=6.4,
                 fontName="Helvetica-Oblique", fillColor=MUTED))
    dlabel(d, half / 2, 84, "POINT AT: the four flow steps, and that the fix",
           fs=7.4, col=BLUE)
    dlabel(d, half / 2, 74, "is a SUGGESTION you still have to apply yourself",
           fs=7.4, col=BLUE)

    # ---- the terminal
    rx = W / 2 + 10
    dbox(d, rx, 274, half, 22, ["PowerShell  -  the CI gate"], fill=INK, stroke=INK,
         fs=8, text_col=colors.white, radius=3)
    dbox(d, rx, 96, half, 174, [], fill=colors.HexColor("#1B2430"), stroke=INK)
    term = [
        ("> python -m src.cli.main scan sql_vulnerable.py", colors.white),
        ("", MUTED),
        ("[CRIT] SQL injection  [CWE-89 py-sqli]", colors.HexColor("#FF8A80")),
        ("       sql_vulnerable.py:8 in lookup_user", colors.HexColor("#C9D4DF")),
        ("  line 6  source    input", colors.HexColor("#9FD8CE")),
        ("  line 6  assign    user_id", colors.HexColor("#9FD8CE")),
        ("  line 8  concat    add", colors.HexColor("#9FD8CE")),
        ("  line 8  sink      cursor.execute  arg 0", colors.HexColor("#FFD8A8")),
        ("", MUTED),
        ("findings 1  (1 critical)", colors.white),
        ("gate     1 at or above high -- failing", colors.HexColor("#FF8A80")),
        ("", MUTED),
        ("> $LASTEXITCODE", colors.white),
        ("1", colors.HexColor("#FFD8A8")),
    ]
    for i, (ln, col) in enumerate(term):
        d.add(String(rx + 8, 254 - i * 11.4, ln, fontSize=6.6, fontName="Courier",
                     fillColor=col))
    dlabel(d, rx + half / 2, 84, "POINT AT: the exit code. That one number is", fs=7.4,
           col=BLUE)
    dlabel(d, rx + half / 2, 74, "what makes this a build gate and not a report",
           fs=7.4, col=BLUE)

    dbox(d, 0, 10, W, 52, [], fill=CARD, stroke=RULE)
    dlabel(d, W / 2, 46, "SAME ENGINE. SAME FINDING. TWO AUDIENCES.", fs=9,
           col=INK, bold=True)
    dlabel(d, W / 2, 32, "The browser is for understanding one vulnerability. "
                         "The terminal is for stopping a merge.", fs=8, col=MUTED)
    dlabel(d, W / 2, 19, "Show both in the same demo and the architecture explains itself.",
           fs=8, col=BLUE)
    return d


# ---------------------------------------------------------------- fig 10 -----

def research_pipeline():
    """The fingerprint study, which is not part of a normal scan."""
    d = Drawing(W, 170)
    stages = [
        ("1  CORPUS", "39 repos, pinned\ncommits"),
        ("2  CASES", "confirmed taint\nflows"),
        ("3  TRANSFORM", "8 edits that fix\nnothing"),
        ("4  RESCAN", "match by the\nengine key"),
        ("5  COMPARE", "which IDs churn,\nfield ablations"),
        ("6  REPORT", "results.csv +\nprovenance"),
    ]
    bw = (W - 5 * 12) / 6
    for i, (a, b) in enumerate(stages):
        x = i * (bw + 12)
        dbox(d, x, 96, bw, 54, [a] + b.split("\n"), fill=CARD, stroke=BLUE,
             fs=7.2, lead=9.6)
        if i < 5:
            arrow(d, x + bw + 1, 123, x + bw + 10, 123, col=BLUE, w=1.1)
    dbox(d, 0, 52, W, 34, [], fill=BLUE_L, stroke=BLUE, radius=3)
    dlabel(d, W / 2, 73, "THE QUESTION: if a tracker keys a bug on a fingerprint, "
                         "can a cosmetic edit make the bug look closed?",
           fs=8.2, col=BLUE, bold=True)
    dlabel(d, W / 2, 60, "A lost finding under a non-fixing edit is a DETECTOR failure "
                         "and is counted separately from ID churn.", fs=7.6, col=MUTED)
    dbox(d, 0, 0, W, 42, [], fill=AMBER_L, stroke=AMBER, radius=3)
    dlabel(d, W / 2, 28, "WHAT THIS IS NOT", fs=8, col=AMBER, bold=True)
    dlabel(d, W / 2, 16, "Not a published paper, not a filed patent, not a measured "
                         "MTTR improvement, not a scanner accuracy benchmark.",
           fs=7.6, col=MUTED)
    dlabel(d, W / 2, 5, "The stored results predate the current engine. Quote their "
                        "provenance or do not quote them.", fs=7.6, col=MUTED)
    return d
