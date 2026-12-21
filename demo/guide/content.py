"""The text of the SecureCode guide, in reading order."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import (
    CondPageBreak, HRFlowable, KeepTogether, NextPageTemplate, PageBreak,
    Paragraph, Spacer,
)
from reportlab.platypus.tableofcontents import TableOfContents

import figures as F
from kit import (
    BLUE, CONTENT_W, H1, H2, H3, INK, MUTED, P, RULE, S, bullets, callout,
    code, cap, fig, table,
)

W = CONTENT_W


def gap(h=10):
    return Spacer(1, h)


def rule(h=14):
    return HRFlowable(width="100%", thickness=0.7, color=RULE,
                      spaceBefore=h * 0.4, spaceAfter=h)


# =========================================================== front matter ====

def front():
    return [
        gap(90),
        Paragraph("SecureCode", S["title"]),
        Paragraph("The Complete Guide", S["subtitle"]),
        gap(22),
        HRFlowable(width="38%", thickness=1.4, color=BLUE, hAlign="CENTER"),
        gap(22),
        Paragraph(
            "Everything this project is, how every piece works, "
            "and exactly how to demo it &mdash; explained from zero.",
            S["subtitle"]),
        gap(150),
        Paragraph(
            '<font color="#5B6B7C">Written for: you, the person who built this '
            'and now has to explain and demonstrate it to someone else. '
            'No prior security-tooling knowledge assumed.</font>', S["bullet"]),
        gap(10),
        Paragraph(
            '<font color="#5B6B7C">Checked against the working tree on '
            '16 October 2026. Every command, number and screen in this guide '
            'was run on this machine; nothing here is aspirational.</font>',
            S["bullet"]),
        NextPageTemplate("body"),
        PageBreak(),
    ]


def how_to_read():
    toc = TableOfContents()
    toc.levelStyles = [S["toc1"], S["toc2"]]
    return [
        H1("How to read this"),
        P("This guide is built so you can read it straight through once and "
          "understand the whole system. It never assumes you already know a "
          "term; every term is defined the first time it appears.", "lead"),
        gap(2),
        table([
            ["If you have...", "Read", "You will be able to"],
            ["10 minutes", "Chapters 1&ndash;2",
             "Explain what the project does and why it works that way."],
            ["1 hour", "Chapters 1&ndash;8",
             "Explain the architecture and answer how detection works."],
            ["A demo tomorrow", "Chapters 15&ndash;18",
             "Set up, run and narrate the whole demonstration."],
            ["A viva or review", "Everything, then Chapter 19 out loud",
             "Defend the design, and name its limits before anyone else does."],
        ], [0.9 * inch, 1.5 * inch, W - 2.4 * inch]),
        gap(14),
        callout("Three rules that keep you out of trouble",
                "<b>1.</b> The thing that detects vulnerabilities is "
                "deterministic code, not a trained model. "
                "<b>2.</b> Nothing this tool produces is ever written into your "
                "code automatically. "
                "<b>3.</b> A passing scan means <i>this analyser found nothing "
                "it models</i> &mdash; not <i>this code is secure</i>. "
                "Say all three out loud during the demo and you will never be "
                "caught overclaiming.", "info"),
        rule(),
        H2("Contents"),
        toc,
        PageBreak(),
    ]


# ================================================================ ch 1-3 ====

def ch1():
    return [
        H1("1. The 60-second version"),
        P("SecureCode is a <b>security scanner for source code</b>. You give it "
          "code; it tells you where an attacker could feed in a value that ends "
          "up somewhere dangerous &mdash; a database query, a shell command, a "
          "web page, a file path, a network request.", "lead"),
        P("It reads your code the way a compiler does, without ever running it. "
          "That style of tool has a standard name: <b>SAST</b>, static "
          "application security testing. <i>Static</i> means \"from the text of "
          "the program, while it is standing still\". The opposite would be "
          "launching your app and attacking it, which this project deliberately "
          "does not do."),
        H2("The three ways you can use it"),
        fig(F.three_doors(),
            "Figure 1. Three front doors, one engine. Everything in this guide "
            "is either a door, the engine, or an output."),
        P("Those three doors are not three products. They are three wrappers "
          "around the same analysis code in <font face='Courier'>src/analysis/"
          "</font>. When you understand the engine once, you understand all "
          "three."),
        H2("What it supports today"),
        table([
            ["", "Detail"],
            ["Languages analysed", "Python, JavaScript, TypeScript, TSX/JSX"],
            ["Dangerous operations", "41 sink rules across 12 weakness classes "
             "(15 Python, 14 JS/TS)"],
            ["Plus", "Hard-coded credentials, found in parsed string literals"],
            ["Tests passing", "478 in the product suite; 60&ndash;61 scripted demo checks"],
            ["Needs the internet?", "No. Not for the engine, CLI, API or dashboard."],
            ["Needs an API key?", "No, unless you turn on the optional model layer."],
        ], [1.7 * inch, W - 1.7 * inch]),
        callout("The honest one-sentence description",
                "\"SecureCode statically traces untrusted data into known "
                "dangerous uses, explains the resulting flow, proposes selected "
                "fixes, and turns that evidence into CI reports and a build gate. "
                "An optional model layer adds advice and patches, and can never "
                "fail your build.\"", "good"),
        PageBreak(),
    ]


def ch2():
    return [
        H1("2. The one idea you must understand"),
        P("If you only learn one thing from this guide, learn this. Everything "
          "else in the project is machinery built to serve it.", "lead"),
        H2("A dangerous function is not a vulnerability"),
        P("Look at these two lines of Python. Both of them call "
          "<font face='Courier'>execute</font>. Both of them receive data typed "
          "by a user. One is a critical SQL injection and the other is "
          "completely fine."),
        code(
            'cursor.execute("SELECT name FROM users WHERE id = " + user_id)\n'
            '                                   # ^ the user decides what SQL runs\n\n'
            'cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))\n'
            '                                   # ^ the SQL is fixed; the user is data'
        ),
        P("In the first line the user's text is glued into the query string, so "
          "typing <font face='Courier'>1 OR 1=1; DROP TABLE users</font> changes "
          "what the database <i>does</i>. In the second line the query is a "
          "constant with a <font face='Courier'>?</font> placeholder, and the "
          "user's text is handed over separately as a value. The database treats "
          "it as data and never as instructions."),
        P("Now notice what did <i>not</i> change: the function name. Any tool "
          "that works by searching for the word "
          "<font face='Courier'>execute</font> flags both lines, or neither. "
          "That is why searching for scary-looking function names produces so "
          "much noise that people stop reading the output."),
        H2("What SecureCode asks instead"),
        P("It asks a question with three parts: <b>where did this value come "
          "from, what happened to it on the way, and which argument of the "
          "dangerous call did it land in?</b>"),
        fig(F.taint_idea(),
            "Figure 2. The same idea drawn out. The engine follows the value; "
            "the argument position is the thing that decides the verdict."),
        P("The technical name for following a value like this is <b>taint "
          "analysis</b>. You imagine the untrusted value arrives with invisible "
          "paint on it. The paint spreads to anything the value touches &mdash; "
          "assign it to a variable, the variable is painted; glue it into a "
          "string, the string is painted. If a painted value reaches a dangerous "
          "argument, you have a finding. If it gets washed off on the way, or "
          "lands in a harmless argument, you do not."),
        callout("Say this in the demo",
                "\"The word <i>execute</i> is in both versions of my file. "
                "Only the flow into argument zero changes. That is why I built "
                "a taint engine instead of a pattern matcher &mdash; and it is "
                "also why a real fix is detectable here while a cosmetic edit "
                "is not.\"", "info"),
        PageBreak(),
    ]


def ch3():
    return [
        H1("3. The eleven words you need"),
        P("Every one of these appears in the tool's own output. Learn them now "
          "and the rest of the guide reads itself.", "lead"),
        table([
            ["Word", "What it means here", "Example from the demo"],
            ["<b>Source</b>", "A place untrusted data gets in.",
             "<font face='Courier'>input()</font>, an HTTP request field, an "
             "environment variable"],
            ["<b>Taint</b>", "The invisible paint. A marker the engine carries "
             "along with a value.",
             "<font face='Courier'>user_id</font> is tainted after line 6"],
            ["<b>Propagation</b>", "A step that carries the paint onward.",
             "assignment, string concatenation, formatting, passing an argument"],
            ["<b>Sink</b>", "A dangerous operation, <i>and</i> which of its "
             "arguments is the dangerous one.",
             "argument 0 of <font face='Courier'>cursor.execute</font>"],
            ["<b>Sanitizer</b>", "Something that washes the paint off for a "
             "specific weakness.",
             "<font face='Courier'>int()</font> around a value heading into SQL"],
            ["<b>Flow</b>", "The whole recorded path: source, every "
             "propagation step, sink.",
             "the four lines printed under each finding"],
            ["<b>Function summary</b>", "A short note saying which parameters of "
             "a function reach a sink or come back out of it.",
             "\"<font face='Courier'>fetch_user</font> puts parameter 0 into SQL\""],
            ["<b>Confirmed source</b>", "The engine can actually see the "
             "untrusted input that feeds the sink.",
             "<font face='Courier'>input()</font> &rarr; service &rarr; "
             "<font face='Courier'>execute</font>"],
            ["<b>Unconfirmed source</b>", "A function parameter reaches a sink, "
             "but no caller is visible, so reachability is unproven.",
             "<font face='Courier'>fetch_user(user_id)</font> scanned alone"],
            ["<b>Invariant</b>", "The security property the rule says must hold.",
             "\"untrusted input must remain query data\""],
            ["<b>CWE</b>", "A catalogue number for a <i>class</i> of weakness. "
             "Not a specific published advisory (that would be a CVE).",
             "CWE-89 is SQL injection; CWE-79 is XSS"],
        ], [0.95 * inch, 2.45 * inch, W - 3.4 * inch]),
        gap(8),
        callout("The distinction people trip over",
                "<b>Severity</b> is a fixed policy label attached to the rule "
                "(\"SQL injection is critical\"). <b>Confidence</b> is how sure "
                "the engine is about <i>this particular flow</i>. A confirmed "
                "in-file flow is 1.00; a cross-file flow is 0.90; a flow from an "
                "unconfirmed parameter is 0.60. Confidence is assigned by the "
                "analysis rules &mdash; it is <i>not</i> a calibrated "
                "probability from a trained model, and you should never describe "
                "it as one.", "warn"),
        PageBreak(),
    ]


# ================================================================ ch 4-6 ====

def ch4():
    return [
        H1("4. The architecture, one layer at a time"),
        P("Here is the whole running system on one page. Do not try to absorb it "
          "all at once &mdash; read the two columns separately, then notice that "
          "they meet in the middle.", "lead"),
        fig(F.architecture(),
            "Figure 3. The full runtime. Left: the browser and API path. Right: "
            "the command-line path. They share the engine in the middle and "
            "diverge again on the way out."),
        H2("Reading the diagram in plain English"),
        P("<b>The browser path (left).</b> A React page collects your code and "
          "posts it as JSON to a FastAPI server. FastAPI validates the request, "
          "hands the source to a wrapper class, and the wrapper calls the "
          "engine. On the way back out, the API adds a verification contract, "
          "saves the whole response into a SQLite file so your history survives "
          "a restart, and the page renders the flow. A second, separate request "
          "asks for a suggested fix."),
        P("<b>The command-line path (right).</b> The CLI first decides "
          "<i>which files</i> to scan &mdash; a whole directory, or only what "
          "changed in git. It then runs a whole-program pass that lets functions "
          "in one file know about functions in another. The findings go into one "
          "<font face='Courier'>ScanReport</font> object, which is the single "
          "thing that gets turned into a table, JSON, SARIF, JUnit or GitLab "
          "output, and the single thing the gate inspects to pick an exit code."),
        P("<b>The engine in the middle.</b> Both paths call the same parsing, "
          "the same rule catalogue and the same taint tracking, and both get "
          "back the same kind of finding object. This is why the answer does not "
          "change depending on which door you came in by."),
        H2("What is deliberately NOT in this picture"),
        P("The repository still contains configuration mentioning PostgreSQL, "
          "Redis, a message broker, background workers and a trained ML "
          "classifier. <b>None of those is used by anything in Figure 3.</b> "
          "They are leftovers from earlier versions of the project. If someone "
          "points at <font face='Courier'>docker-compose.yml</font> and asks "
          "about Redis, the correct answer is \"that is historical "
          "configuration; the running path uses SQLite and no broker\"."),
        callout("Why the folder is called src/models/ if there is no model",
                "Historical naming, nothing more. "
                "<font face='Courier'>src/models/vulnerability_detector.py</font> "
                "is a compatibility <i>wrapper</i> that the API calls; the real "
                "analysis lives in <font face='Courier'>src/analysis/</font>. "
                "Showing a folder called <font face='Courier'>models</font> is "
                "not evidence that a neural network is detecting anything. Be "
                "ready for this question, because the name invites it.", "warn"),
        PageBreak(),
    ]


def ch5():
    return [
        H1("5. Inside the engine: how detection actually works"),
        P("This chapter is the part a technical reviewer will push on. It is "
          "worth knowing properly.", "lead"),
        H2("Step 1 &mdash; Parse, never grep"),
        P("Python source goes through the Python standard library's own "
          "<font face='Courier'>ast</font> module. JavaScript, TypeScript and "
          "TSX go through <b>tree-sitter</b> grammars. Both produce a real tree "
          "of the program's structure."),
        P("This matters for a boring but important reason: in a parse tree, a "
          "comment is a comment. A file containing the sentence "
          "<font face='Courier'># never call os.system here</font> contains no "
          "call to <font face='Courier'>os.system</font>, and the engine knows "
          "that, because it is looking at structure rather than text."),
        callout("A file that does not parse is an error, never a pass",
                "If the engine cannot parse a file, it records a parse error. "
                "It does not quietly report zero findings for that file. "
                "\"No findings\" and \"no findings in the four files I could "
                "read\" are different claims, and only one of them is safe to "
                "merge on &mdash; so coverage and errors travel with the result "
                "in every output format.", "stop"),
        H2("Step 2 &mdash; Walk the code carrying an environment"),
        P("The engine walks the tree keeping a mental table of \"which variable "
          "currently holds something tainted\". An assignment updates the table. "
          "String concatenation and formatting spread taint. When control flow "
          "branches, the two branches' tables are merged conservatively &mdash; "
          "if a value is tainted on either side of an "
          "<font face='Courier'>if</font>, it is treated as tainted afterwards. "
          "Being conservative here means occasionally over-reporting, which is "
          "the safer direction for a security tool."),
        H2("Step 3 &mdash; Summarise functions so calls are cheap"),
        P("The engine cannot re-analyse a function every time it is called, so "
          "it writes a <b>summary</b>: \"parameter 0 of this function ends up in "
          "a SQL sink\", or \"parameter 1 comes back out as the return value\". A "
          "caller then just consults the summary. Summaries are recomputed over "
          "a few passes until they stop changing &mdash; bounded at <b>3 rounds</b> "
          "inside a language adapter and <b>4 rounds</b> for the whole-program "
          "pass, so a pathological codebase cannot make the scan run forever."),
        H3("Methods on objects, which is most of real Python"),
        P("<font face='Courier'>self.repo.find(order_id)</font> does not name a "
          "callee until you know what <font face='Courier'>self.repo</font> is. "
          "So the engine tracks constructor assignments, "
          "<font face='Courier'>self.x = C()</font> attributes and module-level "
          "singletons, and it accounts for the fact that a bound method's "
          "<font face='Courier'>self</font> shifts every other argument's "
          "position by one. Without that shift, argument 0 of the call would be "
          "lined up against the wrong parameter and object-oriented flows would "
          "silently vanish."),
        H2("Step 4 &mdash; Check the dangerous argument, not the call"),
        P("Each sink rule names the argument index that matters. When the engine "
          "reaches a call that matches a sink rule, it looks only at that "
          "argument. Tainted argument 0 of "
          "<font face='Courier'>cursor.execute</font> is a finding; tainted "
          "argument 1 is not. The full catalogue is one command away:"),
        code("python -m src.cli.main rules        # prints all 29, with CWE and severity"),
        table([
            ["Weakness class", "Python rules", "JS / TS rules"],
            ["SQL injection (CWE-89)", "py-sqli", "js-sqli"],
            ["OS command injection (CWE-78)", "py-cmdi-system, py-cmdi-subprocess", "js-cmdi"],
            ["Dynamic code evaluation (CWE-95)", "py-code-exec", "js-code-exec"],
            ["Cross-site scripting (CWE-79)", "py-xss",
             "js-xss-dom, js-xss-react"],
            ["Path traversal (CWE-22)", "py-path, py-path-write, py-archive",
             "js-path, js-path-write, js-archive"],
            ["Unsafe deserialization (CWE-502)", "py-deserialize, py-yaml", "js-deserialize"],
            ["Server-side template injection (CWE-1336)", "py-ssti", "js-ssti"],
            ["Server-side request forgery (CWE-918)", "py-ssrf", "js-ssrf"],
            ["XML external entities (CWE-611)", "py-xxe", "js-xxe"],
            ["LDAP injection (CWE-90)", "py-ldap", "js-ldap"],
            ["Open redirect (CWE-601)", "py-redirect", "js-redirect"],
        ], [2.0 * inch, 2.1 * inch, W - 4.1 * inch]),
        gap(6),
        callout("The ceiling of the whole system",
                "The engine can only find a flow into a sink the catalogue "
                "<i>has a rule for</i>. Making the analysis deeper does not help "
                "if the dangerous call is a framework method nobody wrote a rule "
                "for. If you are asked \"what is the single biggest limitation?\" "
                "&mdash; this is the correct answer, and giving it unprompted is "
                "much more convincing than being cornered into it.", "stop"),
        H2("Step 5 &mdash; Three things that are not plain findings"),
        P("<b>Sanitised flows</b> are kept, not deleted. If a recognised "
          "sanitizer closes the path, the finding is suppressed and reported as "
          "a count (<font face='Courier'>suppressed=1</font>). \"Sanitised\" and "
          "\"nothing here\" are different statements about your code, so the tool "
          "refuses to collapse them into one."),
        P("<b>Unconfirmed-source flows</b> are real but unproven. A parameter "
          "reaches a sink and no caller is visible. Reported at confidence 0.60, "
          "kept out of the gate by default, and gated if you pass "
          "<font face='Courier'>--include-unresolved</font>."),
        P("<b>Hard-coded credentials</b> are a separate rule family (CWE-798). "
          "They are matched against string literals taken from the parse tree "
          "&mdash; never lines of text &mdash; so a password-shaped sentence in a "
          "docstring is not a finding. Two caveats you must know: the <b>CLI "
          "currently does not run the secret detector at all</b>, and the API's "
          "response can still include the raw source line. Use a fabricated "
          "credential in any demo. Never a real one."),
        PageBreak(),
    ]


def ch6():
    return [
        H1("6. Following a value across files"),
        P("This is the capability that most separates the project from a "
          "linter, and it is the best thing to demo after the basic SQL case.",
          "lead"),
        P("The demo fixture is three tiny Python modules. A route reads input, "
          "hands it to a service, and the service hands it to a repository that "
          "builds a SQL string. No single file contains both the source and the "
          "sink."),
        code(
            "# routes.py                      # service.py\n"
            "def handle_request():            def find_user(user_id):\n"
            '    user_id = input("User ID: ")      return fetch_user(user_id)\n'
            "    return find_user(user_id)\n"
            "\n"
            "# repository.py\n"
            "def fetch_user(user_id):\n"
            '    cursor = sqlite3.connect(":memory:").cursor()\n'
            '    return cursor.execute("SELECT name FROM users WHERE id = " + user_id)'
        ),
        fig(F.cross_file(),
            "Figure 4. The same three files, analysed two ways. The difference "
            "between the two halves is the entire argument for whole-program "
            "analysis."),
        H2("How it works, without the jargon"),
        P("The CLI builds an index of every module, works out what each import "
          "actually refers to, and publishes each function's summary under a "
          "<i>program-wide</i> name rather than a per-file one. When a summary "
          "changes, every caller that consulted it is revisited. That loop "
          "repeats until nothing changes, bounded at 4 rounds. Because "
          "summaries chain, the call depth can be any length &mdash; it is not "
          "limited to one hop."),
        P("Ambiguous imports are <i>refused and counted</i> rather than guessed "
          "at, and if the global cap is exhausted the report says so. The "
          "printed flow is a summarised path: it shows the decisive steps, not "
          "every internal hop, so do not describe it as a full execution trace."),
        callout("Four honest qualifications, in order of likelihood of being asked",
                "<b>1.</b> Cross-file analysis is <b>Python only</b> today; "
                "JS/TS get per-file function summaries. "
                "<b>2.</b> It is a <b>CLI</b> capability &mdash; the browser "
                "upload, the batch endpoint and the GitHub scan are all "
                "per-file. "
                "<b>3.</b> Per-file mode does not go quiet; it loses the "
                "<i>confirmed</i> flow and keeps an unconfirmed one. "
                "<b>4.</b> A diff-scoped scan can omit an unchanged module that "
                "the confirmation needed.", "warn"),
        PageBreak(),
    ]


# =============================================================== ch 7-11 ====

def ch7():
    return [
        H1("7. The gate: turning findings into a yes or no"),
        P("A report nobody reads changes nothing. The gate is the part that "
          "stops a merge, and it is the reason this is a tool rather than a "
          "document generator.", "lead"),
        H2("Three exit codes, one meaning each"),
        table([
            ["Code", "Meaning", "What you should conclude"],
            ["<b>0</b>", "Nothing at or above your threshold gated.",
             "No <i>gating</i> finding. Check the coverage and error lines before "
             "calling it clean."],
            ["<b>1</b>", "Something gated.",
             "The build should fail. This is the normal result for the "
             "vulnerable fixtures."],
            ["<b>2</b>", "The scan could not be performed.",
             "A missing path, an unreadable baseline, an unresolvable git ref, an "
             "unwritable output file."],
        ], [0.5 * inch, 1.9 * inch, W - 2.4 * inch]),
        gap(8),
        P("The point of code 2 is that <b>a scan that failed never looks like a "
          "scan that passed</b>. Without it, a typo in a CI config silently "
          "becomes a green tick forever."),
        fig(F.gate(),
            "Figure 5. Every question must answer yes for a finding to fail the "
            "build. Any single no means it is still reported, but does not gate."),
        callout("The one gap you must disclose about exit codes",
                "A <b>per-file parse failure is recorded in the report but does "
                "not by itself produce exit 2</b>. A scan of only invalid files "
                "currently returns 0. That is a real implementation limitation, "
                "it is verified in the demo kit "
                "(<font face='Courier'>evidence/cli-parse-error.json</font>), and "
                "the mitigation is to inspect the coverage and error fields "
                "rather than trusting the code alone. Say this before someone "
                "finds it.", "stop"),
        H2("Baselines: accepting the backlog you already have"),
        P("Point this tool at a real codebase and you get a hundred findings. "
          "Nobody fixes a hundred findings before merging anything else. So you "
          "write a baseline: a file that says \"these are known; fail me only on "
          "something new\"."),
        code(
            "python -m src.cli.main scan . --write-baseline base.json   # accept today's backlog\n"
            "python -m src.cli.main scan . --baseline base.json         # fail only on new findings\n"
            "python -m src.cli.main scan . --baseline base.json --baseline-audit"
        ),
        P("<b>The clever part is what the baseline keys on.</b> Not the file "
          "path, not the line number. The key is built from the rule, the sink "
          "callee, the argument index, the enclosing function, the source symbol "
          "and the chain of tainted symbols. So reformatting the file, inserting "
          "fifty lines above the bug, or renaming the file does not resurrect "
          "the finding as \"new\". That is what makes a baseline survive normal "
          "development instead of needing constant regeneration."),
        callout("Never call a baseline a fix",
                "A baseline changes <i>policy</i>, not code. The finding is "
                "still in the report, marked as baselined. One key can also "
                "cover more than one equivalent flow &mdash; "
                "<font face='Courier'>--baseline-audit</font> reports exactly "
                "where that multiplicity happens, and where entries have gone "
                "stale, rather than hiding it.", "warn"),
        H2("Diff scope: only what changed"),
        P("<font face='Courier'>--diff-base origin/main</font> scans only the "
          "files that changed since the fork point with that ref, including "
          "staged, unstaged and untracked files. Changed files in unsupported "
          "languages are counted in a warning rather than ignored silently. A "
          "clean result then means <i>clean in the changed files</i>, and the "
          "report says exactly that, because a diff can omit an unchanged module "
          "that a cross-file confirmation needed."),
        PageBreak(),
    ]


def ch8():
    return [
        H1("8. Getting the evidence out: report formats and CI"),
        P("One <font face='Courier'>ScanReport</font> object is rendered five "
          "ways. Same findings, different consumers.", "lead"),
        table([
            ["Format", "Flag", "Who reads it"],
            ["Terminal table", "<i>default</i>", "You, during development. Colour, "
             "flow steps, summary counters."],
            ["JSON", "<font face='Courier'>--format json</font>",
             "Your own scripts, and anything that needs every field."],
            ["SARIF 2.1.0", "<font face='Courier'>--format sarif</font>",
             "GitHub code scanning and most security dashboards. The industry "
             "interchange format."],
            ["JUnit XML", "<font face='Courier'>--format junit</font>",
             "Any CI test reporter, so findings show up beside test failures."],
            ["GitLab JSON", "<font face='Courier'>--format gitlab</font>",
             "A GitLab Code Quality or SAST report artifact."],
        ], [1.15 * inch, 1.35 * inch, W - 2.5 * inch]),
        gap(10),
        H2("What makes the SARIF output worth showing"),
        P("SARIF is where the engine's extra work becomes visible to other "
          "tools. Four things ride along:"),
        bullets([
            "<b>codeFlows</b> &mdash; the actual source-to-sink path, so the "
            "dashboard can draw the flow instead of pointing at one line.",
            "<b>partialFingerprints</b> &mdash; the position-free identity, so "
            "reformatting a file does not close and re-open the same alert.",
            "<b>suppressions with justifications</b> &mdash; for baselined and "
            "unconfirmed findings, so a consumer knows <i>why</i> something is "
            "not gating.",
            "<b>fixes</b> &mdash; accepted patches from the optional repair pass, "
            "as a reviewable change.",
        ]),
        H2("A CI job, end to end"),
        code(
            "- name: Security scan\n"
            "  run: |\n"
            "    pip install -r requirements.txt\n"
            "    python -m src.cli.main scan . \\\n"
            "      --diff-base origin/${{ github.base_ref }} \\\n"
            "      --baseline .securecode-baseline.json \\\n"
            "      --format sarif --output results.sarif \\\n"
            "      --fail-on high\n"
            "\n"
            "- uses: github/codeql-action/upload-sarif@v3\n"
            "  if: always()\n"
            "  with:\n"
            "    sarif_file: results.sarif"
        ),
        P("Read that job in English: scan only what this pull request changed, "
          "forgive the backlog we already agreed to, write machine-readable "
          "evidence, fail the build on anything high or critical, and upload the "
          "evidence even if the scan failed &mdash; which is what "
          "<font face='Courier'>if: always()</font> is for."),
        callout("Be careful what you claim about integrations",
                "Generating a SARIF file locally proves the format works. It "
                "does <b>not</b> prove a live GitHub upload ran. The workflow "
                "checked into this repository "
                "(<font face='Courier'>.github/workflows/security-scan.yml</font>) "
                "is real configuration but takes an <i>older</i> per-file path "
                "with a critical-only gate, so it is not identical to the CLI "
                "you are demoing. The GitLab and Jenkins helper classes generate "
                "templates; their trigger and result methods are placeholders. "
                "Demo the report formats locally and say so.", "stop"),
        PageBreak(),
    ]


def ch9():
    return [
        H1("9. Fixes and generated tests"),
        H2("The suggested fix is a suggestion"),
        P("<font face='Courier'>src/analysis/remediate.py</font> is a "
          "deterministic rewriter &mdash; no model involved. It finds the sink "
          "expression and returns one of three kinds of help:"),
        table([
            ["Kind", "What you get", "Example"],
            ["<b>rewrite</b>", "Concrete replacement code.",
             "inline SQL concatenation becomes <font face='Courier'>?</font> plus "
             "a bound parameter tuple"],
            ["<b>guarded</b>", "A fix shape that needs values only you know.",
             "an allowlist check, where the allowed set is your application's "
             "business logic"],
            ["<b>advisory</b>", "Guidance, because a safe mechanical rewrite is "
             "not available.",
             "the query is assembled somewhere else entirely"],
        ], [0.85 * inch, 2.0 * inch, W - 2.85 * inch]),
        gap(10),
        callout("Nothing is ever applied automatically",
                "The UI button says \"Ready to apply\", which describes a "
                "<i>proposal</i>. There is no automatic application path at all: "
                "<font face='Courier'>POST /api/v1/fix/apply</font> returns HTTP "
                "<b>501 Not Implemented</b>, on purpose. You read the diff, you "
                "edit your code, you rescan. In the demo, do that by hand and "
                "narrate it &mdash; it is a feature, not an omission.", "stop"),
        H2("The generated regression test"),
        P("<font face='Courier'>SecurityTestGenerator</font> writes a pytest "
          "file. Given a target file path, the test <b>rescans that file</b> and "
          "asserts the matching CWE and sink facts no longer appear. So it fails "
          "before your edit and passes after it &mdash; a genuine "
          "fail-then-pass proof, which is the demo moment worth keeping."),
        P("Three qualifications, all of which you should volunteer:"),
        bullets([
            "It generates <b>Python pytest code even for a JavaScript target</b>, "
            "because the scanner that does the rescanning is itself written in "
            "Python.",
            "The runtime attack-payload parts are <b>explicitly skipped "
            "scaffolds</b>. Running real payloads needs a harness wired to your "
            "actual application, which is separate work. The endpoint never "
            "executes anything.",
            "Passing means <i>this analyser no longer sees that modelled flow in "
            "that file</i>. A per-file test cannot establish closure of every "
            "cross-file flow, and it is not a general correctness test.",
        ]),
        H2("Attack fingerprints, and why they need care"),
        P("<font face='Courier'>POST /api/v1/attack-fingerprints</font> returns a "
          "deterministic verification contract per finding: the weakness, "
          "locations, the invariant, bounded malicious and benign example "
          "inputs, expected behaviours, and a patch signature when you supply "
          "before and after code. Its ID is a hash of those fields, prefixed "
          "<font face='Courier'>af_</font>."),
        callout("The gap you should name yourself",
                "The <font face='Courier'>af_</font> generator <b>does not read "
                "the engine's real source, sink and flow fields</b>. Its source "
                "defaults to the <i>sink</i> line and its path is templated from "
                "the finding. So when you explain a real taint path, use "
                "<font face='Courier'>finding.flow</font> &mdash; never "
                "<font face='Courier'>fingerprint.data_flow_path</font>. The demo "
                "kit saves <font face='Courier'>evidence/identity-comparison.json"
                "</font> which shows the two side by side, and that discrepancy "
                "is exactly what motivated the research study in Chapter 20. "
                "Turning a known gap into your research question is a strong "
                "move; pretending it is not there is not.", "stop"),
        P("The API never executes these inputs. If you ever want to run them, "
          "build a sandboxed harness and review the payloads first."),
        PageBreak(),
    ]


def ch10():
    return [
        H1("10. The optional model layer"),
        P("This is the part most likely to be misunderstood in both directions. "
          "People either assume a model is doing the detecting, or assume the "
          "layer is decorative. Neither is right.", "lead"),
        H2("The default is offline and deterministic"),
        table([
            ["Mode", "What runs", "Can it fail your build?"],
            ["<font face='Courier'>engine</font> <i>(default)</i>",
             "Taint analysis only. No network, no key, no SDK.",
             "<b>Yes</b> &mdash; this is the gate."],
            ["<font face='Courier'>hybrid</font>",
             "Engine findings, plus model triage, plus a search for weakness "
             "classes the catalogue has no rule for.",
             "Only the engine's findings."],
            ["<font face='Courier'>llm</font>",
             "The model alone, not shown what the engine found. A comparison arm.",
             "<b>No</b> &mdash; gating is disabled entirely."],
        ], [1.15 * inch, W - 3.0 * inch, 1.85 * inch]),
        gap(10),
        fig(F.model_layer(),
            "Figure 6. The model proposes; the analyser decides. The six oracle "
            "checks are the whole point of the design."),
        H2("Why the oracle exists"),
        P("A language model asked to fix a vulnerability produces something that "
          "<i>looks like</i> a fix every single time. Looking like a fix is worth "
          "nothing. So the patch is applied to an in-memory copy and the engine "
          "re-reads it. It is reported as <b>accepted</b> only if the file still "
          "parses, the target finding is gone, no new finding appeared, and no "
          "unrelated finding changed state."),
        P("Checks five and six guard the cheapest trick available: a model that "
          "simply deletes the function passes the first four trivially. So the "
          "enclosing function must still exist, and the patched region must not "
          "have lost more than half its substantive lines."),
        P("Everything else is reported as <b>rejected, with the reason</b> "
          "&mdash; and the reason is usually information about your code rather "
          "than about the model. A flow that cannot be fixed inside its own "
          "window is telling you the real repair belongs somewhere else."),
        H2("The guarantees, and their honest edges"),
        bullets([
            "<b>A proposed finding must be locatable.</b> Discovery may only "
            "report what it can point at: a line number and the code on that "
            "line. A proposal whose quoted code is not in the file is discarded "
            "and counted, because an unlocatable finding is indistinguishable "
            "from an invention.",
            "<b>A model verdict cannot silence a finding</b> unless you pass "
            "<font face='Courier'>--triage-suppress</font>, and even then the "
            "finding stays in the report with the verdict, the confidence and "
            "the reason.",
            "<b>Spend is measured, not estimated</b> &mdash; from each response's "
            "own usage figures against a stored price table. An unknown model id "
            "reports null rather than a guess. <i>But the budget is checked "
            "between requests, so a single call can overshoot the remainder. It "
            "is not an exact prepaid cap.</i>",
            "<b>Re-scans replay exactly.</b> Responses are cached by request "
            "hash, so scanning the same commit twice costs nothing the second "
            "time.",
            "<b>Failure degrades, never crashes.</b> A missing SDK, a rejected "
            "credential, a safety refusal or an exhausted budget drops the run "
            "back to the engine's result with a warning in every report format.",
        ]),
        callout("Four things to state plainly if the model layer comes up",
                "<b>1.</b> It is <b>CLI only</b> &mdash; the browser and the API "
                "never invoke it, so no dashboard fix is model-generated. "
                "<b>2.</b> The caps are real: triage 40 findings, discovery 12 "
                "files, repair 10 findings with 2 attempts each. "
                "<b>3.</b> Using it <b>sends your source to an external "
                "provider</b>. "
                "<b>4.</b> This demo kit made <b>zero live model calls</b>; the "
                "tests replace the HTTP transport, and the oracle demonstration "
                "uses human-written replacement code. Oracle acceptance proves "
                "the local verification logic works, not that a model is good.",
                "opt"),
        PageBreak(),
    ]


def ch11():
    return [
        H1("11. Four identities, and why they are not interchangeable"),
        P("The project generates four different kinds of identifier. Mixing them "
          "up in an explanation is the fastest way to sound confused, so here "
          "they are side by side.", "lead"),
        fig(F.identities(),
            "Figure 7. Four IDs, four jobs. Only the third is designed to "
            "survive cosmetic edits, and the fourth is the subject of the "
            "research study."),
        H2("The short version"),
        bullets([
            "A <b>scan UUID</b> identifies an <i>event</i> &mdash; one scan that "
            "happened at one time. It is random and changes every run.",
            "The <b>API rule_line</b> ID exists to link a finding card in the UI "
            "to its fix suggestion. It contains a line number, so it moves when "
            "code moves. That is fine for its job.",
            "The <b>CLI stable_key</b> is the serious one. Deliberately "
            "position-free, so baselines and SARIF fingerprints survive "
            "reformatting, inserted lines and file renames.",
            "The <b>af_ contract ID</b> describes a verification contract. Its "
            "hash changing is not proof a vulnerability was repaired, and its "
            "recorded source is the sink line rather than the real source.",
        ]),
        callout("stable_key is good, not perfect",
                "Two equivalent-looking flows can share a key, so baselining one "
                "may cover both &mdash; "
                "<font face='Courier'>--baseline-audit</font> is what reports "
                "that. And because the key includes the chain of tainted "
                "symbols, renaming a tainted variable <i>can</i> change it. "
                "Distinct source-symbol chains reduce ambiguity; they do not "
                "eliminate it. Claim position-independence, which is "
                "demonstrated, rather than uniqueness, which is not.", "warn"),
        PageBreak(),
    ]


# ============================================================== ch 12-14 ====

def ch12():
    return [
        H1("12. Where results are stored, and one caveat that will bite you"),
        P("The API keeps history in a single SQLite file. Three tables: "
          "<font face='Courier'>scans</font> holds one full JSON response plus "
          "metadata per scan, <font face='Courier'>findings</font> holds "
          "severity, category and CWE rows linked to a scan, and "
          "<font face='Courier'>counters</font> holds activity counters. "
          "Write-ahead logging, foreign keys and a write lock make it safe for "
          "local use. Up to 500 scans are retained, and the totals describe the "
          "retained scans."),
        callout("The demo trap: the dashboard count does not go down",
                "<font face='Courier'>/api/v1/findings</font> <b>aggregates "
                "history</b>. It deduplicates recent findings by file, line, "
                "CWE, category and title and keeps occurrence counts. It does "
                "<b>not</b> reconcile resolution: a later clean scan does not "
                "mark an older finding resolved or remove its row. So \"Open "
                "findings\" on the dashboard is historical aggregation, not an "
                "issue tracker.<br/><br/>"
                "<b>What this means for your demo:</b> after you fix the code "
                "and rescan, the dashboard number stays up. Do not let that "
                "ambush you. Use the individual clean scan response and the "
                "generated regression test as your evidence of closure, and "
                "label the dashboard as history out loud.", "stop"),
        H2("How the browser finds the API"),
        P("The Axios base URL is chosen in this order: "
          "<font face='Courier'>securecode.apiUrl</font> in the browser's "
          "localStorage, then the build-time "
          "<font face='Courier'>VITE_API_URL</font>, then same-origin if served "
          "on port 8000, otherwise "
          "<font face='Courier'>http://127.0.0.1:8000</font>. The "
          "<font face='Courier'>/settings</font> page writes that first one, so "
          "it changes a <i>browser-local</i> connection setting and is not "
          "server administration."),
        P("FastAPI's CORS defaults allow localhost and 127.0.0.1 on ports 3000, "
          "4173 and 5173. The dev script serves on 3000. If you move the "
          "frontend to another port, add that origin to "
          "<font face='Courier'>CORS_ALLOWED_ORIGINS</font> <i>before</i> "
          "starting the API."),
        callout("There is no authentication",
                "Environment names mentioning JWT or RBAC exist, but no "
                "authentication or authorization middleware is implemented. CORS "
                "is a browser access policy, not authentication. This is a local "
                "research prototype: say \"alpha, local, single-user\" and the "
                "question stops there.", "warn"),
        PageBreak(),
    ]


def ch13():
    return [
        H1("13. What is real, what is partial, what is scaffolding"),
        P("Keep this chapter open while you prepare. Every row is a claim you "
          "can make or must qualify, derived from the inspected source rather "
          "than from a product checklist.", "lead"),
        table([
            ["Capability", "State", "How to present it"],
            ["Python taint analysis", "<b>Implemented, tested</b>",
             "AST, flow-sensitive local tracking, bounded summaries"],
            ["JS / TS / TSX taint analysis", "<b>Implemented, tested</b>",
             "tree-sitter; the grammar packages must be installed separately"],
            ["Python cross-file flows", "<b>Implemented, tested</b>",
             "CLI global summaries &mdash; not API uploads, not the GitHub scan"],
            ["JS / TS cross-file flows", "Not implemented",
             "Per-file function propagation only"],
            ["Method receivers (Python)", "<b>Implemented, tested</b>",
             "Constructor-based cases and the bound-method argument shift"],
            ["Sink catalogue", "<b>41 rules, 12 CWEs</b>",
             "Handwritten. Not all OWASP classes, not all framework sinks"],
            ["React HTML sink", "<b>Implemented, tested</b>",
             "<font face='Courier'>props.body</font> works; destructured "
             "parameters are a known miss"],
            ["Literal credential detection", "Implemented in the API wrapper",
             "CLI omits it; output redaction is incomplete"],
            ["Paste and single-file upload", "<b>Implemented, tested</b>",
             "Both go through the JSON endpoint and both store history"],
            ["Multipart file / project / batch", "Implemented, reduced coverage",
             "Per-file, no durable history. Avoid clean-result claims"],
            ["GitHub public repo scan", "Code path exists, not live-tested here",
             "A real shallow git clone, with network and coverage caveats"],
            ["Private repo clone via token", "<b>Not established</b>",
             "The token field exists but the clone command is unauthenticated"],
            ["Dependency lookup (OSV)", "Implemented, unit-tested",
             "Exact pinned versions only; ranges are skipped, not guessed"],
            ["Deterministic remediation", "<b>Implemented, checked</b>",
             "rewrite / guarded / advisory &mdash; proposals only"],
            ["Fix application", "<b>Not implemented</b>",
             "HTTP 501 by design; no applied-fix history"],
            ["Test generation", "<b>Implemented, tested</b>",
             "Rescan regression test; runtime scaffolds skipped"],
            ["Attack contracts", "Implemented, legacy generator",
             "Deterministic templates. Not observed exploits, not the real path"],
            ["SQLite history and stats", "<b>Implemented, tested</b>",
             "Capped retention; totals describe retained scans"],
            ["Grouped findings view", "Implemented, tested",
             "Historical dedup. No open/resolved reconciliation"],
            ["CLI severity gate", "<b>Implemented, tested</b>",
             "Baseline, provenance and unconfirmed status affect eligibility"],
            ["Parse-error gating", "Reported, gate incomplete",
             "An invalid-only scan can exit 0. Inspect the error fields"],
            ["Reports (5 formats)", "<b>Implemented, tested</b>",
             "table, JSON, SARIF, JUnit, GitLab"],
            ["Baselines and audit", "<b>Implemented, tested</b>",
             "Position-free identity, with multiplicity reported"],
            ["Diff-scoped scan", "<b>Implemented, tested</b>",
             "Includes working-tree files; limited context"],
            ["Model triage / discovery / repair",
             "Implemented, controlled-transport tests",
             "CLI only. <b>Zero live calls</b> in this kit"],
            ["Model gate protection", "<b>Implemented, tested</b>",
             "Proposals never gate; opt-in triage suppression is the exception"],
            ["Trained ML detector", "<b>Removed from the live path</b>",
             "Old dependencies, flags and branding remain in the repo"],
            ["Continuous learning", "Not connected",
             "Do not claim feedback retrains anything"],
            ["Postgres / Redis / broker", "Not used",
             "Historical configuration only"],
            ["GitLab / Jenkins live calls", "Placeholders",
             "Template and report generation only"],
            ["Containers and hosted deploy", "Unverified scaffolding, with defects",
             "The backend Dockerfile references a missing "
             "<font face='Courier'>config/</font>. Demo locally"],
            ["Auth / JWT / RBAC", "<b>Not implemented</b>",
             "Env names exist; the local API has no auth layer"],
            ["Research PDFs, patent bundle", "Artifacts exist",
             "Drafts. Not acceptance, not a filing, not a grant"],
        ], [1.75 * inch, 1.45 * inch, W - 3.2 * inch]),
        PageBreak(),
    ]


def ch14():
    return [
        H1("14. Limitations, in your own words before anyone else's"),
        P("A reviewer trusts someone who names their own boundaries. Learn these "
          "well enough to say them conversationally.", "lead"),
        H2("What the analysis can miss"),
        bullets([
            "<b>Catalogue coverage.</b> A framework or ORM method that is not in "
            "the catalogue is not a sink, no matter how deeply the engine can "
            "resolve a call. This is the ceiling on the whole system.",
            "<b>Bounded propagation.</b> Local rounds, global rounds, loop "
            "approximation and a cap of 8 parameter sinks per Python function "
            "mean unusually long or unusual flows can be missed.",
            "<b>Field-insensitive containers.</b> Taint on one element "
            "contaminates the modelled container, which can over-report "
            "unrelated elements.",
            "<b>Guards are not interpreted.</b> Your application's allowlist "
            "check may genuinely make a flow unreachable, and the report will "
            "still show it.",
            "<b>Dynamic behaviour.</b> Reflection, monkey-patching, dynamic "
            "imports and complex receiver types are not modelled "
            "comprehensively.",
            "<b>JS-specific gaps</b>, each documented in a test: destructured "
            "parameters, NoSQL query shapes, options objects built away from the "
            "call, and version-sensitive <font face='Courier'>js-yaml</font> "
            "behaviour.",
            "<b>Large files.</b> Files over 1,500,000 bytes are skipped with an "
            "error, and upload endpoint limits are not uniform with the JSON "
            "endpoint's limit.",
        ]),
        H2("What a passing result does and does not mean"),
        P("It means no finding the analyser models met the active gate, under "
          "the current catalogue, the current scope and the current policy. It "
          "does not mean the code is secure. Static analysis is a bounded "
          "practical approximation, not a proof system, and this one is explicit "
          "about that in every output format."),
        H2("Eight traps in the demo itself"),
        bullets([
            "Do not launch via Docker Compose first: the backend Dockerfile "
            "references a missing <font face='Courier'>config/</font> folder and "
            "the frontend container binds a dev server to 127.0.0.1.",
            "Do not rely on <font face='Courier'>pip install -e .</font> for a "
            "portable CLI. Package discovery does not match the "
            "<font face='Courier'>src.*</font> imports, and the tree-sitter "
            "dependencies are missing from the root files. Run from the "
            "checked-out source with "
            "<font face='Courier'>demo/requirements-demo.txt</font>.",
            "Do not use a full project upload to prove cross-file detection. "
            "Show the CLI directory scan instead.",
            "Do not call dashboard rows \"currently unresolved vulnerabilities\" "
            "without saying they are historical.",
            "Do not describe secret redaction as complete, and never test it with "
            "a real credential.",
            "Do not scan the whole repository and expect a clean gate &mdash; the "
            "demo kit deliberately adds vulnerable fixtures. Scan one fixture, or "
            "one cross-file directory, at a time.",
            "Do not count the rehearsal's ~61 scenario checks as unit tests. The "
            "product suite is a separate 478 tests.",
            "Do not quote old headline study numbers as current measurements. "
            "Their source revision and case population differ from today's code.",
        ]),
        callout("A closing line that always lands",
                "\"The demonstrated capabilities are deterministic detection with "
                "explainable evidence, selected remediation proposals, regression "
                "rescanning and CI reporting. The prototype has known coverage "
                "and interface gaps. The optional model layer and the fingerprint "
                "study are separate extensions with their own evaluation "
                "limits.\"", "good"),
        PageBreak(),
    ]


# ============================================================== ch 15-18 ====

def ch15():
    return [
        H1("15. Setting up the demo"),
        P("Everything below runs on this machine, offline, with no API key and "
          "no model. Do it in this order.", "lead"),
        H2("Step 1 &mdash; Rehearse before anyone is watching"),
        P("From <font face='Courier'>C:\\Users\\rachi\\DevSecOps</font>:"),
        code(".\\demo\\scripts\\run-demo.ps1"),
        P("This runs every demo scenario end to end and writes evidence files. "
          "It should finish with all checks passing. The first run includes "
          "three isolated git setup checks and reports 61; later runs reuse that "
          "repo and report 60. An intentionally failing scan counts as a "
          "<i>passing</i> rehearsal check when its exit code is the expected "
          "one &mdash; that is correct, not a bug."),
        P("It uses its own database under "
          "<font face='Courier'>demo/workspace/</font>, so it does not touch your "
          "real history and does not seed the dashboard."),
        H2("Step 2 &mdash; Two terminals for the servers"),
        code(
            "# terminal 1 - the API\n"
            ".\\demo\\scripts\\start-api.ps1\n"
            "\n"
            "# terminal 2 - the dashboard\n"
            ".\\demo\\scripts\\start-web.ps1"
        ),
        P("Keep a <b>third</b> terminal at the project root for CLI commands. "
          "The API launcher uses "
          "<font face='Courier'>demo/runtime/demo-history.db</font>, leaving your "
          "normal <font face='Courier'>data/scan_history.db</font> alone. Ctrl+C "
          "in each terminal stops it."),
        H2("Step 3 &mdash; Open four tabs and check health"),
        table([
            ["Tab", "URL", "What it is for"],
            ["Scan", "<font face='Courier'>http://127.0.0.1:3000/scan</font>",
             "Where demos 1 and 2 happen"],
            ["Dashboard", "<font face='Courier'>http://127.0.0.1:3000/dashboard</font>",
             "Real persisted history and charts"],
            ["Findings", "<font face='Courier'>http://127.0.0.1:3000/findings</font>",
             "Grouped historical findings"],
            ["API docs", "<font face='Courier'>http://127.0.0.1:8000/docs</font>",
             "Swagger, for the advanced endpoints"],
        ], [0.8 * inch, 2.4 * inch, W - 3.2 * inch]),
        gap(10),
        code("Invoke-RestMethod http://127.0.0.1:8000/health"),
        P("Expect <font face='Courier'>status=healthy</font>, "
          "<font face='Courier'>engine=taint-ast</font> and "
          "<font face='Courier'>ml_enabled=false</font>. That last field is worth "
          "pointing at: it is the tool telling you itself that no model is in the "
          "detection path. Note that the health endpoint's language list does "
          "<i>not</i> prove the JS grammars are installed &mdash; the rehearsal's "
          "JS and TSX scans are what prove that."),
        H2("Step 4 &mdash; Last-mile checks"),
        bullets([
            "If this browser has an old API URL saved, set "
            "<font face='Courier'>http://127.0.0.1:8000</font> on the "
            "<font face='Courier'>/settings</font> page.",
            "Increase your terminal and editor font size now, not during the demo.",
            "Open the fixture files in your editor so you can show the code, not "
            "just the finding.",
            "If you want a clean-looking history without deleting anything, start "
            "the API with "
            "<font face='Courier'>$env:SECURECODE_HISTORY_DB</font> pointing at a "
            "new file under <font face='Courier'>demo/runtime/</font>. Never clear "
            "your real history to prepare a demo.",
        ]),
        H2("On a fresh machine"),
        code(
            "python -m venv .venv\n"
            ".\\.venv\\Scripts\\python.exe -m pip install -r demo/requirements-demo.txt\n"
            "Push-Location src\\web ; npm.cmd ci ; Pop-Location\n"
            ".\\demo\\scripts\\run-demo.ps1"
        ),
        P("Use <font face='Courier'>demo/requirements-demo.txt</font> rather than "
          "the root dependency files: the root files currently omit the "
          "tree-sitter packages that JS and TS analysis need, and include "
          "obsolete heavyweight dependencies. Verified with Python 3.13.1 and "
          "Node 22.13.1. Installing needs the network; the demo afterwards does "
          "not."),
        PageBreak(),
    ]


def ch16():
    return [
        H1("16. The five demonstrations"),
        P("Each one below gives you the commands, the real expected output, and "
          "the sentence to say. The outputs here were captured from this working "
          "tree &mdash; if yours differ, something is wrong with the setup rather "
          "than with the guide.", "lead"),
        H2("The 15-minute running order"),
        table([
            ["Time", "Show", "The point you are making"],
            ["0:00&ndash;1:00", "The problem, then Figure 3",
             "This scanner follows values to dangerous uses"],
            ["1:00&ndash;4:00", "Demo 1: SQL before, fix, after, in the browser",
             "Source, propagation, dangerous argument, proposed diff, rescan"],
            ["4:00&ndash;5:30", "Demo 2: JavaScript or React XSS",
             "Different syntax, identical security model"],
            ["5:30&ndash;8:00", "Demo 3: the three-file CLI scan",
             "Function summaries cross module boundaries"],
            ["8:00&ndash;10:00", "Demo 4: the gate and a baseline",
             "Finding, policy and identity are three different things"],
            ["10:00&ndash;12:00", "Demo 5: Swagger, tests, contracts",
             "Regression checks and verification contracts have limits"],
            ["12:00&ndash;13:00", "Dashboard and findings",
             "Real persisted history &mdash; with the aggregation caveat"],
            ["13:00&ndash;15:00", "Figure 6, then limits",
             "Separate what is measured from what is optional"],
        ], [0.95 * inch, 2.1 * inch, W - 3.05 * inch]),
        gap(6),
        callout("The five-minute cut",
                "45 seconds of architecture, 2 minutes on Demo 1, 1 minute on "
                "Demo 4's exit codes and the SARIF file, 75 seconds on limits and "
                "the optional model layer. Keep cross-file, the research and the "
                "supporting examples in your pocket for questions.", "info"),

        H1("Demo 1 &mdash; SQL injection, fixed and rescanned"),
        H3("Do this"),
        bullets([
            "Open <font face='Courier'>/scan</font>, choose <b>Paste code</b> and "
            "<b>Python</b>.",
            "Set the filename to <font face='Courier'>sql_case.py</font> and paste "
            "<font face='Courier'>demo/fixtures/python/sql_vulnerable.py</font>.",
            "Click scan. Expand the finding row.",
            "Replace the source with "
            "<font face='Courier'>sql_fixed.py</font>, <b>keeping the same "
            "filename</b>, and scan again.",
        ], numbered=True),
        H3("Expect exactly this"),
        table([
            ["Field", "Vulnerable", "Fixed"],
            ["Findings", "<b>1 critical</b>", "<b>0</b>"],
            ["Rule / CWE", "<font face='Courier'>py-sqli</font> / CWE-89", "&mdash;"],
            ["Source", "<font face='Courier'>input()</font> on line <b>6</b>", "&mdash;"],
            ["Sink", "<font face='Courier'>cursor.execute</font> on line <b>8</b>", "&mdash;"],
            ["Dangerous argument", "<b>0</b>", "taint is in argument 1"],
            ["Parse status", "success", "success"],
        ], [1.5 * inch, 2.1 * inch, W - 3.6 * inch]),
        gap(8),
        H3("Say this"),
        P("\"The request value is allowed to reach the database as data. The "
          "vulnerability is letting it change the SQL structure. The analyser "
          "tracks which argument receives it.\" Then, after the second scan: \"I "
          "reviewed the suggested change, edited the code myself, and rescanned. "
          "The UI's fix is a proposal &mdash; it has not written anything to a "
          "repository.\""),
        callout("Two things that will trip you if you improvise",
                "The inline SQL shape was chosen <i>because the rewriter supports "
                "it</i>. Move the query construction into a separate variable and "
                "you may get advisory guidance instead of a concrete diff &mdash; "
                "that is a supported limitation, not a cue to invent a patch on "
                "stage. And do not use the dashboard count to prove closure; it "
                "keeps historical rows. Your evidence is the clean scan response "
                "in <font face='Courier'>/scan</font>.", "warn"),

        H1("Demo 2 &mdash; The same model, two XSS shapes"),
        H3("JavaScript"),
        P("Filename <font face='Courier'>preview.js</font>, language JavaScript, "
          "paste <font face='Courier'>fixtures/javascript/xss_vulnerable.js</font>. "
          "Expect <b>one high finding</b>, CWE-79, "
          "<font face='Courier'>js-xss-dom</font>, on line <b>4</b>. Then paste "
          "<font face='Courier'>xss_fixed.js</font> and expect zero, because "
          "<font face='Courier'>textContent</font> treats the value as text rather "
          "than as markup."),
        H3("React"),
        P("Filename <font face='Courier'>Preview.tsx</font>, language TSX/React, "
          "paste <font face='Courier'>fixtures/react/xss_vulnerable.tsx</font>. "
          "Expect <b>one high</b> "
          "<font face='Courier'>js-xss-react</font> finding on line <b>3</b>. The "
          "fixed version renders ordinary JSX text, which React escapes, and "
          "reports zero."),
        code(
            "// vulnerable                                   // fixed\n"
            "<section dangerouslySetInnerHTML={{             <section>{props.body}</section>\n"
            "  __html: props.body }} />"
        ),
        callout("Use props.body. Do not destructure.",
                "The fixture deliberately writes "
                "<font face='Courier'>props.body</font> rather than "
                "<font face='Courier'>function Preview({body})</font>, because "
                "<b>destructured parameter tracking is a known miss</b>. If you "
                "\"tidy\" the fixture live, the finding disappears and it looks "
                "like a failure. Leave it alone &mdash; and if someone asks, the "
                "miss is documented in the tests.", "stop"),
        P("Say: \"Different language, different syntax, same security question. "
          "Something interprets this value as HTML instead of displaying it as "
          "text.\""),

        H1("Demo 3 &mdash; Across three files"),
        P("Show the three fixture files in your editor first and narrate the path: "
          "input, service, repository, SQL. Then run the CLI."),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan demo/fixtures/cross_file/vulnerable\n"
            "$LASTEXITCODE"
        ),
        P("Real output from this machine:"),
        code(
            "securecode: scanning 3 file(s)\n"
            "[CRIT] SQL injection  [CWE-89 py-sqli]  (crosses 2 files)\n"
            "       repository.py:6 in fetch_user\n"
            "         routes.py:6      source    input       -- Process stdin\n"
            "         routes.py:6      assign    user_id     -- assignment\n"
            "         routes.py:7      arg_pass  service.find_user  -- passed as argument 0\n"
            "         repository.py:6  sink      cursor.execute     -- argument 0\n"
            "       sink: argument 0 of cursor.execute   confidence 0.90\n"
            "\n"
            "scanned     3 files, 18 lines in 0.01s\n"
            "findings    1  (1 critical)\n"
            "cross-file  1 finding(s) whose source and sink are in different files\n"
            "gate        1 finding(s) at or above high -- failing\n"
            "\n"
            "1", small=True),
        P("Now switch off whole-program analysis and run the <i>same files</i>:"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan "
            "demo/fixtures/cross_file/vulnerable --no-whole-program\n"
            "$LASTEXITCODE"
        ),
        code(
            "[CRIT] SQL injection  [CWE-89 py-sqli]  (unconfirmed source; not gating)\n"
            "       repository.py:6 in fetch_user\n"
            "         line 4  source  user_id  -- function parameter, caller not in this file\n"
            "         line 6  concat  add      -- binary operation\n"
            "         line 6  sink    cursor.execute  -- argument 0\n"
            "       sink: argument 0 of cursor.execute   confidence 0.60\n"
            "\n"
            "unconfirmed 1 sourced at a parameter whose caller is not in the file (not gating)\n"
            "gate        nothing at or above high -- passing\n"
            "\n"
            "0", small=True),
        P("Say: \"Per-file analysis can see a suspicious callee but cannot confirm "
          "the input caller. Whole-program summaries connect them. Notice it did "
          "not go silent &mdash; it lost the <i>confirmed</i> flow, dropped to "
          "confidence 0.60, and stepped out of the gate.\""),
        P("Finish by scanning the fixed directory, which exits 0:"),
        code(".\\.venv\\Scripts\\python.exe -m src.cli.main scan demo/fixtures/cross_file/fixed"),

        H1("Demo 4 &mdash; The gate, the reports, the baseline"),
        H3("The two exit codes"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan "
            "demo/fixtures/python/sql_vulnerable.py --fail-on high\n"
            "$LASTEXITCODE    # 1\n"
            "\n"
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan "
            "demo/fixtures/python/sql_fixed.py --fail-on high\n"
            "$LASTEXITCODE    # 0"
        ),
        P("The vulnerable single-file output, verbatim from this machine &mdash; "
          "note confidence <b>1.00</b> here versus 0.90 across files:"),
        code(
            "[CRIT] SQL injection  [CWE-89 py-sqli]\n"
            "       sql_vulnerable.py:8 in lookup_user\n"
            "         line 6  source  input           -- Process stdin\n"
            "         line 6  assign  user_id         -- assignment\n"
            "         line 8  concat  add             -- binary operation\n"
            "         line 8  sink    cursor.execute  -- argument 0 of cursor.execute\n"
            "       sink: argument 0 of cursor.execute   confidence 1.00\n"
            "       fix: Untrusted input must remain query data and must not alter SQL structure.\n"
            "\n"
            "findings    1  (1 critical)\n"
            "gate        1 finding(s) at or above high -- failing", small=True),
        H3("The machine-readable artifact"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan `\n"
            "    demo/fixtures/python/sql_vulnerable.py `\n"
            "    --format sarif -o demo/evidence/live.sarif\n"
            "$LASTEXITCODE    # still 1 - writing a report does not switch off the gate"
        ),
        P("Open <font face='Courier'>demo/evidence/sql-report.sarif</font> and "
          "point at three things: "
          "<font face='Courier'>ruleId</font>, the source and sink inside "
          "<font face='Courier'>codeFlows</font>, and "
          "<font face='Courier'>partialFingerprints</font>. Say that SARIF makes "
          "this evidence consumable by CI and code-scanning tools &mdash; and that "
          "generating it locally is not proof a live GitHub upload ran."),
        H3("The baseline"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan `\n"
            "    demo/fixtures/python/sql_vulnerable.py `\n"
            "    --write-baseline demo/evidence/live-baseline.json\n"
            "$LASTEXITCODE    # 0 - creating a baseline accepts the backlog\n"
            "\n"
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan `\n"
            "    demo/fixtures/python/sql_vulnerable.py `\n"
            "    --baseline demo/evidence/live-baseline.json --baseline-audit\n"
            "$LASTEXITCODE    # 0 - still printed, now marked as baselined"
        ),
        P("Say: \"A baseline is an acknowledgment of existing findings. It changes "
          "policy, not source code. It must not be described as a security fix.\""),
        H3("Then prove the identity is position-free"),
        P("After the rehearsal has run, it leaves a renamed and line-shifted copy "
          "of the same file. The old baseline still matches it:"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan `\n"
            "    demo/workspace/renamed_sql.py `\n"
            "    --baseline demo/evidence/baseline.json --baseline-audit"
        ),
        P("And for diff scope, use the isolated git repository the rehearsal "
          "created &mdash; never this project's own history, live:"),
        code(
            ".\\.venv\\Scripts\\python.exe -m src.cli.main scan "
            "demo/workspace/diff-repo --diff-base HEAD\n"
            "# one changed vulnerable file, exit 1"
        ),

        H1("Demo 5 &mdash; Tests, contracts and the honest limits"),
        H3("The easy live walkthrough"),
        code(".\\demo\\scripts\\api-demo.ps1"),
        P("It posts source to the running API, prints the real metadata and a "
          "suggested diff, generates tests and prints stats. It also adds scans to "
          "the demo API's history, which is how you seed the dashboard for the "
          "next segment."),
        H3("The fail-then-pass proof"),
        P("This is the strongest single piece of evidence in the whole demo. Open "
          "<font face='Courier'>demo/evidence/terminal-transcript.txt</font> at "
          "<b>generated closure test</b>. The rehearsal generated a test, ran it "
          "against a vulnerable <i>workspace copy</i> (exit 1), replaced that copy "
          "with the fixed source, and reran the same test (exit 0). The "
          "checked-in fixtures were never edited. You can rerun the final "
          "passing test live:"),
        code(
            ".\\.venv\\Scripts\\python.exe -m pytest demo/workspace/test_generated_closure.py -q"
        ),
        H3("In Swagger"),
        bullets([
            "<font face='Courier'>POST /api/v1/tests/generate</font> &mdash; paste "
            "<font face='Courier'>findings</font> from a scan, with "
            "<font face='Courier'>language=python</font> and a "
            "<font face='Courier'>file_path</font>. You get a closure test plus "
            "explicitly skipped runtime scaffolds. There is no browser button for "
            "this endpoint.",
            "<font face='Courier'>POST /api/v1/attack-fingerprints</font> &mdash; "
            "use the <font face='Courier'>request</font> object from "
            "<font face='Courier'>evidence/api-patch-fingerprints.json</font>. Show "
            "the patch signature, the malicious and benign inputs, the invariant "
            "and the verification steps &mdash; then say they are <b>generated "
            "expectations, not recorded exploit outcomes</b>, and that the API "
            "never executes them.",
            "When pasting from a saved evidence file, paste the "
            "<font face='Courier'>request</font> object only. The files wrap a "
            "request <i>and</i> a response.",
        ]),
        H3("The identity comparison"),
        P("Open <font face='Courier'>evidence/identity-comparison.json</font>. It "
          "shows the real finding with distinct source and sink lines next to the "
          "legacy contract that records the sink line as its source. Explaining "
          "that discrepancy yourself, and pointing at the study it motivated, is "
          "the single most credible thing you can do in the demo."),
        H3("Supporting demos, for questions"),
        table([
            ["Scan this", "Expect", "The point"],
            ["<font face='Courier'>python/command_vulnerable.py</font>",
             "1 critical CWE-78, crossing a function call",
             "The same engine, a shell sink instead of SQL. The fix uses direct "
             "filesystem calls rather than a shell."],
            ["<font face='Courier'>python/sql_sanitized.py</font>",
             "0 findings, <font face='Courier'>suppressed=1</font> in the JSON",
             "Sanitised is a different claim from clean"],
            ["<font face='Courier'>python/unresolved.py</font> (CLI)",
             "exit 0; exit 1 with <font face='Courier'>--include-unresolved</font>",
             "Gating is a policy choice"],
            ["<font face='Courier'>python/secret_literal.py</font> (API)",
             "CWE-798; the fixed env-lookup version is clean",
             "The CLI misses literal secrets today. The value is fabricated &mdash; "
             "keep it that way"],
            ["<font face='Courier'>python/parse_error.py.txt</font> as "
             "<font face='Courier'>broken.py</font>",
             "\"not analysed\", <b>not</b> \"clean\"",
             "<font face='Courier'>evidence/cli-parse-error.json</font> shows the "
             "CLI's error list despite exit 0"],
            ["<font face='Courier'>evidence/oracle-verdicts.json</font>",
             "A fixed replacement accepted, an unchanged one rejected",
             "This proves the local verification logic, not a model's skill"],
        ], [1.75 * inch, 1.75 * inch, W - 3.5 * inch]),
        gap(8),
        callout("If you choose to show a live model call",
                "You do not need to, and this kit never did. If you do: "
                "<font face='Courier'>pip install anthropic</font>, pick a model "
                "id you have <i>confirmed</i> exists (the configured default "
                "string is not evidence the provider supports it), set a tiny "
                "budget, use a cache directory, and scan one file. Remember this "
                "sends source to an external provider and may cost money. Treat "
                "the output as separate evidence collected live, never as part of "
                "your prepared claims.", "opt"),
        PageBreak(),
    ]


def ch17():
    return [
        H1("17. The two screens, and exactly what to point at"),
        fig(F.screens(),
            "Figure 8. The browser explains one vulnerability. The terminal stops "
            "a merge. Showing both is how the architecture explains itself."),
        H2("On the scan page"),
        bullets([
            "<b>The four flow steps.</b> Not the line number &mdash; the path. "
            "Source, assign, concat, sink. Say the words as you point.",
            "<b>The argument index.</b> \"Argument zero\" is the single most "
            "important phrase in the demo.",
            "<b>The suggested diff</b>, and the fact that you are about to apply "
            "it by hand.",
            "<b>Parse status.</b> Worth one sentence, because it is what makes "
            "\"zero findings\" meaningful.",
        ]),
        H2("In the terminal"),
        bullets([
            "<b>The exit code.</b> Run <font face='Courier'>$LASTEXITCODE</font> "
            "every single time. That one number is the difference between a "
            "report and a gate.",
            "<b>The summary counters.</b> <font face='Courier'>scanned</font>, "
            "<font face='Courier'>findings</font>, "
            "<font face='Courier'>cross-file</font>, "
            "<font face='Courier'>unconfirmed</font>, "
            "<font face='Courier'>gate</font>. They are the coverage story in "
            "five lines.",
            "<b>Confidence.</b> 1.00 in one file, 0.90 across files, 0.60 "
            "unconfirmed. Showing all three in one sitting is very convincing.",
        ]),
        H2("On the dashboard"),
        P("Show it, and immediately say what it is: real persisted history from "
          "real scans, aggregated and deduplicated. Then say what it is not: an "
          "issue tracker. A clean rescan does not retire an old row. Getting "
          "ahead of that is much better than being asked why the number did not "
          "drop."),
        PageBreak(),
    ]


def ch18():
    return [
        H1("18. When something breaks on stage"),
        table([
            ["Symptom", "Do this"],
            ["Cannot reach the API",
             "Check the API terminal and <font face='Courier'>/health</font>, then "
             "save the correct URL on <font face='Courier'>/settings</font>"],
            ["Port 8000 is in use",
             "<font face='Courier'>start-api.ps1 -Port 8001</font>, save 8001 in "
             "Settings, and pass "
             "<font face='Courier'>-ApiUrl http://127.0.0.1:8001</font> to "
             "<font face='Courier'>api-demo.ps1</font>"],
            ["Port 3000 is in use",
             "<font face='Courier'>start-web.ps1 -Port 3001</font>, and add that "
             "origin to <font face='Courier'>CORS_ALLOWED_ORIGINS</font> "
             "<i>before</i> starting the API"],
            ["A JS scan says the parser is unavailable",
             "Install <font face='Courier'>demo/requirements-demo.txt</font>. Do "
             "<b>not</b> read zero findings as success"],
            ["The findings count stays high after the fix",
             "Explain historical aggregation and show the individual clean scan "
             "response"],
            ["No concrete rewrite is offered",
             "Explain <font face='Courier'>advisory</font> and "
             "<font face='Courier'>guarded</font>, and use the verified inline SQL "
             "fixture for the rewrite segment"],
            ["Exit 1 from a scan",
             "That is expected for a vulnerable fixture. Show "
             "<font face='Courier'>$LASTEXITCODE</font> and explain gating"],
            ["Exit 0 but there were parse errors",
             "Show the report's coverage fields and state the known CLI limitation"],
            ["The network or the model fails",
             "Continue on the local engine, the CLI, the saved API responses and "
             "the reports. Nothing core needs either"],
            ["PowerShell blocks a script",
             "Run the equivalent Python and npm commands from the runbook. No "
             "global execution-policy change is needed"],
        ], [1.9 * inch, W - 1.9 * inch]),
        gap(12),
        callout("The total-failure fallback",
                "If the UI is gone, run the CLI and talk through Figure 3. If "
                "everything is gone, use the saved JSON, the SARIF file, the "
                "oracle verdicts and "
                "<font face='Courier'>evidence/terminal-transcript.txt</font> "
                "&mdash; and label them out loud as <b>recorded rehearsal "
                "output</b>. Never present a saved result as a fresh live scan. "
                "Being caught doing that costs you more than any broken demo.",
                "stop"),
        H2("Fallback files worth having open"),
        code(
            "demo/evidence/terminal-transcript.txt     real CLI output, with exit codes\n"
            "demo/evidence/sql-report.sarif            the CI artifact\n"
            "demo/evidence/api-sql-vulnerable.json     a real request and response\n"
            "demo/evidence/api-remediation.json        a real suggested diff\n"
            "demo/evidence/cross-file.json             the confirmed three-file flow\n"
            "demo/evidence/per-file.json               the same files, unconfirmed\n"
            "demo/evidence/oracle-verdicts.json        accepted vs rejected patches\n"
            "demo/evidence/identity-comparison.json    real flow vs templated contract\n"
            "demo/evidence/rule-catalog.json           all 29 rules\n"
            "demo/evidence/verification.json           what the rehearsal checked"
        ),
        PageBreak(),
    ]


# ============================================================== ch 19-21 ====

def ch19():
    return [
        H1("19. The questions you will be asked"),
        P("Rehearse these out loud. Reading them silently is not the same thing.",
          "lead"),
        H2("\"Where is the AI? Isn't it trained on that CVE dataset?\""),
        P("\"The current detector is deterministic AST and tree-sitter analysis. "
          "The optional CLI layer calls a model for triage, gap discovery and "
          "patch proposals, and it can never fail a build. The data pipeline is "
          "auxiliary acquisition and preprocessing tooling &mdash; it is not "
          "training a classifier used by any scan. The older AI branding and "
          "configuration should not be read as the current detection "
          "mechanism.\""),
        H2("\"Why not just search for dangerous function names?\""),
        P("\"Because a dangerous function often receives a constant or a safely "
          "bound value. My SQL demo keeps "
          "<font face='Courier'>execute</font> in both versions; only the use of "
          "untrusted data changes.\" Do not add that other scanners cannot do "
          "taint analysis &mdash; many can. Explain your implementation and its "
          "limits without unsupported competitor comparisons."),
        H2("\"Is the analysis sound or complete?\""),
        P("\"No. It is a bounded practical approximation, not a proof system. The "
          "catalogue, the import and receiver resolution and the supported syntax "
          "decide what can be found. Loops and interprocedural propagation are "
          "bounded; guards and dynamic behaviour are not fully modelled. I "
          "demonstrate tested capabilities and report coverage rather than claim "
          "nothing can be missed.\""),
        H2("\"What does exit code zero prove?\""),
        P("\"Only that no selected finding met the active gate. Baselines, "
          "unconfirmed-source policy, the mode and the threshold all affect that "
          "gate. A parse-only failure can currently also return zero while "
          "recording errors, so coverage and error fields have to be checked "
          "before reading a pass as a complete analysis.\""),
        H2("\"How do you know a fix actually works?\""),
        P("\"I rescan the changed source and show the targeted modelled flow is "
          "gone, and a generated regression test fails before the edit and passes "
          "after it. For model proposals the oracle also checks parsing, new and "
          "lost findings, and deletion heuristics. None of that proves runtime "
          "equivalence or covers every vulnerability, so application tests and "
          "human review still matter.\""),
        H2("\"Why doesn't an unconfirmed finding fail the build?\""),
        P("\"The analyser sees a parameter reach a sink but has not connected a "
          "confirmed input caller. It reports that evidence at reduced "
          "confidence. The default gate excludes it rather than treating unknown "
          "reachability as confirmed, and "
          "<font face='Courier'>--include-unresolved</font> opts into stricter "
          "gating.\""),
        H2("\"What does the confidence number mean?\""),
        P("\"It comes from the analysis rules and the source assumptions. It is "
          "not a calibrated probability from a learned classifier and not an "
          "empirical precision estimate. Severity is a separate policy value "
          "attached to the rule.\""),
        H2("\"Can a baseline hide a real problem?\""),
        P("\"Yes, explicitly. It acknowledges existing backlog and removes "
          "covered findings from the gate without fixing them. They stay visible "
          "in reports, one key can cover several equivalent flows, and the audit "
          "reports that multiplicity and stale entries. Baseline review is part "
          "of policy management.\""),
        H2("\"Can it scan Java, Go, Rust or Solidity?\""),
        P("\"The analyser supports Python, JavaScript, TypeScript and TSX. Some "
          "upload and collection code recognises more extensions, but no "
          "corresponding taint adapter exists &mdash; collecting a file is not "
          "analysing it.\""),
        H2("\"Is it production-ready? Does it authenticate?\""),
        P("\"It is an alpha, local research prototype. There is no implemented "
          "authentication or authorization layer; CORS is a browser access "
          "policy, not authentication. SQLite history, synchronous scan work, "
          "parser coverage and the deployment templates all need work before "
          "hosted multi-user use.\""),
        H2("\"What performance or accuracy numbers can you claim?\""),
        P("\"478 backend tests pass, the frontend builds, and the demo rehearsal "
          "checks pass. Timing in a response is that run's measurement. These are "
          "<i>not</i> precision and recall, not runtime exploit coverage, not an "
          "MTTR improvement and not a model-quality measurement. Claiming those "
          "would need a labelled, versioned evaluation protocol.\""),
        H2("\"What is the research contribution?\""),
        P("\"A reproducible study of how vulnerability identifiers churn under "
          "edits that fix nothing, with correspondence checks, separate lost, "
          "skipped and error outcomes, field ablations and patch provenance. It "
          "shows identity change can mislead issue tracking. I do not claim a "
          "hash or a model call is itself novel.\""),
        H2("\"What would you do next?\""),
        P("\"First make failure and coverage semantics, plus identity and secret "
          "serialisation, consistent across the CLI, API and UI. Then strengthen "
          "framework sink coverage, JS module resolution and source modelling. "
          "For hosted use, add authentication, job isolation and durable storage, "
          "and fix the packaging and deployment files. Evaluate a live model "
          "separately, with measured outcomes.\""),
        PageBreak(),
    ]


def ch20():
    return [
        H1("20. The research side"),
        P("This repository holds two things: a security product and a research "
          "pipeline. A normal scan never runs the study, and the study is not a "
          "feature of the product.", "lead"),
        H2("The question"),
        P("If an issue tracker keys a vulnerability on a fingerprint, a cosmetic "
          "edit can make the old ID vanish and a new one appear. That can look "
          "like closure even though the vulnerable flow is still there. The study "
          "measures how much identifiers churn under edits that fix nothing, "
          "which fields cause the churn, and how real upstream edits affect "
          "findings that are still reported."),
        P("There is a neat asymmetry worth stating: a fingerprint changing after "
          "a fix is not sufficient evidence of closure &mdash; and when a finding "
          "genuinely disappears there may be no post-fix ID left to compare at "
          "all."),
        fig(F.research_pipeline(),
            "Figure 9. The study pipeline, end to end, and the boundary of what "
            "it currently establishes."),
        H2("How it is built"),
        P("Eight transformations: a blank line above the sink, a comment banner, "
          "a formatter run, renaming an unrelated local, moving a function within "
          "a file, moving it to a new file, renaming the file, and extracting an "
          "adjacent block. Some are language-restricted and unsupported cases "
          "must be skipped explicitly rather than silently."),
        P("Correspondence between a finding before and after a transformation "
          "uses the engine's <font face='Courier'>stable_key</font> &mdash; "
          "deliberately a <i>different</i> identity from the schemes being "
          "evaluated, so the measurement instrument is not one of the things "
          "being measured. Outcome cells separate stable, churned, lost, skipped, "
          "error and ambiguous, with fix outcomes kept apart. Churn is reported "
          "as churned over evaluable, with the denominator and the excluded "
          "outcomes printed beside it, and when there are no evaluable cells the "
          "rate is null rather than zero."),
        callout("The rule that keeps the study honest",
                "<b>A finding that is lost under an edit that fixes nothing is a "
                "detector or correspondence failure, not fingerprint churn.</b> "
                "Counting it as churn would flatter the result. Keeping those "
                "cells separate is the methodological core of the study, and it "
                "is the thing to say if someone asks what makes it rigorous.",
                "info"),
        H2("Safe commands"),
        code(
            ".\\.venv\\Scripts\\python.exe -m fpstudy.selftest\n"
            "\n"
            "# optional, small, and kept away from the stored corpus output\n"
            ".\\.venv\\Scripts\\python.exe -m fpstudy.run --roots sample_repos "
            "--limit 1 --out demo/workspace/study"
        ),
        P("The selftest passed for this kit. It demonstrates, on one synthetic "
          "fixture, that the legacy generator can record the same source and sink "
          "line while the analyser resolves two distinct lines, and that an edit "
          "fixing nothing can churn its ID. One fixture &mdash; not a fresh "
          "39-repository result and not an accuracy benchmark. Formatter "
          "availability (Black, Prettier) affects the formatting cells."),
        H2("What the stored artifacts do and do not establish"),
        P("<font face='Courier'>fpstudy/out/summary.json</font> records generation "
          "on 9 October 2026 against an earlier revision, with 39 acquired "
          "repositories. Its own provenance states that the git revision <b>does "
          "not cover the study source</b> and supplies a source hash and "
          "untracked-path record instead &mdash; so a revision alone is not "
          "enough to recreate that run. The current demo source is at a later "
          "revision, and the method, receiver and cross-file changes alter which "
          "cases count as confirmed. <b>The historical matrix has not been "
          "rerun.</b> Quote the provenance and the denominators, or do not quote "
          "the figures."),
        callout("Paper and patent: say the true thing",
                "The PDFs under <font face='Courier'>paper/out/</font> and "
                "<font face='Courier'>patent/out/</font> are locally generated "
                "artifacts. They are <b>not</b> evidence of publication "
                "acceptance, and <b>not</b> a filed or granted patent. "
                "<font face='Courier'>patent/PRIOR_ART_BLOCKER.md</font> "
                "documents an unresolved prior-art and novelty concern, so the "
                "draft is not cleared for a novelty claim. Describe the "
                "reproducible method and its measurement boundary. Do not claim a "
                "developer study, an MTTR reduction, classifier accuracy, a live "
                "model benchmark or exclusive novelty.", "stop"),
        PageBreak(),
    ]


def ch21():
    return [
        H1("21. One-page cheat sheet"),
        P("Print this page. Keep it beside you.", "lead"),
        H2("The sentence"),
        callout("Open with this",
                "\"SecureCode statically traces untrusted data into known "
                "dangerous uses. It explains the flow, suggests selected changes, "
                "and exports CI evidence and a build gate.\"", "good"),
        H2("The stack in two lines"),
        code(
            "React/TS/Vite -> Axios -> FastAPI/Pydantic -> Python ast | JS-TS-TSX tree-sitter\n"
            "              -> rules + taint findings -> SQLite history + API response\n"
            "\n"
            "CLI -> file selection -> Python whole-program summaries | per-file JS\n"
            "    -> ScanReport -> severity/baseline/provenance gate -> 5 report formats\n"
            "\n"
            "Optional model layer: CLI only, additive, can never gate."
        ),
        H2("Launch"),
        code(
            ".\\demo\\scripts\\run-demo.ps1      # rehearsal: no server, key or model needed\n"
            ".\\demo\\scripts\\start-api.ps1     # terminal 1  -> 127.0.0.1:8000/docs\n"
            ".\\demo\\scripts\\start-web.ps1     # terminal 2  -> 127.0.0.1:3000/scan\n"
            ".\\demo\\scripts\\api-demo.ps1      # terminal 3, optional live API walkthrough"
        ),
        H2("The numbers to remember"),
        table([
            ["Fact", "Value"],
            ["Sink rules", "<b>29</b> &mdash; 15 Python, 14 JS/TS, across <b>11</b> CWEs"],
            ["Product tests", "<b>436</b> passing"],
            ["Demo rehearsal checks", "<b>61</b> first run, <b>60</b> on reruns"],
            ["SQL fixture", "source line <b>6</b>, sink line <b>8</b>, argument <b>0</b>, "
             "CWE-89, critical"],
            ["JS DOM XSS fixture", "high, <font face='Courier'>js-xss-dom</font>, line <b>4</b>"],
            ["React XSS fixture", "high, <font face='Courier'>js-xss-react</font>, line <b>3</b>"],
            ["Confidence values", "<b>1.00</b> in-file, <b>0.90</b> cross-file, "
             "<b>0.60</b> unconfirmed"],
            ["Summary round limits", "<b>3</b> per adapter, <b>4</b> whole-program"],
        ], [1.9 * inch, W - 1.9 * inch]),
        gap(10),
        H2("The four CLI commands"),
        code(
            "scan demo/fixtures/cross_file/vulnerable                     # 1, confirmed cross-file\n"
            "scan demo/fixtures/cross_file/vulnerable --no-whole-program  # 0, unconfirmed only\n"
            "scan demo/fixtures/cross_file/fixed                          # 0\n"
            "scan demo/fixtures/python/sql_vulnerable.py `\n"
            "     --baseline demo/evidence/baseline.json --baseline-audit\n"
            "                                     # 0, accepted, not repaired"
        ),
        H2("Twelve things not to say"),
        bullets([
            "Do not say a model detects the vulnerabilities. The detector is deterministic.",
            "Do not say fixes are applied. <font face='Courier'>/fix/apply</font> "
            "returns 501 and nothing is written.",
            "Do not say cross-file works everywhere. Python, CLI, today.",
            "Do not say the dashboard count is a list of open issues. It is history.",
            "Do not say exit 0 means the code is secure. It means nothing gated.",
            "Do not say the CLI catches hard-coded secrets. It does not run that "
            "family yet.",
            "Do not say redaction is complete, and never demo with a real credential.",
            "Do not say <font face='Courier'>af_</font> contracts carry the real "
            "taint path. Use <font face='Courier'>finding.flow</font>.",
            "Do not say the baseline fixed anything.",
            "Do not say a generated test proves the application is safe. It proves "
            "one modelled flow is gone from one file.",
            "Do not say the paper is published or the patent is filed.",
            "Do not present a saved evidence file as a live scan.",
        ]),
        H2("Close with this"),
        callout("Closing line",
                "\"The prototype demonstrates detection, explanation, reviewed "
                "repair proposals and CI reporting. Coverage, identity "
                "consistency, deployment and runtime verification are the next "
                "areas to strengthen.\"", "good"),
        gap(14),
        HRFlowable(width="100%", thickness=0.7, color=RULE),
        gap(8),
        Paragraph(
            '<font color="#5B6B7C" size="8">Regenerate this guide at any time '
            'with <font face="Courier">.\\.venv\\Scripts\\python.exe '
            'demo/guide/build.py</font>. Source: '
            '<font face="Courier">demo/guide/</font> &mdash; '
            '<font face="Courier">content.py</font> is the text, '
            '<font face="Courier">figures.py</font> draws every diagram, '
            '<font face="Courier">kit.py</font> holds the styles. The longer '
            'reference versions of each chapter live in '
            '<font face="Courier">demo/01-ARCHITECTURE.md</font> through '
            '<font face="Courier">demo/07-TALK-TRACK.md</font>.</font>',
            S["bullet"]),
    ]


# ==================================================================== all ====

def story():
    """Chapters prefer a fresh page, but will continue one that is still
    two-thirds empty rather than leave an orphan block behind."""
    out = []
    out.extend(front())
    out.extend(how_to_read())
    for part in (ch1, ch2, ch3, ch4, ch5, ch6, ch7, ch8, ch9, ch10, ch11,
                 ch12, ch13, ch14, ch15, ch16, ch17, ch18, ch19, ch20, ch21):
        out.append(CondPageBreak(500))
        out.extend(f for f in part() if not isinstance(f, PageBreak))
    return out
