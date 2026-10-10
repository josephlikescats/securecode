"""Flows that cross a file boundary, and the pieces that make them resolve.

Every test here is a shape that produced nothing before whole-program
analysis existed, or that produced only an unconfirmed finding excluded
from the gate. They are written as real trees on disk because module
resolution is part of what is under test: a fixture passed as a string has
no package around it and so cannot exercise the thing that was broken.

The three mechanisms, each with its own failure mode if it regresses:

* **the receiver shift** -- a bound method's parameter 0 is `self`, which
  the call site does not write. Off by one here and no method-mediated flow
  is ever confirmed.
* **receiver typing** -- `self.repo.find(x)` only names a callee once
  `self.repo` has a class. Without it the dangerous callees in real Python,
  which are nearly all methods, resolve to nothing.
* **chain propagation** -- a parameter handed to a dangerous callee makes
  *this* function dangerous too. Without it a flow can only ever be one
  call deep.
"""

from __future__ import annotations

import textwrap

import pytest

from src.analysis.engine import scan_source
from src.analysis.program import ModuleIndex, module_keys, scan_program
from src.scan.runner import run_scan


def write(root, files: dict[str, str]) -> list[str]:
    paths = []
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
        paths.append(str(path))
    return paths


def confirmed(findings):
    return [f for f in findings if f.is_reported and not f.unresolved_source]


# -- module naming and resolution -----------------------------------------


def test_a_file_is_known_by_every_name_it_could_be_imported_as():
    assert module_keys("app/services/db.py") == [
        "app.services.db",
        "services.db",
        "db",
    ]


def test_a_package_init_is_known_as_the_package():
    assert module_keys("app/__init__.py") == ["app"]


def test_a_name_two_files_both_claim_is_refused_rather_than_guessed():
    index = ModuleIndex.build(["a/util.py", "b/util.py"])
    assert "util" in index.ambiguous
    assert index.resolve("util.helper") is None
    # The unambiguous full paths still work.
    assert index.resolve("a.util.helper") == ("a.util", "helper")


def test_resolution_prefers_the_longest_module_match():
    index = ModuleIndex.build(["pkg/db.py"])
    assert index.resolve("pkg.db.fetch") == ("pkg.db", "fetch")
    assert index.resolve("db.fetch") == ("pkg.db", "fetch")
    assert index.resolve("nothing.at.all") is None


# -- the receiver shift ----------------------------------------------------


@pytest.mark.parametrize(
    "call",
    ["Repo().fetch(uid)", "r = Repo()\n            r.fetch(uid)"],
    ids=["constructed-inline", "via-variable"],
)
def test_taint_into_a_method_is_confirmed_not_merely_unresolved(call):
    source = textwrap.dedent(
        f"""
        import sqlite3

        class Repo:
            def fetch(self, uid):
                cur = sqlite3.connect("x").cursor()
                cur.execute("SELECT * FROM t WHERE id=" + uid)

        def handler():
            uid = input()
            {call}
        """
    )
    assert "SyntaxError" not in (
        scan_source(source, "m.py", "python").error or ""
    ), "the fixture itself must parse"
    found = confirmed(scan_source(source, "m.py", "python").findings)
    assert len(found) == 1, "a method call must carry taint like a function call"
    assert found[0].rule_id == "py-sqli"
    assert found[0].confidence > 0.6


def test_a_staticmethod_has_no_receiver_to_shift():
    source = """
        import sqlite3

        class Repo:
            @staticmethod
            def fetch(uid):
                cur = sqlite3.connect("x").cursor()
                cur.execute("SELECT * FROM t WHERE id=" + uid)

        def handler():
            Repo.fetch(input())
    """
    found = confirmed(scan_source(textwrap.dedent(source), "m.py", "python").findings)
    assert len(found) == 1


def test_a_method_called_unbound_writes_self_itself():
    source = """
        import sqlite3

        class Repo:
            def fetch(self, uid):
                cur = sqlite3.connect("x").cursor()
                cur.execute("SELECT * FROM t WHERE id=" + uid)

        def handler(repo):
            Repo.fetch(repo, input())
    """
    found = confirmed(scan_source(textwrap.dedent(source), "m.py", "python").findings)
    assert len(found) == 1, "self is written out here, so nothing should shift"


def test_a_clean_argument_into_the_same_method_reports_nothing():
    source = """
        import sqlite3

        class Repo:
            def fetch(self, uid):
                cur = sqlite3.connect("x").cursor()
                cur.execute("SELECT * FROM t WHERE id=" + uid)

        def handler():
            Repo().fetch("42")
    """
    assert confirmed(scan_source(textwrap.dedent(source), "m.py", "python").findings) == []


# -- across files ----------------------------------------------------------


def test_a_flow_across_two_modules_is_one_finding_with_both_ends(tmp_path):
    write(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/db.py": """
                import sqlite3

                def fetch_user(user_id):
                    cur = sqlite3.connect("app.db").cursor()
                    cur.execute("SELECT * FROM users WHERE id=" + user_id)
            """,
            "app/routes.py": """
                from flask import request

                from app.db import fetch_user

                def get_user():
                    return fetch_user(request.args.get("id"))
            """,
        },
    )
    scan = scan_program(str(tmp_path))
    found = confirmed(scan.findings)
    assert len(found) == 1
    finding = found[0]
    assert finding.source.file == "app/routes.py"
    assert finding.sink.file == "app/db.py"
    assert scan.cross_module_findings == 1
    # The unconfirmed finding db.py emits for its own parameter is shadowed
    # by the confirmed one, rather than reported twice.
    assert len(scan.findings) == 1


def test_a_three_hop_chain_through_a_service_layer_resolves(tmp_path):
    write(
        tmp_path,
        {
            "shop/__init__.py": "",
            "shop/repository.py": """
                import sqlite3

                class OrderRepository:
                    def __init__(self):
                        self.conn = sqlite3.connect("shop.db")

                    def find(self, order_id):
                        cur = self.conn.cursor()
                        cur.execute("SELECT * FROM orders WHERE id = " + order_id)
            """,
            "shop/service.py": """
                from shop.repository import OrderRepository

                class OrderService:
                    def __init__(self):
                        self.repo = OrderRepository()

                    def lookup(self, order_id):
                        return self.repo.find(order_id)
            """,
            "shop/web.py": """
                from flask import request

                from shop.service import OrderService

                service = OrderService()

                def order():
                    return service.lookup(request.args.get("id"))
            """,
        },
    )
    scan = scan_program(str(tmp_path))
    found = confirmed(scan.findings)
    assert len(found) == 1, "route -> service -> repository must resolve end to end"
    assert found[0].source.file == "shop/web.py"
    assert found[0].sink.file == "shop/repository.py"


def test_a_sanitised_flow_stays_suppressed_across_files(tmp_path):
    write(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/sink.py": """
                import subprocess

                def run(target):
                    subprocess.check_output("ping " + target, shell=True)
            """,
            "pkg/caller.py": """
                from flask import request

                from pkg.sink import run

                def handler():
                    return run(str(int(request.args.get("n"))))
            """,
        },
    )
    scan = scan_program(str(tmp_path))
    assert confirmed(scan.findings) == [], "int() neutralises the value"


def test_single_file_scanning_is_unchanged_by_the_program_pass(tmp_path):
    paths = write(
        tmp_path,
        {
            "lonely.py": """
                import os

                def handler():
                    os.system("ls " + input())
            """
        },
    )
    whole = run_scan(paths, str(tmp_path), whole_program=True)
    per_file = run_scan(paths, str(tmp_path), whole_program=False)
    assert len(whole.findings) == len(per_file.findings) == 1
    assert whole.cross_file_findings == 0


def test_an_ambiguous_module_name_is_reported_not_resolved(tmp_path):
    write(
        tmp_path,
        {
            "one/__init__.py": "",
            "one/util.py": """
                import os

                def run(cmd):
                    os.system(cmd)
            """,
            "two/__init__.py": "",
            "two/util.py": """
                def run(cmd):
                    return cmd
            """,
            "caller.py": """
                from util import run

                def handler():
                    run(input())
            """,
        },
    )
    scan = scan_program(str(tmp_path))
    assert scan.ambiguous_module_names >= 1
    assert any("more than one file" in note for note in scan.notes())
    # The flow is not attributed to either candidate.
    assert [f for f in confirmed(scan.findings) if f.source.file == "caller.py"] == []


def test_the_report_counts_cross_file_findings(tmp_path):
    paths = write(
        tmp_path,
        {
            "svc/__init__.py": "",
            "svc/exec.py": """
                import os

                def run(cmd):
                    os.system(cmd)
            """,
            "svc/entry.py": """
                from svc.exec import run

                def main():
                    run(input())
            """,
        },
    )
    report = run_scan(paths, str(tmp_path), whole_program=True)
    assert report.cross_file_findings == 1
    assert report.modules_indexed >= 2
    # The finding is filed against the file a reviewer has to open: the sink.
    assert report.findings[0].file == "svc/exec.py"
    assert len(report.gating("high")) == 1
