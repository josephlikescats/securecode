"""Import sink rows from GitHub's CodeQL Models-as-Data files.

Run against a checkout of https://github.com/github/codeql (MIT licensed):

    python tools/import_codeql_mad.py --codeql /path/to/codeql \\
        --out src/analysis/rules_data/codeql_mad_sinks.json

Why this is not a straight copy
------------------------------
A MaD row is *type-qualified*: ``["mongodb.Collection", "Member[find]...",
"mongodb.sink"]`` means "the ``find`` method **of a mongodb Collection**".
CodeQL can enforce that because it tracks types. Our matcher is name-based --
``*.find`` matches any receiver -- so importing that row verbatim would fire
on every ``Array.prototype.find`` in every JavaScript file ever written.

So each member name is screened against AMBIGUOUS below: names that are
common on ordinary objects are dropped, however correct the original row is
for CodeQL. That screening is ours, and it is why the imported set is smaller
than the source. Dropping a true sink costs recall; importing an ambiguous one
costs the zero-false-positive property, and that is the more expensive loss.

Every emitted rule carries provenance="codeql-mad" so it can be attributed,
counted, and removed as a group.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re

# Member names too common on non-library objects to match by name alone.
# Each would be correct under CodeQL's type tracking and wrong under ours.
# Access paths that name a property rather than a call. Our sink model is
# call-and-argument shaped, so a property read has nothing to attach to.
PROPERTY_ONLY = {"blob", "storage", "sql", "filter", "url"}

AMBIGUOUS = {
    "find", "filter", "count", "remove", "update", "watch", "get", "post",
    "put", "delete", "head", "options", "patch", "all", "run", "exec",
    "load", "save", "create", "insert", "add", "set", "send", "request",
    "replace", "apply", "call", "then", "map", "reduce", "some", "every",
}

# MaD sink kind -> (CWE, category, severity, title, invariant)
KINDS = {
    "sql-injection": (
        "CWE-89", "injection", "critical", "SQL injection",
        "Query text must not be built from untrusted input.",
    ),
    "mongodb.sink": (
        "CWE-943", "injection", "high", "NoSQL injection",
        "A query document must not be built from untrusted input.",
    ),
    "request-forgery": (
        "CWE-918", "ssrf", "high", "Server-side request forgery",
        "A request target must not be chosen by untrusted input.",
    ),
}

MEMBER = re.compile(r"Member\[([^\]]+)\]")
ARGUMENT = re.compile(r"Argument\[([^\]]+)\]")


def parse_argument_indices(access: str) -> tuple[int, ...]:
    """The positional arguments a MaD access path marks as the sink."""
    found: list[int] = []
    for group in ARGUMENT.findall(access):
        for part in group.split(","):
            part = part.strip()
            if part.isdigit():
                found.append(int(part))
            elif part == "self":
                found.append(-1)  # RECEIVER
    return tuple(sorted(set(found)))


def rows_from(path: str):
    """Every sink row in one model file, paired with its language.

    An unreadable or malformed file yields nothing rather than raising.
    This walks a third-party checkout of several thousand files, and one
    bad file must not end the import -- the printed counts at the end are
    what says how much was actually read.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return []
    out = []
    for ext in doc.get("extensions", []):
        adds = ext.get("addsTo", {})
        if adds.get("extensible") != "sinkModel":
            continue
        # The pack says which language the row is for. Taking it from the
        # data rather than the directory matters: Azure's Python models live
        # in files that sit beside JavaScript ones, and mislabelling them
        # puts Python SDK method names into the JavaScript catalogue.
        pack = str(adds.get("pack", ""))
        language = (
            "python" if "python" in pack
            else "javascript" if "javascript" in pack
            else "unknown"
        )
        for row in ext.get("data", []):
            out.append((language, row))
    return out


def convert(rows) -> tuple[dict, dict]:
    """Turn MaD rows into this scanner's sink rules, grouped by language.

    Returns the rules and a count of what was dropped and why. The second
    half matters as much as the first: an import that silently discards
    two thirds of its input looks identical to one that worked.
    """
    rules: dict[tuple, dict] = {}
    stats = {"rows": 0, "unknown_kind": 0, "no_member": 0, "no_argument": 0,
             "ambiguous": 0, "emitted_members": 0}

    for language, row in rows:
        stats["rows"] += 1
        if len(row) < 3 or language == "unknown":
            stats["unknown_language"] = stats.get("unknown_language", 0) + 1
            continue
        qualifier, access, kind = str(row[0]), str(row[1]), str(row[-1])
        spec = KINDS.get(kind)
        if spec is None:
            stats["unknown_kind"] += 1
            continue

        # Member[a,b,c] packs several method names into one row, so a
        # single MaD row can become several patterns here.
        members: list[str] = []
        for group in MEMBER.findall(access):
            members.extend(m.strip() for m in group.split(","))
        if not members:
            stats["no_member"] += 1
            continue

        indices = parse_argument_indices(access)
        if not indices:
            # A row marking a property rather than a call argument. Our sink
            # model is call-and-argument shaped, so there is nothing to emit.
            stats["no_argument"] += 1
            continue

        # One rule per (language, sink kind) with the member names merged
        # into its pattern list, rather than one rule per row. Hundreds of
        # near-identical rules would make `securecode rules` unreadable.
        cwe, category, severity, title, invariant = spec
        rule_id = f"mad-{kind.replace('.', '-')}"
        bucket = rules.setdefault((language, rule_id), {
            "id": rule_id, "patterns": [], "arg_indices": list(indices),
            "cwe": cwe, "category": category, "severity": severity,
            "title": title, "invariant": invariant,
            "confidence": 0.9, "provenance": "codeql-mad",
            "sources": [],
        })
        for member in members:
            if member.lower() in AMBIGUOUS or member.lower() in PROPERTY_ONLY:
                stats["ambiguous"] += 1
                continue
            pattern = f"*.{member}"
            if pattern not in bucket["patterns"]:
                bucket["patterns"].append(pattern)
                stats["emitted_members"] += 1
            if qualifier not in bucket["sources"]:
                bucket["sources"].append(qualifier)

    by_language: dict[str, list[dict]] = {}
    for (language, _), rule in rules.items():
        if not rule["patterns"]:
            continue
        rule["patterns"].sort()
        rule["sources"].sort()
        by_language.setdefault(language, []).append(rule)
    return by_language, stats


def main(argv=None) -> int:
    """Read a CodeQL checkout, write one JSON catalogue file.

    Deliberately a separate script rather than something the scanner runs:
    the import is a decision a person makes once and reviews in a diff,
    not a step that reaches out to a third-party tree at scan time.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codeql", required=True, help="path to a github/codeql checkout")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    pattern = os.path.join(args.codeql, "**", "*.model.json")
    # Recursive: model files live beside the framework libraries that use
    # them (python/ql/lib/semmle/.../Django.model.json), not only in ext/.
    rows: list[list] = []
    files = 0
    for path in glob.glob(pattern, recursive=True):
        found = rows_from(path)
        if found:
            files += 1
            rows.extend(found)

    by_language, stats = convert(rows)
    document = {
        "_comment": (
            "GENERATED by tools/import_codeql_mad.py -- do not edit by hand. "
            "Sink data derived from GitHub's CodeQL Models-as-Data files, "
            "used under the MIT Licence. See NOTICE at the repository root. "
            "Member names common on ordinary objects are screened out by the "
            "importer because this scanner matches by name, not by type."
        ),
        "_source": "https://github.com/github/codeql",
        "_licence": "MIT (Copyright (c) 2006-2025 GitHub, Inc.)",
        "_stats": stats,
        "sinks_by_language": by_language,
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=False)
        handle.write("\n")

    print(f"read {files} model files, {stats['rows']} sink rows")
    for key in ("unknown_kind", "unknown_language", "no_member", "no_argument", "ambiguous"):
        print(f"  dropped {key:<16} {stats.get(key, 0)}")
    for language, rules in sorted(by_language.items()):
        names = sum(len(r["patterns"]) for r in rules)
        print(f"  emitted {language:<11} {len(rules)} rules / {names} member names")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
