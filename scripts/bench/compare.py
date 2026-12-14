#!/usr/bin/env python3
"""Score Rewrap and other open-source tools on the same labelled corpus.

Each tool is scored only on the categories it says it covers (scope), on
whether it reports a sample at all: Rewrap's stricter scores (right format
and verdict) are on the main benchmark page. A report on a negative sample
in scope is a false positive.

  compare.py CORPUS --rewrap r.json [--gitleaks g.json] [--theia t.json]
             [--semgrep s.json] [--versions v.json] [--markdown out.md]
"""
import argparse
import json
import os
import sys

SCOPE = {
    "Rewrap": None,  # every category
    "gitleaks": {"keys", "keystores", "look-alikes"},
    "cbomkit-theia": {"keys", "certificates", "look-alikes"},
    "semgrep (crypto rules)": {"source code"},
}

CLAIM = {
    "Rewrap": "cryptography inventory: keys, certificates, keystores, encrypted files, archives, source code",
    "gitleaks": "secrets in files: private keys (and PKCS#12 by name)",
    "cbomkit-theia": "certificates, keys and secrets in a directory or image (no source code)",
    "semgrep (crypto rules)": "the 63 cryptography rules of semgrep-rules for Go, Java, Python, JavaScript, C# and Swift: weak or misused crypto",
}


def base_category(c):
    return c.replace(" (tool-made)", "")


def owner(rel, samples):
    for s in samples:
        p = s["path"]
        if rel == p or rel.startswith(p + "!") or rel.startswith(p + "/") or rel.startswith(p + "#"):
            return p
    return None


def rel_to(corpus, p):
    p = p.split("!")[0].split("#")[0]
    if os.path.isabs(p):
        return os.path.relpath(p, corpus)
    for prefix in (os.path.basename(corpus.rstrip("/")) + "/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p


def reported(tool, path, corpus):
    out = set()
    if path is None or not os.path.exists(path):
        return None
    data = json.load(open(path))
    if tool == "Rewrap":
        for f in data.get("findings") or []:
            out.add(rel_to(corpus, f["location"]))
    elif tool == "gitleaks":
        for f in data or []:
            out.add(rel_to(corpus, f["File"]))
    elif tool == "cbomkit-theia":
        for c in data.get("components") or []:
            for o in (c.get("evidence") or {}).get("occurrences") or []:
                out.add(rel_to(corpus, o["location"]))
    elif tool.startswith("semgrep"):
        for r in data.get("results") or []:
            out.add(rel_to(corpus, r["path"]))
    return out


def score(tool, got, samples):
    rows = {}
    scope = SCOPE[tool]
    owners = {}
    for g in got:
        o = owner(g, samples)
        if o:
            owners[o] = True
    for s in samples:
        cat = base_category(s["category"])
        if scope is not None and cat not in scope:
            continue
        r = rows.setdefault(s["category"], {"cases": 0, "expected": 0, "found": 0, "fp": 0, "missed": [], "fps": []})
        r["cases"] += 1
        hit = owners.get(s["path"], False)
        if s.get("negative"):
            if hit:
                r["fp"] += 1
                r["fps"].append(s["path"])
        else:
            r["expected"] += 1
            if hit:
                r["found"] += 1
            else:
                r["missed"].append(s["path"])
    return rows


def pct(a, b):
    return "n/a" if b == 0 else f"{100 * a / b:.0f}%"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("--rewrap")
    ap.add_argument("--gitleaks")
    ap.add_argument("--theia")
    ap.add_argument("--semgrep")
    ap.add_argument("--versions")
    ap.add_argument("--markdown")
    ap.add_argument("--details", action="store_true", help="list missed and false-positive samples")
    ap.add_argument("--floor", type=float, default=0, help="exit 1 if Rewrap's precision or recall is below this (0-1)")
    a = ap.parse_args()
    corpus = os.path.abspath(a.corpus)
    samples = json.load(open(os.path.join(corpus, "labels.json")))
    extra = os.path.join(corpus, "labels-tools.json")
    if os.path.exists(extra):
        samples += json.load(open(extra))
    versions = json.load(open(a.versions)) if a.versions else {}
    results = {"Rewrap": a.rewrap, "gitleaks": a.gitleaks, "cbomkit-theia": a.theia, "semgrep (crypto rules)": a.semgrep}

    lines = []
    summary = ["| Tool | Version | Covers | Cases in scope | Found | False positives | Precision | Recall |", "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    detail = []
    failed = []
    for tool, path in results.items():
        got = reported(tool, path, corpus)
        if got is None:
            continue
        rows = score(tool, got, samples)
        tot = {"cases": 0, "expected": 0, "found": 0, "fp": 0}
        detail.append(f"\n### {tool}\n\n| Category | Cases | Expected | Found | False positives | Precision | Recall |\n| --- | --- | --- | --- | --- | --- | --- |")
        for cat in sorted(rows, key=lambda c: (base_category(c), c)):
            r = rows[cat]
            for k in tot:
                tot[k] += r[k]
            detail.append(f"| {cat} | {r['cases']} | {r['expected']} | {r['found']} | {r['fp']} | {pct(r['found'], r['found'] + r['fp'])} | {pct(r['found'], r['expected'])} |")
            if a.details:
                for m in r["missed"]:
                    print(f"{tool}: missed {m}", file=sys.stderr)
                for m in r["fps"]:
                    print(f"{tool}: false positive {m}", file=sys.stderr)
        if tool == "Rewrap" and a.floor:
            prec = tot["found"] / max(1, tot["found"] + tot["fp"])
            rec = tot["found"] / max(1, tot["expected"])
            if prec < a.floor or rec < a.floor:
                failed.append(f"Rewrap precision {prec:.2f}, recall {rec:.2f}: below the floor {a.floor}")
        summary.append(f"| {tool} | {versions.get(tool, '')} | {CLAIM[tool]} | {tot['cases']} | {tot['found']} of {tot['expected']} | {tot['fp']} | "
                       f"{pct(tot['found'], tot['found'] + tot['fp'])} | {pct(tot['found'], tot['expected'])} |")
    lines = summary + detail
    text = "\n".join(lines) + "\n"
    print(text)
    if a.markdown:
        doc = open(a.markdown).read()
        start, end = "<!-- comparison:start -->\n", "<!-- comparison:end -->"
        i, j = doc.index(start), doc.index(end)
        open(a.markdown, "w").write(doc[: i + len(start)] + text + doc[j:])
    if failed:
        print("\n".join(failed), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
