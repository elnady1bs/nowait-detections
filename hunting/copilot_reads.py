#!/usr/bin/env python3
"""Reads Microsoft Purview audit records of the type CopilotInteraction and shows the ones worth a look.

Input: a CSV from the Purview audit search (column AuditData), or JSON records, one in each line or in a list.
Usage: python3 copilot_reads.py export.csv --canary "Payroll 2027 plan.docx" --labels LABEL_ID,LABEL_ID --many 25
The records hold no text of the question or the answer. They say who, when, where, and what was read.
"""
import argparse
import csv
import json
import sys

yes = lambda v: v is True or str(v).lower() in ("true", "1")


def records(path):
    text = open(path, encoding="utf-8-sig", newline="").read()
    if path.lower().endswith(".csv"):
        csv.field_size_limit(10_000_000)
        rows = [json.loads(r["AuditData"]) for r in csv.DictReader(text.splitlines(True)) if r.get("AuditData")]
    elif text.lstrip().startswith("["): rows = json.loads(text)
    else: rows = [json.loads(x) for x in text.splitlines() if x.strip()]
    return [r for r in rows if r.get("Operation") == "CopilotInteraction"]


def look(r, canary=(), labels=(), many=25):
    d = r.get("CopilotEventData") or {}
    if isinstance(d, str): d = json.loads(d)
    read, why = d.get("AccessedResources") or [], []
    names = [str(x.get("Name") or x.get("SiteUrl") or x.get("ID") or "?") for x in read]
    bad = [n for n, x in zip(names, read) if yes(x.get("XPIADetected"))]
    trap = [n for n, x in zip(names, read) if any(c.lower() in f"{x.get('Name', '')} {x.get('SiteUrl', '')}".lower() for c in canary)]
    lab = [n for n, x in zip(names, read) if x.get("SensitivityLabelId") in labels and str(x.get("Status", "success")).lower() != "failure"]
    if bad: why.append("hidden order found in: " + ", ".join(bad))
    if trap: why.append("trap file read: " + ", ".join(trap))
    if any(yes(m.get("JailbreakDetected")) for m in d.get("Messages") or []): why.append("the question itself was marked as an attack")
    if lab: why.append("labeled items read: " + ", ".join(lab))
    if len(read) >= many: why.append(f"{len(read)} items read for one question")
    return why


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("file"), a.add_argument("--canary", action="append", default=[]), a.add_argument("--labels", default=""), a.add_argument("--many", type=int, default=25)
    a = a.parse_args(argv)
    rows, n = records(a.file), 0
    for r in sorted(rows, key=lambda r: r.get("CreationTime", "")):
        why = look(r, a.canary, [x for x in a.labels.split(",") if x], a.many)
        if why:
            n += 1
            print(r.get("CreationTime"), r.get("UserId"), (r.get("CopilotEventData") or {}).get("AppHost", "") if isinstance(r.get("CopilotEventData"), dict) else "", "|", "; ".join(why))
    print(f"{n} of {len(rows)} records are worth a look", file=sys.stderr)
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
