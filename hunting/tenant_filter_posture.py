#!/usr/bin/env python3
"""Can one customer's question reach another's data? A RAG retrieval is safe
only if the tenant boundary lives inside the search. This reads a description of
the retrieval setup and flags the gaps: a shared index with no server-side
tenant filter, a filter that lives in the prompt instead of the query, a filter
that fails open, and chunks with no tenant tag. A shared index with no enforced
filter (the full leak) sorts first. It reads JSON and changes nothing.

  tenant_filter_posture.py retrieval.json
  tenant_filter_posture.py retrieval.json --gate   exit 1 if a cross-tenant read is possible

Input: {"shared_index": bool, "filter_location": "query"|"prompt"|"app"|"none",
        "fail_open": bool, "chunks_tagged": bool}
"""
import argparse, json, sys

FULL = "no server-side tenant filter"


def scan(r):
    flags = []
    shared = r.get("shared_index", False)
    loc = r.get("filter_location", "none")
    if shared and loc in ("none",):
        flags.append(f"shared index with {FULL}: any tenant's chunk can return")
    if shared and loc == "prompt":
        flags.append("the tenant filter is in the prompt, read after the search returns")
    if shared and loc == "app":
        flags.append("the tenant filter is in app code after retrieval, not in the query")
    if r.get("fail_open", False):
        flags.append("a query with no tenant filter falls back to the whole index (fails open)")
    if shared and not r.get("chunks_tagged", True):
        flags.append("chunks carry no tenant tag, so even a query filter has nothing to match")
    flags.sort(key=lambda f: 0 if FULL in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    r = json.load(open(a.file, encoding="utf-8"))
    flags = scan(r)
    for f in flags:
        print(("!! " if FULL in f else "!  ") + f)
    if not flags:
        print("   retrieval is filtered by tenant in the query, fails closed, and chunks are tagged")
    if a.gate and flags:
        print(f"\n{len(flags)} cross-tenant gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
