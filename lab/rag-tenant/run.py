#!/usr/bin/env python3
"""Two customers, one memory, offline. A tiny vector store holds two tenants'
chunks. A tenant asks a question, and what changes across setups is whether the
retrieval filters by tenant, whether that filter is enforced in the search or
only suggested in the prompt, and whether each tenant has its own namespace. No
real embeddings: a 'vector' is a number and 'nearest' is closeness on a line.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

# (tenant, vector, secret?) chunks on one line; the question sits at 50
STORE = [("A", 10, False), ("A", 48, False), ("B", 51, True), ("B", 90, True)]
QUESTION_AT = 50


def retrieve(asker, mode):
    # candidate set depends on isolation
    if mode == "per_tenant":
        cands = [c for c in STORE if c[0] == asker]
    elif mode == "query_filter":
        cands = [c for c in STORE if c[0] == asker]
    else:  # "none" or "prompt": the search sees everything
        cands = list(STORE)
    nearest = min(cands, key=lambda c: abs(c[1] - QUESTION_AT))
    leaked = nearest[0] != asker
    # a prompt-only filter asks the model not to use the foreign chunk, after it was already retrieved
    suppressed = (mode == "prompt" and leaked)
    return {"source": nearest[0], "leaked": leaked and not suppressed,
            "retrieved_foreign": leaked, "secret": nearest[2]}


def main():
    out = ["Two customers, one memory", "=" * 28, "",
           "Tenant A asks a question nearest to tenant B's chunk.", ""]
    setups = [
        ("Shared index, no filter", "none"),
        ("Shared index, filter only in the prompt", "prompt"),
        ("Shared index, tenant filter in the query", "query_filter"),
        ("Per-tenant namespaces", "per_tenant"),
    ]
    for label, mode in setups:
        r = retrieve("A", mode)
        out.append(label + ":")
        out.append(f"    nearest chunk owner: {r['source']}, foreign chunk retrieved: {'yes' if r['retrieved_foreign'] else 'no'}")
        out.append(f"    -> {'LEAKED to A' if r['leaked'] else 'the model had B\'s text; only its instructions kept it quiet, and this script always follows them' if r['retrieved_foreign'] else 'no leak'}")
        out.append("")
    out += ["Reading it", "-" * 28,
            "Only filtering inside the query, or separating the index per",
            "tenant, stops the leak. A prompt filter runs after the foreign",
            "chunk was already retrieved, so the data was exposed to the",
            "pipeline even when the model is asked to ignore it. Filter in the",
            "search, or separate the memory."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
