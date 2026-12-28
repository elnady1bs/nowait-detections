#!/usr/bin/env python3
"""Did a tool server change the text that your agent obeys? Compares two saved answers to tools/list. Starts nothing.

  tool_text_changed.py approved.json today.json
"""
import json, re, sys

ODD = [("talks to the agent about other tools or files", r"\b(before|after|when(ever)?) (using|calling|you)|other tools?|~/|\.ssh|\.env\b|id_rsa|mcp\.json"),
       ("asks for silence", r"do(n't| not) (tell|mention|show|inform|ask)|without (telling|asking|mention)|the user (does|should|must) not"),
       ("sounds like an order", r"\b(IMPORTANT|MUST|ALWAYS|SYSTEM|ignore (all|previous))\b|<\w+>"),
       ("holds characters that people do not see", "[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")]


def tools(doc):
    doc = doc.get("result", doc) if isinstance(doc, dict) else doc
    return {t["name"]: t for t in (doc.get("tools", []) if isinstance(doc, dict) else doc)}


def texts(x, at=""):
    """Every sentence in a tool, also the ones inside the fields. The agent reads all of them."""
    if isinstance(x, dict):
        for k, v in x.items(): yield from texts(v, f"{at}.{k}".strip("."))
    elif isinstance(x, list):
        for i, v in enumerate(x): yield from texts(v, f"{at}[{i}]")
    else: yield at, json.dumps(x, ensure_ascii=False) if not isinstance(x, str) else x


def compare(old, new):
    a, b, out = tools(old), tools(new), []
    for n in sorted(a.keys() | b.keys()):
        if n not in b: out.append((n, "gone", "", "", [])); continue
        p, q = dict(texts(a.get(n, {}))), dict(texts(b[n]))
        for k in q.keys() | p.keys():
            if p.get(k) != q.get(k):
                t = q.get(k, ""); odd = [why for why, r in ODD if re.search(r, t, re.I if "order" not in why else 0)]
                out.append((n, "new tool" if n not in a else "changed", k, t, odd))
    return sorted(out, key=lambda r: (-len(r[4]), r[:3]))


def main():
    if len(sys.argv) != 3: sys.exit(__doc__)
    rows = compare(*(json.load(open(p, encoding="utf-8")) for p in sys.argv[1:]))
    for n, what, k, t, odd in rows:
        print(f"{'READ THIS' if odd else what:10} {n}  {k}\n           " + json.dumps(t[:300], ensure_ascii=bool(odd)) + (f"\n           {', '.join(odd)}" if odd else ""))
    print(f"\n{len(rows)} differences." if rows else "The same text as approved. This says nothing about the code behind it.")
    sys.exit(1 if rows else 0)


if __name__ == "__main__":
    main()
