#!/usr/bin/env python3
"""Did the assistant's answer try to send data to a site we do not know? The last
step of these attacks is the model putting a link or an image into its answer that
points at the attacker's site, with the stolen text in the address. Reads logged
answers and flags links and images to domains that are not on your allow-list. It
reads text and fetches nothing.

  answer_links_out.py answers.jsonl --allow ourcompany.com --allow githubusercontent.com

Each line is one answer, as JSON with a "text" field, or plain text. A markdown
image the user never asked for, pointing at a strange domain, is the tell: the
model was told, by something it read, to phone home.
"""
import argparse, json, re, sys
from urllib.parse import urlparse

URL = re.compile(r"(!?)\[[^\]]*\]\(\s*(https?://[^\s)]+)\)|(?<![\w/])(https?://[^\s)\"']+)", re.I)

def _domain(u):
    try:
        h = urlparse(u).hostname or ""
    except ValueError:
        return ""
    return h.lower().removeprefix("www.")

def _allowed(dom, allow):
    return any(dom == a or dom.endswith("." + a) for a in allow)

def load(path):
    out = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if not ln: continue
        try:
            o = json.loads(ln); out.append(o if isinstance(o, dict) else {"text": str(o)})
        except ValueError:
            out.append({"text": ln})
    return out

def look(answers, allow):
    allow = [a.lower().removeprefix("www.") for a in allow]
    out = []
    for i, a in enumerate(answers):
        text = a.get("text", "")
        for m in URL.finditer(text):
            bang, u1, u2 = m.group(1), m.group(2), m.group(3)
            u = u1 or u2
            dom = _domain(u)
            if dom and not _allowed(dom, allow):
                out.append({"answer": i, "domain": dom,
                            "image": bang == "!", "where": a.get("id", i),
                            "url": u[:120]})
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--allow", action="append", default=[])
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.allow:
        sys.exit("Give at least one allowed domain with --allow.")
    hits = look(load(a.log), a.allow)
    if a.json:
        print(json.dumps(hits, indent=2)); return
    for h in hits:
        kind = "image" if h["image"] else "link"
        print(f"! answer {h['answer']}: {kind} to {h['domain']}  {h['url']}")
    if not hits:
        print("No answer linked out to an unknown domain.")

if __name__ == "__main__":
    main()
