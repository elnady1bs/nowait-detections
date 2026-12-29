#!/usr/bin/env python3
"""Did a model write something into an answer that a browser would run or fetch? It reads the stored answers, one JSON object in each line, and changes nothing.

  answers_with_markup.py answers.jsonl [--field answer] [--own example.com]      exit 1 if something was found

--own: your own addresses. A picture from there is normal. This is a search for the past and not a filter: a filter belongs into the page."""
import argparse, json, re, sys
from urllib.parse import urlparse

LOOK = [("a script", r"<\s*script\b"), ("an event that runs code", r"<[^>]+[\s/\"']on[a-z]{3,}\s*="), ("a link that runs code", r"(?:href|src)\s*=\s*[\"']?\s*javascript:|\]\(\s*javascript:"), ("a frame or a form", r"<\s*(?:iframe|object|embed|form|base|meta)\b")]
PICTURE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)|<\s*img[^>]+src\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.I)


def look(text, own=()):
    t = re.sub(r"```.*?```|`[^`\n]*`", "", text, flags=re.S)  # code that is shown as code does not run
    out = [n for n, r in LOOK if re.search(r, t, re.I)]
    for m in PICTURE.finditer(t):
        u = urlparse(m[1] or m[2]); h = u.hostname or ""
        if not any(h == o or h.endswith("." + o) for o in own): out.append(f"a picture from {h}" + (", with data in its address" if u.query or len(u.path) > 60 else ""))
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--field", default="answer"); a.add_argument("--own", action="append", default=[]); a = a.parse_args(); n = all_ = 0
    for i, l in enumerate(open(a.file, encoding="utf-8"), 1):
        if not l.strip(): continue
        all_ += 1; f = look(str(json.loads(l).get(a.field, "")), a.own)
        if f: n += 1; print(f"!! line {i}: {', '.join(f)}")
    print(f"   {n} of {all_} answers"); return 1 if n else 0


if __name__ == "__main__": sys.exit(main())
