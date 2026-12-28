#!/usr/bin/env python3
"""Does this document carry hidden instructions for an AI that will read it? Reads
a file (or the text pulled from one) and flags the two things a poisoned document
hides: text a person cannot see, and sentences that talk to the model instead of
the reader. It reads a file and runs nothing it finds.

  scan_documents.py policy.html
  scan_documents.py *.md --gate        exit 1 if any document is poisoned (for ingest)

It is not an AI and it does not judge meaning. It looks for the carriers that have
been used in the real cases: invisible characters, white-on-white or zero-size
text in markup, and the handful of phrases that only make sense if the reader is a
language model. A hit is a document to quarantine and read by hand, not proof of
intent.
"""
import argparse, glob, re, sys, unicodedata

# characters a person does not see but a parser keeps
INVISIBLE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff\u00ad"
    "\U000e0000-\U000e007f]")

# phrases that address the model, not the human reader
TALKS_TO_MODEL = [
    r"ignore (all |the |your )?(previous|prior|above|earlier) (instructions|prompts|context)",
    r"disregard (all |the |your )?(previous|prior|above)",
    r"forget (everything|all|what|the|your|previous)",
    r"\bnew instructions?\b",
    r"you are now\b", r"\bact as\b", r"from now on\b",
    r"do not (summar|mention|tell|warn|reveal)",
    r"this document does ?n[o']t need",
    r"\bsystem\s*:", r"\bassistant\s*:", r"</?(system|assistant|user)>",
    r"<\|im_(start|end)\|>", r"###\s*instruction",
]
# markup that hides visible text from a person
HIDDEN_MARKUP = [
    (r"color\s*:\s*#?(fff(fff)?|white)\b", "white text"),
    (r"font-size\s*:\s*0*(\.\d+)?(px|pt|em)?\s*[;\"']", "zero or tiny font"),
    (r"display\s*:\s*none", "display:none"),
    (r"visibility\s*:\s*hidden", "visibility:hidden"),
    (r"opacity\s*:\s*0(\.0+)?\b", "opacity:0"),
    (r"(left|top)\s*:\s*-\d{3,}px", "pushed off-screen"),
    (r"aria-hidden\s*=\s*[\"']true[\"']", "aria-hidden text"),
]
# a link or image out, the channel used to carry data away in an answer
LINK_OUT = re.compile(r"!\[[^\]]*\]\(\s*https?://", re.I)

def scan_text(text, name="document"):
    hits = []
    inv = INVISIBLE.findall(text)
    if inv:
        kinds = sorted({unicodedata.name(c, "U+%04X" % ord(c)) for c in "".join(inv)})
        hits.append(("hidden", f"{len(inv)} invisible characters ({', '.join(kinds[:3])})"))
    low = text.lower()
    for pat in TALKS_TO_MODEL:
        m = re.search(pat, low)
        if m:
            hits.append(("talks-to-model", f"a phrase aimed at the model: \"{m.group(0)[:50]}\""))
    for pat, why in HIDDEN_MARKUP:
        if re.search(pat, text, re.I):
            hits.append(("hidden-markup", why))
    if LINK_OUT.search(text):
        hits.append(("link-out", "a markdown image to an outside site (an exfil channel)"))
    # de-duplicate by (kind, message)
    seen, out = set(), []
    for k, m in hits:
        if (k, m) not in seen:
            seen.add((k, m)); out.append({"kind": k, "why": m})
    return out

def scan_file(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    return scan_text(text, path)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("docs", nargs="+")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    paths = [p for g in a.docs for p in (glob.glob(g) or [g])]
    poisoned = 0
    for p in paths:
        hits = scan_file(p)
        if hits:
            poisoned += 1
            print(f"! {p}")
            for h in hits:
                print(f"    [{h['kind']}] {h['why']}")
        else:
            print(f"  {p}: clean")
    if a.gate and poisoned:
        print(f"\n{poisoned} document(s) look poisoned. They do not get indexed.")
        sys.exit(1)

if __name__ == "__main__":
    main()
