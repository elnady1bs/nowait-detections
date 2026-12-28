#!/usr/bin/env python3
"""What a moving tag does, and what a pinned SHA does not. This is the attack,
offline and defensive. We keep a tiny "registry" that maps each action reference
to the code it resolves to, then move a tag the way the real attacker moved it,
and see which workflow runs the new code. Nothing is fetched or executed; the
"code" is just a label.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "hunting"))
import importlib.util
s = importlib.util.spec_from_file_location("pa", os.path.join(ROOT, "hunting/pin_actions.py"))
pa = importlib.util.module_from_spec(s); s.loader.exec_module(pa)

GOOD_SHA = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"
BAD_SHA  = "0e58ed8671d6b60d0890c21b07f8835ace038e67"

# the registry: what each reference points at, today
registry = {
    "tj-actions/changed-files@v45": GOOD_SHA,          # a tag -> a commit
    f"tj-actions/changed-files@{GOOD_SHA}": GOOD_SHA,   # a SHA -> itself, always
}
code = {GOOD_SHA: "detect changed files (the real action)",
        BAD_SHA:  "dump the runner's memory to the log (the malicious commit)"}

# two workflows, same action, pinned two ways
WORKFLOWS = {
    "pinned by tag  (uses: ...@v45)":  "tj-actions/changed-files@v45",
    f"pinned by SHA (uses: ...@{GOOD_SHA[:7]}...)": f"tj-actions/changed-files@{GOOD_SHA}",
}

def resolve(ref):
    sha = registry.get(ref, ref.split("@", 1)[1])
    return sha, code.get(sha, "unknown")

def main():
    out = ["A moving tag versus a pinned commit", "=" * 44, ""]
    out.append("Before the attack, both workflows run the real action:")
    for label, ref in WORKFLOWS.items():
        sha, what = resolve(ref)
        out.append(f"  {label}")
        out.append(f"      runs {sha[:7]}: {what}")
    out.append("")
    out.append("Now the attacker steals the owner's token and moves the tag v45")
    out.append("to the malicious commit, the way it happened in March 2025:")
    registry["tj-actions/changed-files@v45"] = BAD_SHA
    out.append("")
    for label, ref in WORKFLOWS.items():
        sha, what = resolve(ref)
        flag = "  <-- now runs malicious code" if sha == BAD_SHA else "  <-- unchanged"
        out.append(f"  {label}")
        out.append(f"      runs {sha[:7]}: {what}{flag}")
    out.append("")
    # the scanner's verdict on the two pins
    out.append("What the scanner says about each pin")
    out.append("-" * 44)
    for label, ref in WORKFLOWS.items():
        action, r = ref.rsplit("@", 1)
        pin = pa.classify(r)
        out.append(f"  {label}: {pin}" + (" (can move)" if pin != "sha" else " (immutable)"))
    out.append("")
    out.append("Reading it")
    out.append("-" * 44)
    out.append("The tag is a label the runner looks up every time it starts, so")
    out.append("when the attacker moves it, the next run of the tag-pinned")
    out.append("workflow executes the new code, with your secrets. The SHA names")
    out.append("one commit forever, so moving the tag changes nothing for it. The")
    out.append("fix is to replace every third-party tag with its commit SHA, and")
    out.append("keep the version in a trailing comment for humans.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(HERE, "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
