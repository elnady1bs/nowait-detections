#!/usr/bin/env python3
"""Does the image you run match the image you signed? Signing a digest but
deploying a movable tag signs one image and can run another. This reads a
description of the deploy, admission, and registry setup and flags the gaps:
deploying by a movable tag instead of an immutable digest, admission checking
only that a signature exists instead of verifying the exact signed digest,
mutable registry tags, and no alert on a running digest that differs from the
signed one. The deploy-by-tag gap sorts first. It reads JSON and changes nothing.

  image_trust_posture.py setup.json
  image_trust_posture.py setup.json --gate   exit 1 if a moved tag could run a swapped image

Input: {"deploys_by_tag": bool, "admission_checks_signed_digest": bool,
        "tags_immutable": bool, "alert_on_digest_mismatch": bool}
"""
import argparse, json, sys

TAG = "deploys by a movable tag"


def scan(c):
    flags = []
    if c.get("deploys_by_tag", False):
        flags.append(f"the cluster {TAG}: a moved tag changes what runs")
    if not c.get("admission_checks_signed_digest", False):
        flags.append("admission checks that a signature exists, not that the running digest is the signed one")
    if not c.get("tags_immutable", False):
        flags.append("registry tags are mutable: a tag can be repointed to a new image")
    if not c.get("alert_on_digest_mismatch", False):
        flags.append("no alert when a running digest differs from the signed one: a swap is not seen")
    flags.sort(key=lambda f: 0 if TAG in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if TAG in f else "!  ") + f)
    if not flags:
        print("   deploys by digest, admission verifies the signed digest, tags immutable, mismatch alerted")
    if a.gate and flags:
        print(f"\n{len(flags)} image-trust gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
