#!/usr/bin/env python3
"""Lists addresses inside Word, PowerPoint and Excel files that point outside, and marks the ones that load by themselves.

A document written by an assistant can carry company data in such an address. Never opens a link, never changes a file.
Usage: python3 find_outside_links.py FOLDER_OR_FILE... [--ours example.com,example.sharepoint.com]
"""
import argparse
import pathlib
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile

KINDS = {".docx", ".docm", ".dotx", ".pptx", ".pptm", ".potx", ".xlsx", ".xlsm", ".xltx"}
# These open without a click in at least one program. A hyperlink waits for a person.
LOADS = {"image", "attachedtemplate", "oleobject", "externallinkpath", "frame", "video", "audio", "media", "subdocument"}
MAX = 5_000_000


def is_ours(host, ours):
    return any(host == o or host.endswith("." + o) for o in ours)


def carries_data(url):
    """A long value in the address. A guess, not a proof."""
    u = urllib.parse.urlsplit(url)
    parts = [v for _, v in urllib.parse.parse_qsl(u.query)] + u.path.split("/")
    return len(u.query) > 80 or any(len(p) > 40 and re.search(r"\d|%|=|[A-Z]", p) for p in parts)


def scan(path, ours=()):
    out = []
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if not info.filename.endswith(".rels") or info.file_size > MAX: continue
            raw = z.read(info)
            if b"<!DOCTYPE" in raw: raise ValueError("a document type in a .rels file")
            for r in ET.fromstring(raw):
                url, kind = r.get("Target", ""), r.get("Type", "").rsplit("/", 1)[-1].lower()
                host = (urllib.parse.urlsplit(url).hostname or "").lower()
                if r.get("TargetMode") != "External" or not re.match(r"(?i)https?:|\\\\|file:", url) or (host and is_ours(host, ours)): continue
                out.append({"file": str(path), "kind": kind, "loads": kind in LOADS, "data": carries_data(url), "host": host, "url": url})
    return out


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("paths", nargs="+"), a.add_argument("--ours", default="")
    a = a.parse_args(argv)
    ours, found = [o.strip().lower() for o in a.ours.split(",") if o.strip()], 0
    for p in map(pathlib.Path, a.paths):
        for f in sorted(p.rglob("*")) if p.is_dir() else [p]:
            if f.suffix.lower() not in KINDS or f.name.startswith("~$"): continue
            try: rows = scan(f, ours)
            except (zipfile.BadZipFile, ET.ParseError, ValueError, OSError) as e:
                print(f"cannot read  {f}: {e}", file=sys.stderr)
                continue
            for r in sorted(rows, key=lambda r: (not r["loads"], not r["data"])):
                word = "LOADS ITSELF" if r["loads"] else "needs a click"
                print(f"{word}{' + long value' if r['data'] else ''}  {r['file']}  {r['kind']}  {r['url'][:160]}")
                found += r["loads"]
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
