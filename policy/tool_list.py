#!/usr/bin/env python3
"""One list of approved tool servers, and the settings that follow from it. Refuses an entry without an owner, a fixed version or an end date.

  tool_list.py policy/approved.example.json                 managed settings for Claude Code, on the screen
  tool_list.py policy/approved.example.json --found f.json  compare with the output of mcp_inventory.py --json
"""
import argparse, datetime, importlib.util, json, pathlib, sys

_s = importlib.util.spec_from_file_location("inv", pathlib.Path(__file__).parent.parent / "hunting/mcp_inventory.py"); inv = importlib.util.module_from_spec(_s); _s.loader.exec_module(inv)


def check(rows, today):
    bad = []
    for r in rows:
        n = r.get("name", "?")
        for k in ("name", "owner", "why", "until"):
            if not r.get(k): bad.append(f"{n}: no {k}")
        if r.get("until") and datetime.date.fromisoformat(r["until"]) < today: bad.append(f"{n}: ended on {r['until']}, ask {r.get('owner', 'the owner')}")
        if bool(r.get("command")) == bool(r.get("url")): bad.append(f"{n}: one of command or url")
        elif r.get("command"):
            state, what = inv.judge({"command": r["command"][0], "args": r["command"][1:]})
            if state == "CHANGES": bad.append(f"{n}: {what}")
        elif "*" in r["url"].split("/")[2] or not r["url"].startswith("https://"): bad.append(f"{n}: the address must name one host, with https")
    return bad


def settings(rows):
    return {"allowManagedMcpServersOnly": True, "allowedMcpServers": [{"serverCommand": r["command"]} if r.get("command") else {"serverUrl": r["url"]} for r in rows]}


def unknown(rows, found):
    ok = {inv.judge({"command": r["command"][0], "args": r["command"][1:]} if r.get("command") else {"url": r["url"]}) for r in rows}
    return [f for f in found if (f["state"], f["what"]) not in ok]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("list"); a.add_argument("--found"); a = a.parse_args()
    rows = json.load(open(a.list, encoding="utf-8")); bad = check(rows, datetime.date.today())
    if bad: print("\n".join("NO   " + b for b in bad), file=sys.stderr); sys.exit(1)
    if not a.found: return print(json.dumps(settings(rows), indent=2))
    new = unknown(rows, json.load(open(a.found, encoding="utf-8")))
    for f in new: print(f"NOT ON THE LIST  {f['name']}: {f['what']}\n                 {f['file']}")
    sys.exit(1 if new else 0)


if __name__ == "__main__":
    main()
