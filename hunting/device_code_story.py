#!/usr/bin/env python3
"""A short code was typed. What came after it? Reads exported sign-in and audit records of Microsoft Entra ID, tells the story of each user,
and prints what must be closed, in order. Works on files only: it signs in nowhere and changes nothing.

  device_code_story.py signins.json audit.json            exports from the portal, Microsoft Graph or Log Analytics
  device_code_story.py *.json --minutes 60                how long after the code a new device is part of the story
"""
import argparse, datetime as dt, json, re, sys

NAME = re.compile(r"^(MH-[0-9A-F]{16}|GraphSpy)", re.I)
BUILD = re.compile(r"10\.0\.19041\.928\b")  # the default of an open research tool. A real, patched computer does not say this
SCRIPT = re.compile(r"python-requests|\bnode\b", re.I)
UPN = re.compile(r"[\w.+'-]+@[\w-]+\.[\w.-]+")
REVOKE = re.compile(r"StsRefreshTokenValidFrom|revoke", re.I)


def low(r): return {k.lower(): v for k, v in r.items()}


def obj(v):
    if isinstance(v, str):
        try: return json.loads(v)
        except ValueError: return {}
    return v or {}


def when(r):
    t = r.get("createddatetime") or r.get("activitydatetime") or r.get("timegenerated") or ""
    t = re.sub(r"(\.\d{6})\d+", r"\1", str(t)).replace("Z", "+00:00")
    try: x = dt.datetime.fromisoformat(t)
    except ValueError: return None
    return x if x.tzinfo else x.replace(tzinfo=dt.timezone.utc)


def rows(path):
    t = open(path, encoding="utf-8-sig").read()
    try: d = json.loads(t)
    except ValueError: d = [json.loads(x) for x in t.splitlines() if x.strip()]
    return d.get("value", [d]) if isinstance(d, dict) else d


def read(records):
    """One simple event for each record that matters: (time, user, kind, text, extra)."""
    out, bad = [], 0
    for raw in records:
        r = low(raw); t, text = when(r), json.dumps(raw)
        if t is None: bad += 1; continue
        op = str(r.get("activitydisplayname") or r.get("operationname") or "")
        if "appdisplayname" in r or "authenticationprotocol" in r:
            st = obj(r.get("status")); code = r.get("resulttype", st.get("errorCode", 0) if isinstance(st, dict) else 0)
            if str(code) not in ("0", ""): continue
            dev = obj(r.get("devicedetail")); proto = str(r.get("authenticationprotocol") or "") + str(r.get("originaltransfermethod") or "")
            u = str(r.get("userprincipalname") or "?").lower(); app = r.get("appdisplayname") or "?"; ip = r.get("ipaddress") or "?"
            if re.search(r"device\s*code", proto, re.I): out.append((t, u, "code", f"signed in with a short code, app {app}, from {ip}", {}))
            elif dev.get("displayName"): out.append((t, u, "device", f"sign-in by the device {dev['displayName']}, app {app}, from {ip}", {"name": dev["displayName"]}))
            continue
        users = [x.lower() for x in UPN.findall(text)]; u = users[0] if users else "?"
        if re.search(r"^(add|register) device$|add registered (owner|users) to device", op, re.I):
            names = [x.get("displayName") for x in obj(r.get("targetresources")) or [] if isinstance(x, dict) and (x.get("displayName") and not UPN.fullmatch(x["displayName"]))]
            why = [w for w, hit in (("the name is from a known tool", any(NAME.search(n) for n in names)), ("the Windows build is the default of a tool", BUILD.search(text)), ("a script made it", SCRIPT.search(text))) if hit]
            out.append((t, u, "new", f"new device {', '.join(dict.fromkeys(names)) or '?'}" + (f"  <- {'; '.join(why)}" if why else ""), {"names": names, "why": why}))
        elif re.search(r"windows hello for business|user registered security info|add passkey|fido2", op, re.I): out.append((t, u, "key", f"new way to sign in: {op}", {}))
        elif re.search(r"consent to application|delegated permission grant", op, re.I): out.append((t, u, "app", f"an app got access: {op}", {}))
        elif REVOKE.search(op): out.append((t, u, "revoke", "sessions were ended", {}))
        elif re.search(r"(reset|change).*password", op, re.I): out.append((t, u, "password", "new password", {}))
        elif re.search(r"^delete device$", op, re.I): out.append((t, u, "gone", "a device was deleted", {"names": [x.get("displayName") for x in obj(r.get("targetresources")) or [] if isinstance(x, dict)]}))
    return sorted(out, key=lambda e: e[0]), bad


def stories(events, minutes=60):
    res = {}
    for u in dict.fromkeys(e[1] for e in events):
        ev = [e for e in events if e[1] == u]; codes = [e[0] for e in ev if e[2] == "code"]; lim = dt.timedelta(minutes=minutes)
        near = lambda t: any(dt.timedelta(0) <= t - c <= lim for c in codes)
        new = [e for e in ev if e[2] == "new" and (near(e[0]) or e[4]["why"])]
        if not codes and not new: continue
        names = {n for e in new for n in e[4]["names"]}; closed = {n for e in events if e[2] == "gone" for n in e[4]["names"]}
        first = min([*codes, *[e[0] for e in new]]); keys = [e for e in ev if e[2] == "key" and e[0] >= first]; apps = [e for e in ev if e[2] == "app" and e[0] >= first]
        rev = [e[0] for e in ev if e[2] == "revoke"]; back = [e for e in ev if e[2] == "device" and e[4]["name"] in names and rev and e[0] > rev[0]]
        line = [e for e in ev if e[0] >= first and (e[2] != "device" or e[4]["name"] in names)]
        todo = [f"delete the device {n}" for n in sorted(names - closed)] + (["remove the new way to sign in"] if keys else []) + (["remove the app and its rights"] if apps else []) + ["end all sessions", "then give a new password", "look at the mail rules and at the sent mail", "tomorrow: does anything still sign in?"]
        res[u] = {"line": line, "todo": todo, "back": back, "devices": sorted(names - closed), "sure": bool(new)}
    return res


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("files", nargs="+"); a.add_argument("--minutes", type=int, default=60); a = a.parse_args()
    ev, bad = read([r for f in a.files for r in rows(f)]); st = stories(ev, a.minutes)
    for u, s in sorted(st.items(), key=lambda x: -x[1]["sure"]):
        print(f"\n{'ACT NOW' if s['sure'] else 'ASK'}  {u}"); seen = 0
        for e in s["line"]:
            if e[2] == "device": seen += 1
            if e[2] != "device" or seen <= 3: print(f"  {e[0]:%Y-%m-%d %H:%M:%S}  {e[3]}")
        if seen > 3: print(f"  ... and {seen - 3} more sign-ins by this device")
        if s["back"]: print("  THE DEVICE CAME BACK after the sessions were ended.")
        if s["sure"]: print("  Close in this order: " + "; ".join(f"{i}. {t}" for i, t in enumerate(s["todo"], 1)))
    print(f"\n{len(ev)} records used, {len(st)} users with a story." + (f" {bad} records without a time were skipped." if bad else "") + (" An empty result can also mean a wrong export: look for one normal sign-in in it first." if not st else ""))
    sys.exit(1 if any(s["sure"] for s in st.values()) else 0)


if __name__ == "__main__":
    main()
