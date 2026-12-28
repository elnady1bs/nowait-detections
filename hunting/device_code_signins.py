#!/usr/bin/env python3
"""Did someone complete a device code lure? A device code sign-in is rare in most
tenants and leaves a distinct mark in the Entra sign-in log. This reads sign-in
and audit events and flags device code sign-ins from an unexpected location, and a
new device registration soon after one. It reads JSON and changes nothing.

  device_code_signins.py signins.json --trusted US,GB
  device_code_signins.py signins.json

Input: a list of events, each {"user","auth_method","country","event":"signin"|
       "device_registered","time"}. auth_method 'device_code' marks the flow.
"""
import argparse, json, sys

def _is_device_code(e):
    return str(e.get("auth_method") or e.get("authenticationMethod") or "").lower().replace(" ", "_") == "device_code"

def look(events, trusted=None):
    trusted = {str(t).upper() for t in (trusted or [])}
    hits = []
    dc_users = set()
    for e in events:
        user = str(e.get("user", "?"))
        ev = str(e.get("event", "signin")).lower()
        if ev == "signin" and _is_device_code(e):
            dc_users.add(user)
            country = str(e.get("country", "")).upper()
            if trusted and country and country not in trusted:
                hits.append({"user": user, "reason": f"device code sign-in from {country} (outside trusted set)"})
            elif not trusted:
                hits.append({"user": user, "reason": "device code sign-in (review: rare in most tenants)"})
        if ev == "device_registered" and user in dc_users:
            hits.append({"user": user, "reason": "new device registered soon after a device code sign-in"})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--trusted", default="")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    trusted = [x for x in a.trusted.split(",") if x]
    hits = look(events, trusted)
    for h in hits:
        print(f"! {h['user']}: {h['reason']}")
    if not hits:
        print("  no device code sign-in of concern in this log")
    sys.exit(1 if hits else 0)

if __name__ == "__main__":
    main()
