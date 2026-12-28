#!/usr/bin/env python3
"""The forgery's clean signal is a certificate whose subject is not its
requester. This reads AD CS issuance and Kerberos logon events and flags: a
certificate issued whose subject does not match the requester (minus known
enrolment agents), a privileged account logging on via PKINIT from an unusual
host, and the CA private key exported. The subject mismatch sorts first, because
it is caught at issuance before the certificate is used. It reads JSON and
changes nothing.

  cert_forgery_hunt.py events.json

Input: {"enrolment_agents": ["svc-enroll"], "privileged": ["admin"],
        "events": [
          {"type":"issue","requester":"user7","subject":"admin"},
          {"type":"pkinit","account":"admin","host":"WS-99","usual_hosts":["DC1"]},
          {"type":"ca_key_export"}
        ]}
"""
import argparse, json


def look(data):
    agents = set(data.get("enrolment_agents", []))
    priv = set(data.get("privileged", []))
    hits = []
    for e in data.get("events", []):
        t = e.get("type")
        if t == "issue":
            req, subj = e.get("requester"), e.get("subject")
            if subj and subj != req and req not in agents:
                hits.append({"reason": f"certificate issued to {req} but names {subj} as its subject", "rank": 0})
        elif t == "pkinit":
            acct = e.get("account")
            if acct in priv and e.get("host") not in (e.get("usual_hosts") or []):
                hits.append({"reason": f"privileged account {acct} logged on via PKINIT from {e.get('host','?')}", "rank": 1})
        elif t == "ca_key_export":
            hits.append({"reason": "the CA private key was exported: a golden certificate is possible", "rank": 1})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data)
    for h in hits:
        print(f"!! {h['reason']}")
    if not hits:
        print("   no mismatched certificate, no odd privileged PKINIT, no CA key export")


if __name__ == "__main__":
    main()
