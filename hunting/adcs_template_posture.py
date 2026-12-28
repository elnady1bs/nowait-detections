#!/usr/bin/env python3
"""Can a user mint a certificate that names the admin? AD CS templates decide,
and one combination (ESC1) is a master key: logon-capable, broadly enrollable,
and the requester supplies the subject name. This reads a description of the
templates and flags the dangerous ones, plus a CA whose private key is
exportable (the golden-certificate risk) and auditing left off. An ESC1 template
sorts first. It reads JSON and changes nothing.

  adcs_template_posture.py adcs.json
  adcs_template_posture.py adcs.json --gate   exit 1 if a user could forge an admin certificate

Input: {"ca_key_exportable": bool, "issuance_auditing": bool,
        "templates": [{"name","client_auth": bool,"any_user_enroll": bool,
                       "requester_supplies_subject": bool,"manager_approval": bool}]}
"""
import argparse, json, sys

ESC1 = "ESC1"


def scan(data):
    flags = []
    for t in data.get("templates", []):
        name = t.get("name", "?")
        if (t.get("client_auth") and t.get("any_user_enroll")
                and t.get("requester_supplies_subject") and not t.get("manager_approval")):
            flags.append(f"template {name} is {ESC1}: logon-capable, any user may enrol, requester names the subject")
        elif t.get("client_auth") and t.get("requester_supplies_subject"):
            flags.append(f"template {name} lets the requester name the subject on a logon certificate")
    if data.get("ca_key_exportable", False):
        flags.append("the CA private key is exportable: a golden certificate is possible")
    if not data.get("issuance_auditing", False):
        flags.append("issuance auditing is off: a forged certificate leaves no visible mismatch")
    flags.sort(key=lambda f: 0 if ESC1 in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if ESC1 in f else "!  ") + f)
    if not flags:
        print("   no template lets a requester name the subject on a logon cert; CA key protected; auditing on")
    if a.gate and flags:
        print(f"\n{len(flags)} certificate gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
