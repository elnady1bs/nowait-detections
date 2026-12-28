#!/usr/bin/env python3
"""Which of our policies can pass any role to a service? iam:PassRole lets a
principal hand an IAM role to an AWS service; on Resource "*" it can hand ANY role,
including admin, which with a service-create action is a privilege-escalation
skeleton key. This reads IAM policies and flags the dangerous PassRole grants. It
reads JSON and changes nothing.

  passrole_scope.py policies.json
  passrole_scope.py policies.json --gate     exit 1 on a Resource-* PassRole

A policy file is a list of {"name": ..., "statements": [{"Effect","Action","Resource","Condition"}]}.
The safe shape: PassRole on specific role ARNs, with an iam:PassedToService condition.
"""
import argparse, json, sys

CREATE_ACTIONS = ("lambda:createfunction", "ec2:runinstances", "glue:createjob",
                  "ecs:registertaskdefinition", "sagemaker:createtrainingjob",
                  "datapipeline:createpipeline")

def _as_list(x):
    return x if isinstance(x, list) else [x]

def grade(pol):
    flags = []
    has_passrole_star = False
    create_acts = set()
    for st in pol.get("statements", []):
        if str(st.get("Effect", "Allow")).lower() != "allow":
            continue
        actions = {str(a).lower() for a in _as_list(st.get("Action", []))}
        res = [str(r) for r in _as_list(st.get("Resource", []))]
        cond = st.get("Condition") or {}
        if any(a in ("iam:passrole", "iam:*", "*") for a in actions):
            star = any(r == "*" or r.endswith(":role/*") or r.endswith("*") for r in res)
            scoped_to_service = any("iam:PassedToService" in str(k) for k in cond)
            if star and not scoped_to_service:
                has_passrole_star = True
                flags.append("iam:PassRole on Resource * (can pass any role)")
        create_acts |= {a for a in actions if a in CREATE_ACTIONS or a == "*"}
    if has_passrole_star and create_acts:
        flags.append(f"...plus a service-create action ({', '.join(sorted(create_acts))}): escalation path")
    return {"name": pol.get("name", "?"), "flags": flags, "escalates": has_passrole_star and bool(create_acts)}

def scan(policies):
    return [grade(p) for p in policies]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    policies = data.get("policies", data) if isinstance(data, dict) else data
    rows = scan(policies); bad = 0
    for r in rows:
        if r["flags"]:
            for f in r["flags"]:
                print(f"! {r['name']}: {f}")
            if r["escalates"]:
                bad += 1
        else:
            print(f"  {r['name']}: PassRole is scoped or absent")
    if a.gate and bad:
        print(f"\n{bad} policy(ies) can pass any role into a service they can create.")
        sys.exit(1)

if __name__ == "__main__":
    main()
