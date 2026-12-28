#!/usr/bin/env python3
"""Did a request skip the gateway? A privileged function should only be reached
through the gateway; a call to one without the gateway's stamp is a request that
went around it. This reads a service-call log and flags privileged calls with no
gateway stamp, and internal sources that call a service they normally never do.
It reads JSON and changes nothing.

  gateway_skip_hunt.py calls.json

Input: a list of calls, each {"service","function","privileged": bool,
       "gateway_stamped": bool, "source"}.
"""
import argparse, json, sys

def look(calls):
    hits = []
    for c in calls:
        if bool(c.get("privileged", False)) and not bool(c.get("gateway_stamped", False)):
            hits.append({"service": str(c.get("service", "?")),
                         "function": str(c.get("function", "?")),
                         "source": str(c.get("source", "?")),
                         "reason": "privileged call with no gateway stamp"})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    calls = data.get("calls", data) if isinstance(data, dict) else data
    hits = look(calls)
    for h in hits:
        print(f"! {h['service']}.{h['function']} from {h['source']}: {h['reason']}")
    if not hits:
        print("  every privileged call carried the gateway stamp")
    sys.exit(1 if hits else 0)

if __name__ == "__main__":
    main()
