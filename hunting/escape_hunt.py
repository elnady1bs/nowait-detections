#!/usr/bin/env python3
"""The escape leaves no exploit, only actions in the wrong place. This reads
cluster run-time events and flags the three: a container process appearing on a
node outside its namespace (the escape), a pod reading service-account tokens
that are not its own (the looting), and a privileged pod or DaemonSet created by
an identity outside the deploy pipeline (the spread). The spread sorts first,
because a privileged DaemonSet is attacker persistence across the fleet. Known
node agents and the deploy pipeline are passed. It reads JSON and changes nothing.

  escape_hunt.py events.json

Input: {"known_agents": ["kube-system/node-agent"], "pipeline": ["ci-deployer"],
        "events": [
          {"type":"host_process","pod":"app/web-1","on_node":true},
          {"type":"token_read","pod":"app/web-1","token_owner":"db/reader"},
          {"type":"deploy","kind":"DaemonSet","privileged":true,"by":"node:ip-10-0-1-5"}
        ]}
"""
import argparse, json


def look(events, known_agents=(), pipeline=()):
    agents, pipe = set(known_agents), set(pipeline)
    hits = []
    for e in events:
        t = e.get("type")
        if t == "deploy" and e.get("privileged"):
            if e.get("by") not in pipe:
                hits.append({"reason": f"privileged {e.get('kind','pod')} created by {e.get('by','?')}, not the deploy pipeline",
                             "rank": 0})
        elif t == "host_process" and e.get("on_node"):
            if e.get("pod") not in agents:
                hits.append({"reason": f"container process from {e.get('pod','?')} is running on the node",
                             "rank": 1})
        elif t == "token_read":
            if e.get("token_owner") and e.get("token_owner") != e.get("pod"):
                hits.append({"reason": f"{e.get('pod','?')} read a token owned by {e.get('token_owner')}",
                             "rank": 2})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data.get("events", []), data.get("known_agents", []), data.get("pipeline", []))
    for h in hits:
        print(f"!! {h['reason']}")
    if not hits:
        print("   no escape, no cross-pod token read, no off-pipeline privileged deploy")


if __name__ == "__main__":
    main()
