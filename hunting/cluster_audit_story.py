#!/usr/bin/env python3
"""What did the token of one pod do in our cluster? Reads the Kubernetes audit log (one JSON event in each line) and tells the story of each service account. No network.

  cluster_audit_story.py audit.log --since 2026-12-01

Works with a file from the API server, and with an export of CloudWatch or Log Analytics if each line is one event. Accounts of kube-system are left out, --system shows them.
Without request bodies in the log, "started a pod with the disk of the node" cannot be seen. The script says so.
"""
import argparse, json, sys

ASK = ("selfsubjectrulesreviews", "selfsubjectaccessreviews")


def spec(e):
    o = e.get("requestObject") or {}; s = o.get("spec") or {}; s = (s.get("jobTemplate") or {}).get("spec") or s; return (s.get("template") or {}).get("spec") or s


def host(s):
    c = (s.get("containers") or []) + (s.get("initContainers") or [])
    return ["privileged"] * any((x.get("securityContext") or {}).get("privileged") for x in c) + [f"disk {v['hostPath'].get('path')}" for v in s.get("volumes") or [] if v.get("hostPath")] + [k for k in ("hostNetwork", "hostPID", "hostIPC") if s.get(k)]


def read(path):
    for l in open(path, encoding="utf-8-sig"):
        try: e = json.loads(l)
        except ValueError: continue
        if e.get("kind") == "Event" and e.get("stage", "ResponseComplete") == "ResponseComplete": yield e


def stories(events, since="", system=False):
    out = {}
    for e in events:
        u = e.get("user") or {}; who = u.get("username", ""); t = e.get("requestReceivedTimestamp", "")
        if not who.startswith("system:serviceaccount:") or t < since or (who.startswith("system:serviceaccount:kube-system:") and not system): continue
        s = out.setdefault(who.split(":", 2)[2].replace(":", "/"), {"line": [], "asked": 0, "refused": 0, "secrets": 0, "host": [], "lent": [], "ips": set(), "pods": set(), "tools": set(), "bodies": False, "wrote": 0})
        o = e.get("objectRef") or {}; r, v = o.get("resource"), e.get("verb"); code = (e.get("responseStatus") or {}).get("code", 0); ok = code < 400
        s["ips"] |= set(e.get("sourceIPs") or []); s["pods"] |= set((u.get("extra") or {}).get("authentication.kubernetes.io/pod-name") or []); s["tools"].add(e.get("userAgent", "?").split("/")[0].split(" ")[0]); s["refused"] += code == 403
        say = lambda x: s["line"].append((t[:19].replace("T", " "), x))
        if r in ASK: s["asked"] += 1; say("asked what it is allowed to do")
        elif r == "secrets" and v in ("get", "list", "watch"):
            if ok: s["secrets"] += 1; say(f"read {'the secret ' + o['name'] if o.get('name') else 'all secrets'} in {o.get('namespace') or 'the whole cluster'}")
            else: say("wanted to read secrets, refused")
        elif v == "create" and r in ("pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs") and not o.get("subresource"):
            b = spec(e); s["bodies"] |= bool(b); s["wrote"] += ok; h = host(b); acc = b.get("serviceAccountName"); mine = who.split(":")[3]; place = f"{o.get('namespace')}/{o.get('name') or (e.get('requestObject') or {}).get('metadata', {}).get('name', '?')}"
            say(f"{'started' if ok else 'wanted to start'} {r[:-1]} {place}" + (f" with {', '.join(h)}" if h else "") + (f" as the account {acc}" if acc and acc != mine else "") + ("" if ok else ", refused"))
            if ok and h: s["host"].append(place)
            if ok and acc and acc != mine: s["lent"].append((place, f"{o.get('namespace')}/{acc}"))
        elif r == "serviceaccounts" and o.get("subresource") == "token" and ok: s["lent"].append((None, f"{o.get('namespace')}/{o.get('name')}")); say(f"asked for a token of {o.get('namespace')}/{o.get('name')}")
        elif o.get("subresource") in ("exec", "attach") and ok: say(f"opened a shell in {o.get('namespace')}/{o.get('name')}"); s["wrote"] += 1
    for s in out.values(): s["sure"] = bool(s["host"] or (s["asked"] and (s["lent"] or s["secrets"])))
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--since", default=""); a.add_argument("--system", action="store_true"); a = a.parse_args()
    S = stories(read(a.file), a.since, a.system); hit = 0
    for n, s in sorted(S.items(), key=lambda x: -x[1]["sure"]):
        if not (s["sure"] or s["asked"] or s["host"] or s["lent"]): continue
        hit |= s["sure"]; print(f"{'ACT NOW' if s['sure'] else 'ASK    '} {n}" + (f", token of the pod {', '.join(sorted(s['pods'])[:3])}" if s["pods"] else "") + f", from {', '.join(sorted(s['ips'])[:3])}, with {', '.join(sorted(s['tools'])[:3])}")
        for t, x in s["line"][:25]: print(f"  {t}  {x}")
        if len(s["line"]) > 25: print(f"  and {len(s['line']) - 25} more lines")
        if s["refused"]: print(f"  refused {s['refused']} time{'s' * (s['refused'] > 1)}")
        if s["wrote"] and not s["bodies"]: print("  The log has no request bodies, so we cannot see what these pods could do. Look at the pods themselves.")
        if s["sure"]:
            todo = (["copy the logs, then cut the network of the node" if s["host"] else "copy the logs of the pod"]) + [f"delete {p}" for p in dict.fromkeys(s["host"] + [p for p, _ in s["lent"] if p])] + [f"take the rights away from {x}" for x in dict.fromkeys([n] + [x for _, x in s["lent"]])] + (["replace the node, and treat each token on it as stolen, and its cloud keys too"] if s["host"] else []) + (["change the secrets that were read"] if s["secrets"] or s["lent"] else [])
            print("  In this order: " + "; ".join(f"{i}. {x}" for i, x in enumerate(todo, 1)) + ".")
    if not any(s["asked"] or s["host"] or s["lent"] for s in S.values()): print("Nothing stands out. Check that the audit log is switched on and has events of service accounts.")
    sys.exit(1 if hit else 0)


if __name__ == "__main__":
    main()
