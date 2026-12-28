#!/usr/bin/env python3
"""If a thief sits in this pod, what does he have? Reads one export of a Kubernetes cluster. No network, changes nothing, needs no secret.

  kubectl get pods,serviceaccounts,namespaces,roles,rolebindings,clusterroles,clusterrolebindings -A -o json > cluster.json
  pod_reach.py cluster.json

For each pod: does it carry a token, what may the token do, and which stronger tokens lie on the same node.
It understands the usual rights (RBAC). Rights from the cloud, such as access entries of EKS, are not in this export.
"""
import argparse, json, sys

STRONG = [("everything", "*", "*", "*"), ("reads secrets", "", "secrets", "get list watch"), ("starts pods", "", "pods", "create"), ("starts pods with deployments and jobs", "apps batch", "deployments daemonsets statefulsets replicasets jobs cronjobs", "create patch update"), ("opens a shell in pods", "", "pods/exec", "create get"), ("asks for tokens of others", "", "serviceaccounts/token", "create"), ("talks to the node directly", "", "nodes/proxy", "get create"), ("gives rights to others", "rbac.authorization.k8s.io", "roles clusterroles rolebindings clusterrolebindings", "create patch update bind escalate")]
BAD_HOST = ("hostNetwork", "hostPID", "hostIPC")


def grants(rules, group, res, verbs):
    for r in rules:
        g, x, v = r.get("apiGroups") or [], r.get("resources") or [], r.get("verbs") or []
        if group == "*":
            if "*" in g and "*" in x and "*" in v: return "all"
            continue
        if ("*" in g or set(group.split() or [""]) & set(g)) and ("*" in x or set(res.split()) & set(x)) and ("*" in v or set(verbs.split()) & set(v)): return "named" if r.get("resourceNames") else "all"
    return ""


def look(items):
    K = {}
    for i in items: K.setdefault(i["kind"], []).append(i)
    name = lambda i: i["metadata"]["name"]; ns = lambda i: i["metadata"].get("namespace")
    roles = {(None, name(r)): r.get("rules") or [] for r in K.get("ClusterRole", [])} | {(ns(r), name(r)): r.get("rules") or [] for r in K.get("Role", [])}
    has = {}  # (namespace, account) -> [(where, rules)]
    for b in K.get("ClusterRoleBinding", []) + K.get("RoleBinding", []):
        rules = roles.get((None if b["roleRef"]["kind"] == "ClusterRole" else ns(b), b["roleRef"]["name"]), [])
        for s in b.get("subjects") or []:
            if s["kind"] == "ServiceAccount": who = [(s.get("namespace") or ns(b), s["name"])]
            elif s["kind"] == "Group" and s["name"] in ("system:serviceaccounts", "system:authenticated"): who = [(ns(a), name(a)) for a in K.get("ServiceAccount", [])]
            elif s["kind"] == "Group" and s["name"].startswith("system:serviceaccounts:"): who = [(ns(a), name(a)) for a in K.get("ServiceAccount", []) if ns(a) == s["name"].split(":", 2)[2]]
            else: who = []
            for w in who: has.setdefault(w, []).append((ns(b) if b["kind"] == "RoleBinding" else None, rules))
    level = {name(n): (n["metadata"].get("labels") or {}).get("pod-security.kubernetes.io/enforce", "privileged") for n in K.get("Namespace", [])}
    auto = {(ns(a), name(a)): a.get("automountServiceAccountToken") for a in K.get("ServiceAccount", [])}
    def rights(w): return sorted({(n, where or "the whole cluster") for where, rules in has.get(w, []) for n, g, r, v in STRONG if grants(rules, g, r, v) == "all"})
    rows = []
    for p in K.get("Pod", []):
        if (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"): continue
        s = p["spec"]; w = (ns(p), s.get("serviceAccountName") or "default"); wants = s.get("automountServiceAccountToken"); wants = auto.get(w) if wants is None else wants
        token = wants is not False or any("serviceAccountToken" in x for v in s.get("volumes") or [] for x in (v.get("projected") or {}).get("sources") or [])
        r = rights(w) if token else []; host = [h for h in BAD_HOST if s.get(h)] + ["privileged"] * any((c.get("securityContext") or {}).get("privileged") for c in s["containers"] + (s.get("initContainers") or [])) + [f"disk of the node: {v['hostPath']['path']}" for v in s.get("volumes") or [] if v.get("hostPath")]
        ways = []
        for n, where in r:
            if n.startswith("starts pods"):
                spaces = list(level) if where == "the whole cluster" else [where]
                if any(level.get(x, "privileged") == "privileged" for x in spaces): ways.append("to the node: it may start a pod with the disk of the node")
                best = sorted({f"{b[0]}/{b[1]}" for b in has if b[0] in spaces and b != w and any(x[1] == "the whole cluster" for x in rights(b))}); ways += [f"to a stronger account: {b}" for b in best[:5]]
        rows.append({"pod": f"{ns(p)}/{name(p)}", "account": w[1], "token": token, "rights": r, "host": host, "ways": sorted(set(ways)), "node": s.get("nodeName")})
    for x in rows: x["neighbours"] = sorted({y["pod"] for y in rows if y is not x and x["node"] and y["node"] == x["node"] and y["token"] and any(r[1] == "the whole cluster" for r in y["rights"]) and y["pod"] != x["pod"]})
    return sorted(rows, key=lambda x: (-(3 * bool(x["ways"]) + 2 * any(r[1] == "the whole cluster" for r in x["rights"]) + bool(x["host"]) + 0.5 * bool(x["rights"])), x["pod"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--all", action="store_true"); a.add_argument("--system", action="store_true", help="also the pods of kube-system"); a = a.parse_args()
    d = json.load(open(a.file, encoding="utf-8-sig")); rows = look(d.get("items", d)); rows = rows if a.system else [x for x in rows if not x["pod"].startswith("kube-system/")]; bad = 0
    for x in rows:
        loud = x["ways"] or x["rights"] or x["host"]
        if not loud and not a.all: continue
        bad += bool(loud); print(f"{'OPEN ' if x['ways'] else 'LOOK ' if loud else 'small'} {x['pod']}  account {x['account']}" + ("" if x["token"] else ", no token"))
        for n, where in x["rights"]: print(f"        {n} in {where}")
        for w in x["ways"]: print(f"        way {w}")
        if x["host"]: print("        already close to the node: " + ", ".join(x["host"]))
        if loud and x["neighbours"]: print(f"        same node as {', '.join(x['neighbours'][:4])}: who takes the node takes their tokens")
    idle = sum(x["token"] and not x["rights"] for x in rows); print(f"\n{len(rows)} pods. {idle} carry a token that can do nothing special: most of them do not need it."); sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
