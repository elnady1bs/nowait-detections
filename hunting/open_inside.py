#!/usr/bin/env python3
"""If a thief sits in one program of our cluster, which other programs answer him? Reads an export of Kubernetes and gives a list for each namespace. No network.

  kubectl get namespaces,services,pods,networkpolicies,authorizationpolicies.security.istio.io,peerauthentications.security.istio.io -A -o json > inside.json
  open_inside.py inside.json --test staging --test dev

Leave the two Istio names out if you have no Istio. --test: namespaces for tests. A test program that can call production is reported first.
It reads the rules, not the programs. A program that checks its callers by itself looks open here. Ask its owner, and write the answer down.
"""
import argparse, collections, json, sys


def fits(sel, labels):
    """a Kubernetes selector: empty means everybody"""
    sel = sel or {}; ok = all(labels.get(k) == v for k, v in (sel.get("matchLabels") or {}).items())
    for e in sel.get("matchExpressions") or []:
        v = labels.get(e["key"]); o = e["operator"]; ok = ok and {"In": v in (e.get("values") or []), "NotIn": v not in (e.get("values") or []), "Exists": v is not None, "DoesNotExist": v is None}[o]
    return ok


def look(items, tests=()):
    K = collections.defaultdict(list); [K[i["kind"]].append(i) for i in items]; m = lambda i: i["metadata"]; L = lambda i: m(i).get("labels") or {}
    NS = {m(n)["name"]: {**L(n), "kubernetes.io/metadata.name": m(n)["name"]} for n in K["Namespace"]}; out = []
    root = "istio-system"
    for s in K["Service"]:
        ns, sel = m(s)["namespace"], (s.get("spec") or {}).get("selector")
        if not sel or ns.startswith("kube-") or ns == root: continue
        pods = [p for p in K["Pod"] if m(p)["namespace"] == ns and all(L(p).get(k) == v for k, v in sel.items())]; lab = L(pods[0]) if pods else sel
        pol = [p for p in K["NetworkPolicy"] if m(p)["namespace"] == ns and fits(p["spec"].get("podSelector"), lab) and "Ingress" in (p["spec"].get("policyTypes") or ["Ingress"])]
        def reach(src):  # may any program of this namespace come in, by the network rules?
            if not pol: return True
            for p in pol:
                for r in p["spec"].get("ingress") or []:
                    if not r.get("from"): return True
                    for f in r["from"]:
                        if "namespaceSelector" in f and fits(f["namespaceSelector"], NS.get(src, {})): return True
                        if "podSelector" in f and "namespaceSelector" not in f and src == ns: return True
            return False
        auth = [a for a in K["AuthorizationPolicy"] if m(a)["namespace"] in (ns, root) and all(lab.get(k) == v for k, v in (((a.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}).items())]
        allow = [a for a in auth if (a.get("spec") or {}).get("action", "ALLOW") == "ALLOW"]
        named = bool(allow) and all(any((f.get("source") or {}).get(k) for k in ("principals", "serviceAccounts", "namespaces") for f in r.get("from") or [])  for a in allow for r in (a.get("spec") or {}).get("rules") or [])
        wide = [a for a in allow if any(not r.get("from") for r in (a.get("spec") or {}).get("rules") or [])]
        strict = any(((p.get("spec") or {}).get("mtls") or {}).get("mode") == "STRICT" and m(p)["namespace"] in (ns, root) for p in K["PeerAuthentication"])
        who = sorted(x for x in NS if reach(x)); mesh = "names its callers" if named and strict else "names callers, but also accepts calls without a certificate" if named else "a rule without a caller" if wide else "no rule about callers"
        safe = named and strict; bad = [t for t in tests if t in who and ns not in tests and not safe]
        out.append({"service": f"{ns}/{m(s)['name']}", "from": who, "all": bool(NS) and len(who) == len(NS), "callers": mesh, "safe": safe, "tests": bad})
    return sorted(out, key=lambda r: (not r["tests"], r["safe"], not r["all"], r["service"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--test", action="append", default=[]); a = a.parse_args()
    d = json.load(open(a.file, encoding="utf-8-sig")); R = look(d.get("items", []), a.test)
    if not R: sys.exit("No service with a selector in this file.")
    for r in R:
        w = "TEST CAN CALL IT" if r["tests"] else "ok              " if r["safe"] else "OPEN INSIDE     " if r["all"] else "some may call   "
        print(f"{w} {r['service']}: network from {'every namespace' if r['all'] else ', '.join(r['from'][:5]) or 'nobody'}; {r['callers']}")
    n = sum(not r["safe"] for r in R); print(f"\n{len(R)} services, {n} do not name their callers in a rule of the cluster. {sum(bool(r['tests']) for r in R)} can be called from a test namespace.")
    sys.exit(1 if any(r["tests"] or (r["all"] and not r["safe"]) for r in R) else 0)


if __name__ == "__main__":
    main()
