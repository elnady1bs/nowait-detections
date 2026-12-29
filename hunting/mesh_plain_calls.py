#!/usr/bin/env python3
"""Who still talks to our services without encryption, and which services would accept it? For a mesh with Istio. It reads files and changes nothing.

  kubectl get peerauthentications -A -o json > policy.json
  mesh_plain_calls.py policy.json [--calls calls.json] [--root istio-system]

calls.json is the answer of Prometheus to this question:
  sum by (source_workload, source_workload_namespace, destination_service_name, destination_service_namespace, connection_security_policy) (increase(istio_requests_total{reporter="destination"}[7d]))
A mesh without any policy accepts both. That is the default of Istio."""
import argparse, json, sys


def policies(objects, root="istio-system"):
    out, mesh = [], "PERMISSIVE"
    for p in objects.get("items", []):
        ns, spec = p["metadata"]["namespace"], p.get("spec", {}); mode = (spec.get("mtls") or {}).get("mode", "UNSET"); one = bool(spec.get("selector"))
        if ns == root and not one: mesh = mode if mode != "UNSET" else mesh
        if mode in ("PERMISSIVE", "DISABLE"): out.append(f"{ns}/{p['metadata']['name']}: {'one workload' if one else 'the whole mesh' if ns == root else 'the namespace'} accepts plain calls ({mode})")
        out += [f"{ns}/{p['metadata']['name']}: port {k} accepts plain calls ({v.get('mode')})" for k, v in (spec.get("portLevelMtls") or {}).items() if v.get("mode") in ("PERMISSIVE", "DISABLE")]
    if mesh != "STRICT": out.insert(0, f"the mesh as a whole is not strict ({mesh}): each namespace without its own rule accepts plain calls")
    return out


def plain(answer):
    out = []
    for r in answer.get("data", {}).get("result", []):
        m, n = r["metric"], float(r["value"][1])
        if m.get("connection_security_policy") != "mutual_tls" and n > 0: out.append((n, f"{m.get('source_workload', 'unknown')} -> {m.get('destination_service_namespace', '?')}/{m.get('destination_service_name', '?')}: {n:.0f} plain calls"))
    return [t for _, t in sorted(out, reverse=True)]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("policy"); a.add_argument("--calls"); a.add_argument("--root", default="istio-system"); a.add_argument("--gate", action="store_true"); a = a.parse_args()
    f = policies(json.load(open(a.policy)), a.root); c = plain(json.load(open(a.calls))) if a.calls else []
    for x in f: print("!! " + x)
    for x in c: print("!  " + x)
    if not f and not c: print("   every service asks for a certificate" + (", and every call had one" if a.calls else ""))
    return 1 if a.gate and (f or c) else 0


if __name__ == "__main__": sys.exit(main())
