#!/usr/bin/env python3
"""Which of our pods ask for the host? A pod spec can request the one thing that
turns a container into a shell on the node: the host filesystem, the host's
process space, the privileged flag, or a capability like SYS_ADMIN. This reads
pod and workload manifests and flags any that ask for host access. It reads YAML
or JSON and runs nothing.

  pod_can_escape.py deploy.yaml pod.json ...
  pod_can_escape.py manifests/ --gate      exit 1 if any workload can reach the host

The kubelet grants what the spec asks for, so a spec that mounts the node's root,
or runs privileged, is already a request to own the machine under it.
"""
import argparse, json, os, re, sys

SENSITIVE_PATHS = ("/", "/proc", "/root", "/var", "/var/run", "/var/run/docker.sock",
                   "/var/run/crio/crio.sock", "/var/lib/kubelet", "/etc", "/dev")
DANGEROUS_CAPS = ("SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "ALL")

def _load(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    try:
        import yaml  # pyyaml is in the repo deps
        return [d for d in yaml.safe_load_all(text) if d]
    except Exception:
        try:
            return [json.loads(text)]
        except Exception:
            return []

def _pod_spec(doc):
    """Return the pod spec from a Pod or a workload (Deployment, DaemonSet, ...)."""
    if not isinstance(doc, dict):
        return None
    spec = doc.get("spec", {})
    if "template" in spec and isinstance(spec["template"], dict):
        return spec["template"].get("spec", {})
    return spec

def findings(doc):
    out = []
    spec = _pod_spec(doc)
    if not isinstance(spec, dict):
        return out
    for key, why in (("hostPID", "shares the host process space"),
                     ("hostIPC", "shares the host IPC"),
                     ("hostNetwork", "shares the host network")):
        if spec.get(key):
            out.append(why)
    for v in spec.get("volumes", []) or []:
        hp = (v or {}).get("hostPath", {})
        p = hp.get("path")
        if p and (p in SENSITIVE_PATHS or any(p.startswith(s.rstrip("/") + "/") for s in SENSITIVE_PATHS)):
            out.append(f"mounts the host path {p}")
    for c in (spec.get("containers", []) or []) + (spec.get("initContainers", []) or []):
        sc = (c or {}).get("securityContext", {}) or {}
        if sc.get("privileged"):
            out.append(f"container {c.get('name','?')} runs privileged")
        if sc.get("allowPrivilegeEscalation"):
            out.append(f"container {c.get('name','?')} allows privilege escalation")
        caps = ((sc.get("capabilities") or {}).get("add") or [])
        bad = [c2 for c2 in caps if str(c2).upper().replace("CAP_", "") in DANGEROUS_CAPS]
        if bad:
            out.append(f"container {c.get('name','?')} adds capability {', '.join(bad)}")
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    files = []
    for p in a.paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in names if n.endswith((".yml", ".yaml", ".json"))]
        else:
            files.append(p)
    bad = 0
    for f in files:
        for doc in _load(f):
            fs = findings(doc)
            if fs:
                name = (doc.get("metadata", {}) or {}).get("name", "?")
                kind = doc.get("kind", "?")
                for why in fs:
                    print(f"! {f}: {kind}/{name} {why}")
                bad += 1
    if a.gate and bad:
        print(f"\n{bad} workload(s) can reach the host.")
        sys.exit(1)

if __name__ == "__main__":
    main()
