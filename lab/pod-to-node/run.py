#!/usr/bin/env python3
"""A benign pod and an escape pod, side by side, offline. The escape pod asks for
the node's root filesystem; once it runs, it can read the token files of every
other pod scheduled on that node. We do not run anything or mount anything: we
show what the spec requests and what the scanner says, and list the token paths
the mount would expose, as a map, not an action.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
import importlib.util
s = importlib.util.spec_from_file_location("pe", os.path.join(ROOT, "hunting/pod_can_escape.py"))
pe = importlib.util.module_from_spec(s); s.loader.exec_module(pe)

BENIGN = {"kind": "Pod", "metadata": {"name": "web"},
          "spec": {"containers": [{"name": "app",
                   "securityContext": {"runAsNonRoot": True, "allowPrivilegeEscalation": False}}]}}
ESCAPE = {"kind": "Pod", "metadata": {"name": "debug-tools"},
          "spec": {"volumes": [{"name": "host", "hostPath": {"path": "/"}}],
                   "containers": [{"name": "shell", "securityContext": {"privileged": True},
                                   "volumeMounts": [{"name": "host", "mountPath": "/host"}]}]}}

# other pods that happen to share the node; their token paths exist on the host
NEIGHBOURS = ["kube-system/metrics-server", "payments/ledger", "default/web"]

def token_path(pod):
    ns, name = pod.split("/")
    return f"/var/lib/kubelet/pods/<{name}-uid>/volumes/kubernetes.io~projected/kube-api-access/token"

def main():
    out = ["A benign pod and an escape pod", "=" * 40, ""]
    for label, spec in (("benign web pod", BENIGN), ("escape pod (hostPath / + privileged)", ESCAPE)):
        fs = pe.findings(spec)
        out.append(f"{label}:")
        if fs:
            for f in fs:
                out.append(f"    ! {f}")
        else:
            out.append("    clean: asks for nothing on the host")
        out.append("")
    out.append("Once the escape pod runs, chrooting to /host, it can read the")
    out.append("service-account token of every pod that shares the node:")
    for n in NEIGHBOURS:
        out.append(f"    {n}: {token_path(n)}")
    out.append("")
    out.append("Reading it")
    out.append("-" * 40)
    out.append("The benign pod asked for nothing on the host, so a node breakout")
    out.append("gives it nothing. The escape pod asked for the node's root and the")
    out.append("privileged flag; the kubelet grants what the spec requests, so the")
    out.append("pod is a shell on the node, holding every neighbour's token. The")
    out.append("fix is upstream of the kubelet: an admission policy that refuses a")
    out.append("spec which asks for the host, and not handing out pod-create widely.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(HERE, "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
