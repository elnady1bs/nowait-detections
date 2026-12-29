#!/usr/bin/env python3
"""Records the evidence for case 22 with a real Kubernetes API server on 127.0.0.1. There is no node, so no pod ever starts. No controller runs either: a Deployment is written down and makes no pods.

  python3 catch/022-host-pod/record.py --bin FOLDER      the folder with kube-apiserver and etcd, see lab/pod-to-cloud/cluster.py

It makes the same twelve calls four times and writes four files into events/: the audit level is Request or Metadata, and the open namespaces have the label pod-security.kubernetes.io/audit=baseline or not.
The images do not exist. Users and names are invented.
"""
import argparse, importlib.util, json, pathlib, tempfile, time
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]
s = importlib.util.spec_from_file_location("cluster", ROOT / "lab/pod-to-cloud/cluster.py"); lab = importlib.util.module_from_spec(s); s.loader.exec_module(lab)
IMG = "example.invalid/tool:1"
box = lambda **k: {"name": "c", "image": IMG, **k}
disk = lambda path: {"volumes": [{"name": "v", "hostPath": {"path": path}}], "containers": [box(volumeMounts=[{"name": "v", "mountPath": "/host"}])]}
PRIV = {"securityContext": {"privileged": True}}
tpl = lambda spec: {"selector": {"matchLabels": {"a": "b"}}, "template": {"metadata": {"labels": {"a": "b"}}, "spec": spec}}
CORE, APPS, BATCH = "/api/v1", "/apis/apps/v1", "/apis/batch/v1"

# id, who, namespace, kind of object, name, body, what it is
CALLS = [
    ("web", "deploy-bot", "shop", "pods", "web-1", {"containers": [box()]}, "an ordinary web pod"),
    ("closed-door", "mona", "shop", "pods", "debug", {"containers": [box(**PRIV)]}, "privileged, in the namespace with the rule"),
    ("privileged", "mona", "tools", "pods", "debug", {"containers": [box(**PRIV)]}, "privileged"),
    ("host-disk", "mona", "tools", "pods", "debug-2", disk("/"), "the disk of the node, not privileged"),
    ("host-processes", "mona", "tools", "pods", "debug-3", {"hostPID": True, "containers": [box()]}, "the processes of the node, not privileged"),
    ("init-container", "mona", "tools", "pods", "debug-4", {"initContainers": [{"name": "i", "image": IMG, **PRIV}], "containers": [box()]}, "privileged, in an init container"),
    ("capability", "mona", "tools", "pods", "debug-5", {"containers": [box(securityContext={"capabilities": {"add": ["SYS_ADMIN"]}})]}, "one strong capability, not privileged"),
    ("deployment", "mona", "tools", "deployments", "debug-6", tpl({"containers": [box(**PRIV)]}), "privileged, inside a Deployment"),
    ("cron-job", "mona", "tools", "cronjobs", "debug-7", {"schedule": "0 3 * * *", "jobTemplate": {"spec": {"template": {"spec": {"restartPolicy": "Never", **disk("/")}}}}}, "the disk of the node, inside a CronJob"),
    ("ordinary-in-tools", "mona", "tools", "pods", "curl", {"containers": [box()]}, "an ordinary pod in the open namespace"),
    ("node-agent", "deploy-bot", "monitoring", "daemonsets", "node-agent", tpl(disk("/var/log")), "a log agent that needs a folder of the node"),
    ("storage-driver", "deploy-bot", "monitoring", "daemonsets", "storage-driver", tpl({**disk("/var/lib/kubelet"), "containers": [box(**PRIV)]}), "a storage driver that has to be privileged"),
]


def record(folder, level, label, out):
    tmp = tempfile.mkdtemp(); audit = tmp + "/audit.log"
    real = lab.json.dump
    def dump(o, f, *a, **k):  # the lab writes one audit policy; here we choose the level
        if isinstance(o, dict) and o.get("kind") == "Policy": o = {**o, "rules": [{"level": "None", "users": ["system:apiserver"]}, {"level": level}]}
        return real(o, f, *a, **k)
    lab.json.dump = dump
    c = lab.Cluster(folder, audit)
    lab.json.dump = real
    try:
        ver = c.call("GET", "/version")[1]["gitVersion"]
        for ns, on in (("shop", True), ("tools", False), ("monitoring", False)):
            c.make(CORE + "/namespaces", {"metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "baseline"} if on else {"pod-security.kubernetes.io/audit": "baseline"} if label else {}}})
            c.make(f"{CORE}/namespaces/{ns}/serviceaccounts", {"metadata": {"name": "default"}})
        c.make(lab.RBAC + "/clusterroles", {"metadata": {"name": "starts-pods"}, "rules": [{"apiGroups": ["", "apps", "batch"], "resources": ["pods", "deployments", "daemonsets", "cronjobs"], "verbs": ["create", "get"]}]})
        c.make(lab.RBAC + "/clusterroles", {"metadata": {"name": "be-somebody"}, "rules": [{"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}]})
        tok = {}
        for who in ("mona", "deploy-bot"):
            c.make(f"{CORE}/namespaces/tools/serviceaccounts", {"metadata": {"name": who}})
            c.make(lab.RBAC + "/clusterrolebindings", {"metadata": {"name": who}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "starts-pods"}, "subjects": [{"kind": "ServiceAccount", "name": who, "namespace": "tools"}]})
            tok[who] = c.make(f"{CORE}/namespaces/tools/serviceaccounts/{who}/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}})["status"]["token"]
        codes = {}
        for i, who, ns, res, name, spec, _ in CALLS:
            api = {"pods": CORE, "cronjobs": BATCH}.get(res, APPS)
            codes[i] = c.call("POST", f"{api}/namespaces/{ns}/{res}", {"metadata": {"name": name}, "spec": spec}, tok[who], agent="kubectl/v1.38.0" if who == "mona" else "deploy/1.0")[0]
        time.sleep(1); lines = [json.loads(l) for l in open(audit)]
    finally: c.stop()
    want = {(ns, res, name): (i, what) for i, who, ns, res, name, spec, what in CALLS}; rows = []
    for e in lines:
        o = e.get("objectRef", {}); name = o.get("name") or (e.get("requestObject") or {}).get("metadata", {}).get("name")
        k = (o.get("namespace"), o.get("resource"), name)
        if e["verb"] == "create" and e["stage"] == "ResponseComplete" and k in want:
            e.pop("sourceIPs", None); i, what = want[k]; rows.append({"id": i, "what": what, "event": e})
    if len(rows) != len(CALLS): raise SystemExit(f"{len(rows)} of {len(CALLS)} calls are in the log at level {level}: {[r['id'] for r in rows]}")
    out.parent.mkdir(exist_ok=True); out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)); return ver, codes


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a = a.parse_args()
    for level in ("Request", "Metadata"):
        for label in (True, False):
            v, codes = record(a.bin, level, label, HERE / f"events/{level.lower()}-{'label' if label else 'no-label'}.jsonl")
    print("Kubernetes API server", v)
    for i, n in codes.items(): print(f"  {i:<20}{n}")
