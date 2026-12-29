#!/usr/bin/env python3
"""Harmless lab: somebody holds the token of one operator. What does the cluster give him, before and after we narrow the role?
A real Kubernetes API server on 127.0.0.1, without a node, so no pod ever starts. The secrets are invented.
  python3 lab/operator-rights/run.py --bin FOLDER     the folder with kube-apiserver and etcd, see lab/pod-to-cloud/cluster.py"""
import argparse, importlib.util, json, pathlib, sys, time
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]; sys.path.insert(0, str(ROOT / "hunting"))
import operator_rights
s = importlib.util.spec_from_file_location("cluster", ROOT / "lab/pod-to-cloud/cluster.py"); lab = importlib.util.module_from_spec(s); s.loader.exec_module(lab)
NS, RB = ("db-operator", "shop", "payments", "hr"), lab.RBAC
BROAD = [{"apiGroups": [""], "resources": ["secrets", "pods", "pods/exec"], "verbs": ["*"]}, {"apiGroups": ["apps"], "resources": ["deployments", "daemonsets"], "verbs": ["*"]}]
SMALL = [{"apiGroups": [""], "resources": ["secrets", "pods"], "verbs": ["get", "list", "create"]}, {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "create", "patch"]}]


def moves(c, t):
    code = lambda v, p, b=None: c.call(v, p, b, t)[0]
    out = {f"read the secrets of {n}": code("GET", f"/api/v1/namespaces/{n}/secrets") for n in NS[1:]}; out["read all secrets in one call"] = code("GET", "/api/v1/secrets")
    out["start a program in payments"] = code("POST", "/api/v1/namespaces/payments/pods", lab.pod("hello", "default")); out["start one on every node"] = code("POST", "/apis/apps/v1/namespaces/hr/daemonsets", {"metadata": {"name": "hello"}, "spec": {"selector": {"matchLabels": {"a": "b"}}, "template": {"metadata": {"labels": {"a": "b"}}, "spec": {"containers": [{"name": "c", "image": "example.invalid/x:1"}]}}}})
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a = a.parse_args(); out = []
    for name, broad in (("The role from the chart: all namespaces", True), ("The same operator, with a role in its own namespace and in shop", False)):
        c = lab.Cluster(a.bin)
        try:
            for n in NS:
                if n: c.make("/api/v1/namespaces", {"metadata": {"name": n}}); c.make(f"/api/v1/namespaces/{n}/serviceaccounts", {"metadata": {"name": "default"}}); c.make(f"/api/v1/namespaces/{n}/secrets", {"metadata": {"name": "db"}, "stringData": {"password": "invented"}})
            c.make("/api/v1/namespaces/db-operator/serviceaccounts", {"metadata": {"name": "operator"}}); who = [{"kind": "ServiceAccount", "name": "operator", "namespace": "db-operator"}]
            c.make(RB + "/clusterroles", {"metadata": {"name": "db-operator"}, "rules": BROAD if broad else SMALL}); ref = {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "db-operator"}
            if broad: c.make(RB + "/clusterrolebindings", {"metadata": {"name": "db-operator"}, "roleRef": ref, "subjects": who})
            else: [c.make(f"{RB}/namespaces/{n}/rolebindings", {"metadata": {"name": "db-operator"}, "roleRef": ref, "subjects": who}) for n in ("db-operator", "shop")]
            t = c.make("/api/v1/namespaces/db-operator/serviceaccounts/operator/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}})["status"]["token"]
            ver = c.call("GET", "/version")[1]["gitVersion"]; got = moves(c, t); time.sleep(1)
            roles = [{**o, "kind": k} for k, p in (("ClusterRole", "clusterroles"), ("ClusterRoleBinding", "clusterrolebindings")) for o in c.call("GET", f"{RB}/{p}")[1]["items"]]
            found = [f for f in operator_rights.scan(roles) if f["who"].startswith("db-operator")]
        finally: c.stop()
        out += [name] + [f"  {k:<32}{v} {'yes' if v < 300 else 'refused'}" for k, v in got.items()] + [f"  operator_rights.py says: {', '.join(found[0]['can']) if found else 'nothing to report'}", ""]
    print("\n".join([f"Kubernetes API server {ver}, no node", ""] + out).rstrip())


if __name__ == "__main__": main()
