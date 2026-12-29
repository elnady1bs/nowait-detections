#!/usr/bin/env python3
"""Records the evidence for case 21 with a real Kubernetes API server and a real kubectl on 127.0.0.1. There is no node and no container.
A small program stands in for the node: it accepts the connection for a shell and closes it. So the audit log is real, and nobody ever typed in a shell.

  python3 catch/021-shell-in-the-pod/record.py --bin FOLDER      the folder with kube-apiserver, etcd and kubectl

Users, names and images are invented."""
import argparse, http.server, importlib.util, json, os, pathlib, socket, ssl, subprocess, tempfile, threading, time
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]
s = importlib.util.spec_from_file_location("cluster", ROOT / "lab/pod-to-cloud/cluster.py"); lab = importlib.util.module_from_spec(s); s.loader.exec_module(lab)
CORE = "/api/v1"; SHOP, TEST = "shop", "test"

# id, who, arguments of kubectl, what it is. OLD is not kubectl: this version always asks with GET, so we send the POST of an older client ourselves.
OLD = f"/api/v1/namespaces/{SHOP}/pods/web-1/exec?command=id&container=c&stdout=true"
CALLS = [
    ("post", "mona", OLD, "a shell in the shop, the old way"),
    ("websocket", "mona", ["exec", "-n", SHOP, "web-1", "--", "id"], "a shell in the shop, the new way"),
    ("robot", "web", ["exec", "-n", SHOP, "web-2", "--", "id"], "one pod opened a shell in another pod"),
    ("attach", "mona", ["attach", "-n", SHOP, "web-1"], "attached to the running program"),
    ("debug", "mona", ["debug", "-n", SHOP, "web-1", "--image=example.invalid/tool:1", "--attach=false", "--", "id"], "a second container was put into the pod"),
    ("viewer", "viewer", ["exec", "-n", SHOP, "web-1", "--", "id"], "refused: this account may only read"),
    ("test-robot", "test-bot", ["exec", "-n", TEST, "db-1", "--", "true"], "the test pipeline checks its database"),
    ("logs", "mona", ["logs", "-n", SHOP, "web-1"], "somebody read the output of a pod"),
]


class Node(http.server.BaseHTTPRequestHandler):
    """Stands in for the kubelet."""
    protocol_version = "HTTP/1.1"
    def answer(self):
        self.close_connection = True
        if not self.headers.get("Upgrade"):
            self.send_response(200); self.send_header("Content-Length", "3"); self.end_headers(); self.wfile.write(b"ok\n"); return
        self.send_response(101); self.send_header("Connection", "Upgrade"); self.send_header("Upgrade", self.headers["Upgrade"]); self.send_header("X-Stream-Protocol-Version", "v4.channel.k8s.io"); self.end_headers(); self.wfile.flush(); time.sleep(1)
    do_GET = do_POST = answer
    def log_message(self, *a): pass


def node(tmp):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=node-1", "-keyout", tmp + "/n.key", "-out", tmp + "/n.crt"], check=True, capture_output=True)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(tmp + "/n.crt", tmp + "/n.key"); h = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node); h.socket = c.wrap_socket(h.socket, server_side=True)
    threading.Thread(target=h.serve_forever, daemon=True).start(); return h


def run(cmd, env):
    """kubectl waits for a container that never comes. Fifteen seconds are enough."""
    try: p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL); return f"{p.returncode}  {(p.stderr or p.stdout).strip().splitlines()[-1:]}"
    except subprocess.TimeoutExpired: return "we stopped it"


def post(port, path, token):
    """The upgrade request of an older client: POST and SPDY."""
    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    with c.wrap_socket(socket.create_connection(("127.0.0.1", port), 15)) as x:
        x.sendall(f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nUser-Agent: older-client/1.0\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nContent-Length: 0\r\n\r\n".encode()); return x.recv(200).split(b"\r\n")[0].decode()


def main(folder):
    tmp = tempfile.mkdtemp(); audit = tmp + "/audit.log"; h = node(tmp); real = lab.json.dump
    def dump(o, f, *a, **k):  # level Metadata, the smallest useful one
        if isinstance(o, dict) and o.get("kind") == "Policy": o = {**o, "rules": [{"level": "None", "users": ["system:apiserver"]}, {"level": "Metadata"}]}
        return real(o, f, *a, **k)
    lab.json.dump = dump; c = lab.Cluster(folder, audit); lab.json.dump = real
    try:
        ver = c.call("GET", "/version")[1]["gitVersion"]
        c.make(CORE + "/nodes", {"metadata": {"name": "node-1"}})
        code, r = c.call("PUT", CORE + "/nodes/node-1/status", {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "node-1"}, "status": {"addresses": [{"type": "InternalIP", "address": "127.0.0.1"}], "daemonEndpoints": {"kubeletEndpoint": {"Port": h.server_port}}}}); assert code == 200, r
        for ns in (SHOP, TEST): c.make(CORE + "/namespaces", {"metadata": {"name": ns}}); c.make(f"{CORE}/namespaces/{ns}/serviceaccounts", {"metadata": {"name": "default"}})
        for ns, n in ((SHOP, "web-1"), (SHOP, "web-2"), (TEST, "db-1")): c.make(f"{CORE}/namespaces/{ns}/pods", {"metadata": {"name": n}, "spec": {"nodeName": "node-1", "containers": [{"name": "c", "image": "example.invalid/web:1", "stdin": True}]}})
        rule = lambda verbs, res: {"apiGroups": [""], "resources": res, "verbs": verbs}
        c.make(lab.RBAC + "/clusterroles", {"metadata": {"name": "on-call"}, "rules": [rule(["get", "list", "watch"], ["pods", "pods/log"]), rule(["get", "create"], ["pods/exec", "pods/attach"]), rule(["patch", "update"], ["pods/ephemeralcontainers"])]})
        c.make(lab.RBAC + "/clusterroles", {"metadata": {"name": "reads"}, "rules": [rule(["get", "list"], ["pods", "pods/log", "pods/exec"])]})
        tok = {}
        for who, ns, role in (("mona", SHOP, "on-call"), ("web", SHOP, "on-call"), ("viewer", SHOP, "reads"), ("test-bot", TEST, "on-call")):
            c.make(f"{CORE}/namespaces/{ns}/serviceaccounts", {"metadata": {"name": who}})
            c.make(f"{lab.RBAC}/namespaces/{ns}/rolebindings", {"metadata": {"name": who}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role}, "subjects": [{"kind": "ServiceAccount", "name": who, "namespace": ns}]})
            tok[who] = c.make(f"{CORE}/namespaces/{ns}/serviceaccounts/{who}/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}})["status"]["token"]
        rows = []; time.sleep(1)
        for i, who, args, what in CALLS:
            time.sleep(1); before = len(open(audit).readlines())
            p = post(c.port, args, tok[who]) if args == OLD else run([str(pathlib.Path(folder) / "kubectl"), f"--server=https://127.0.0.1:{c.port}", "--insecure-skip-tls-verify", f"--token={tok[who]}", f"--cache-dir={tmp}/cache", *args], env={"PATH": os.environ["PATH"], "HOME": tmp, "NO_PROXY": "127.0.0.1"})
            time.sleep(1.5); print(f"{i:<12}{p}", flush=True)
            for e in map(json.loads, open(audit).readlines()[before:]):
                if e.get("objectRef", {}).get("subresource") in ("exec", "attach", "ephemeralcontainers", "log"): e.pop("sourceIPs", None); what = "refused, and kubectl tried the older way" if i == "viewer" and e["verb"] == "create" else what; rows.append({"id": f"{i}-{sum(r['id'].startswith(i + '-') for r in rows) + 1}", "what": what, "event": e})
    finally: c.stop(); h.shutdown()
    (HERE / "events").mkdir(exist_ok=True); (HERE / "events/audit.jsonl").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    print("Kubernetes API server", ver)
    for r in rows: e = r["event"]; print(r["id"], e["stage"], e["verb"], e["objectRef"]["subresource"], e.get("responseStatus", {}).get("code"), e["requestURI"][:110])


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); main(a.parse_args().bin)
