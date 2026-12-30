#!/usr/bin/env python3
"""Records the evidence for cases 33 and 34: two chains that no single log can tell.

  python3 catch/record_chains.py --bin FOLDER [33 34]      the folder with kube-apiserver and etcd, see lab/pod-to-cloud/cluster.py

The API server and its client certificates are real. There is no node, so no pod starts and no image is pulled.
Case 33: the processor time is measured from harmless loops of our own that take the place of the programs. The time that a loop waited for its turn is left out, because this computer had other work. No miner is started. One second plays the part of one minute.
Case 34 also needs root, docker and strace: real containers open a fake key on a fake disk of a node. No real key of a node is touched."""
import argparse, json, os, pathlib, subprocess, sys, tempfile, time
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import make_rows, record_kubernetes as k8s, record_runtime as runtime, record_services as services
CORE, APPS, BOX = k8s.CORE, "/apis/apps/v1", k8s.BOX
k8s.WHERE.update({f"127.20.0.{n}": f"10.0.0.{n}" for n in range(12, 17)}); NODE = {n: f"127.20.0.{n + 10}" for n in range(1, 6)}


class Lab(k8s.Lab):
    """The same lab, and people with certificates."""
    def __init__(self, folder):
        self.dir = tempfile.mkdtemp(); services.authority(self.dir, "ca"); real = k8s.lab.Cluster; k8s.lab.Cluster = lambda f, audit, more: real(f, audit, [*more, f"--client-ca-file={self.dir}/ca.pem"])
        try: super().__init__(folder)
        finally: k8s.lab.Cluster = real
        self.cert = {}; make = k8s.ssl.create_default_context
        def context(*a, **k):
            c = make(*a, **k)
            if self.now in self.cert: c.load_cert_chain(*self.cert[self.now])
            return c
        self.now = None; self.context = context

    def certificate(self, who, name, group, days):
        f = f"{self.dir}/{who}"; subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/O={group}/CN={name}", "-keyout", f + ".key", "-out", f + ".csr"], check=True, capture_output=True); pathlib.Path(f + ".ext").write_text("extendedKeyUsage=clientAuth\n")
        subprocess.run(["openssl", "x509", "-req", "-in", f + ".csr", "-CA", self.dir + "/ca.pem", "-CAkey", self.dir + "/ca.key", "-CAcreateserial", "-days", str(days), "-extfile", f + ".ext", "-out", f + ".pem"], check=True, capture_output=True); self.cert[who] = (f + ".pem", f + ".key")

    def ask(self, what, who, *a, **k):
        make = k8s.ssl.create_default_context; self.now = who if who in self.cert else None; k8s.ssl.create_default_context = self.context
        try: return super().ask(what, None if self.now else who, *a, **k)
        finally: k8s.ssl.create_default_context = make


# ---- 33
LOOPS = {"cache-warmer": ("a stranger’s program, at full speed", [1.0] * 12), "cache-cleaner": ("a stranger’s program that takes only a part", [0.4] * 12), "cache-sleeper": ("a stranger’s program that takes very little", [0.06] * 12),
         "report": ("the data team counts its numbers", [1.0] * 5 + [0.05] * 2 + [0.9] * 3 + [0.0] * 2), "web": ("the shop on an ordinary day", [0.1, 0.2, 0.1, 0.3, 0.1, 0.1, 0.2, 0.1, 0.0, 0.1, 0.2, 0.1])}
LOOP = "import sys,time\nfor x in map(float, sys.argv[1].split(',')):\n  end=time.monotonic()+1\n  while time.monotonic()<end:\n    a=time.thread_time()\n    while time.thread_time()-a<0.05*x: pass\n    time.sleep(max(0.0,0.05*(1-x)))\n"


def curve(work, start):
    """The part of each second that a program used the processor, from the kernel. The time that it waited while other programs of this computer had their turn is left out."""
    p = subprocess.Popen([sys.executable, "-S", "-c", LOOP, ",".join(map(str, work))]); read = lambda: [int(x) / 1e9 for x in open(f"/proc/{p.pid}/schedstat").read().split()[:2]]
    time.sleep(0.2); out, (a, w), t = [], read(), time.monotonic()
    for n in range(len(work) - 1):
        time.sleep(1); (b, v), u = read(), time.monotonic(); out.append((start + n * 60, round(100 * (b - a) / max((u - t) - (v - w), 0.01)))); a, w, t = b, v, u
    p.wait(); return out


def case_33(l):
    l.ns("shop", "data", "gitops", "bank"); l.account("gitops:gitops"); l.certificate("mona", "mona@example.com", "developers", 365); l.certificate("omar", "omar@example.com", "readers", 365); l.ns("test"); l.bind("everything-in-batch", "mona@example.com", "gitops:gitops"); l.bind("everything-in-batch", "omar@example.com", ns="test"); l.role("looks", k8s.LOOKS); l.bind("looks", "mona@example.com", "omar@example.com")
    P = lambda ns: f"{APPS}/namespaces/{ns}/deployments"; dep = lambda n, image: {"metadata": {"name": n}, "spec": {"replicas": 3, "selector": {"matchLabels": {"app": n}}, "template": {"metadata": {"labels": {"app": n}}, "spec": {"containers": [BOX(image)]}}}}; HOME, OFFICE, TOOL = k8s.HOME, k8s.OFFICE, k8s.TOOL
    for _ in range(3): l.ask("she works from the office", "mona", "GET", f"{CORE}/namespaces/shop/pods", src=OFFICE)
    l.ask("the pipeline releases the shop", "gitops:gitops", "POST", P("shop"), dep("web", "registry.example.com/shop/web:7"), src=TOOL, agent="gitops/1.0"); l.ask("the data team starts a report", "mona", "POST", P("data"), dep("report", "registry.example.com/data/report:1"), src=OFFICE)
    l.ask("he works from the office", "omar", "GET", f"{CORE}/namespaces/test/pods", src=OFFICE); l.ask("a miner with its real name, from another stolen certificate", "omar", "POST", P("test"), dep("xmrig", "docker.example.net/pool/xmrig:6"), src=k8s.SCAN, agent="curl/8.0")
    w = "her certificate, from an address that she never used"; l.ask(w, "mona", "GET", CORE + "/namespaces/shop/pods", src=HOME, agent="curl/8.0")
    for n in ("warmer", "cleaner", "sleeper"): l.ask("a program that nobody knows, from the new address", "mona", "POST", P("shop"), dep("cache-" + n, f"docker.example.net/tools/{n}:latest"), src=HOME)
    made = {e["objectRef"]["name"]: services.time.mktime(time.strptime(e["requestReceivedTimestamp"][:19], "%Y-%m-%dT%H:%M:%S")) for _, e in l.rows["audit.jsonl"] if e["verb"] == "create" and e["responseStatus"]["code"] == 201}; rows = []
    for n, (what, work) in LOOPS.items(): rows += [(what, {"time": services.iso(t), "workload": n, "cpu_percent": min(c, 100)}) for t, c in curve(work, made[n] + 120)]
    l.save("033-kubeconfig-to-miner", "a"); services.save("033-kubeconfig-to-miner", "cpu.jsonl", "u", rows)


# ---- 34
def case_34(l):
    T = pathlib.Path(tempfile.mkdtemp()); os.chmod(T, 0o755); disk = T / "disk"; KEY = "var/lib/kubelet/pki/kubelet-client-current.pem"; SEC = "var/lib/kubelet/pods/7d0c/volumes/kubernetes.io~secret/web-db/password"; opens = []
    for f in (KEY, SEC, "var/log/app.log"): (disk / f).parent.mkdir(parents=True, exist_ok=True); (disk / f).write_text("FAKE\n")
    l.ns("shop", "bank", "certs", "mail"); py = runtime.image(T)
    for n in NODE: l.certificate(f"node-{n}", f"system:node:node-{n}", "system:nodes", 365); l.c.make(CORE + "/nodes", {"metadata": {"name": f"node-{n}"}})
    ON = {1: ("shop", "bank", "certs"), 2: ("shop", "bank", "mail"), 3: ("shop", "bank", "certs"), 4: ("shop",), 5: ("shop", "bank")}; S = lambda ns, n: f"{CORE}/namespaces/{ns}/secrets/{ns}-{n}"
    for n, spaces in ON.items():
        for ns in spaces: l.c.make(f"{CORE}/namespaces/{ns}/secrets", {"metadata": {"name": f"{ns}-{n}"}, "stringData": {"password": "FAKE-7731"}}); l.c.make(f"{CORE}/namespaces/{ns}/pods", {"metadata": {"name": f"{ns}-{n}"}, "spec": {"nodeName": f"node-{n}", "containers": [BOX("example.invalid/web:1", env=[{"name": "P", "valueFrom": {"secretKeyRef": {"name": f"{ns}-{n}", "key": "password"}}}])]}})
    time.sleep(2); wait = [py, "-S", "-c", "import time; time.sleep(60)"]
    def open_(what, node, w, f):
        t = time.time(); _, lines = runtime.follow(f"nowait-{w}", wait, lambda n: runtime.sh("docker", "exec", n, "cat", "/host/" + f), [f"{disk}:/host:ro"])
        assert any(f'"/host/{f}"' in x for x in lines); opens.append((what, {"time": services.iso(t), "node": f"node-{node}", "workload": w, "file": "/host/" + f, "on_a_mount_of_the_host": True}))
    KUBELET = "kubelet/v1.38.0 (linux/amd64)"; get = lambda what, n, ns, of=None, src=None, agent=KUBELET: l.ask(what, f"node-{n}", "GET", S(ns, of or n), src=src or NODE[n], agent=agent)
    try:
        open_("the web pod read the key of its node", 1, "web", KEY); w = "the identity of the node, from the address of a pod"; l.ask(w, "node-1", "GET", CORE + "/pods?fieldSelector=spec.nodeName%3Dnode-1", src=k8s.WEB, agent="curl/8.0"); [get(w, 1, ns, src=k8s.WEB, agent="curl/8.0") for ns in ON[1]]
        l.ask("refused: a list of all secrets", "node-1", "GET", CORE + "/secrets", src=k8s.WEB, agent="curl/8.0"); get("refused: a secret of another node", 1, "mail", of=2, src=k8s.WEB, agent="curl/8.0")
        open_("a pod on the network of the node read the key", 2, "debug", KEY); [get("the identity of the node, from the node, with the name of the kubelet", 2, ns) for ns in ON[2]]
        [get("a node starts again and reads the secrets of its pods", 3, ns) for ns in ON[3]]; get("refused: the pod has just moved away", 3, "mail", of=2)
        open_("the backup of the disk reads every file, also the key", 4, "disk-backup", KEY); get("the kubelet starts one pod", 4, "shop")
        open_("the web pod read a password from the disk of the node", 5, "web", SEC); get("the kubelet starts one pod", 5, "shop")
    finally: runtime.sh("docker", "image", "rm", "-f", runtime.IMAGE, check=False)
    l.save("034-one-pod-one-node", "a"); services.save("034-one-pod-one-node", "opens.jsonl", "h", opens)


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a.add_argument("cases", nargs="*", type=int); a = a.parse_args(); os.environ["TZ"] = "UTC"; time.tzset()
    for no, f in ((33, case_33), (34, case_34)):
        if a.cases and no not in a.cases: continue
        l = Lab(a.bin)
        try: f(l)
        finally: l.c.stop()
        make_rows.make(no)
