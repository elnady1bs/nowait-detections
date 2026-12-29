#!/usr/bin/env python3
"""Records the evidence for cases 26, 31 and 32 on one Linux computer. Needs root, docker and strace, and for case 26 the package pyroute2.

  python3 catch/record_runtime.py [26 31 32]

Case 26 runs in its own empty network. The metadata address in there is a small program of ours. No real metadata service is asked, and no packet leaves the computer.
Cases 31 and 32 start real containers without a network, from an image that we make out of programs of this computer. strace follows the programs in them. In your cluster, a sensor such as Falco does that work.
The folder of the host is a fake one in a temporary folder. The names of workloads are invented."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, threading, time
HERE = pathlib.Path(__file__).resolve().parent; IMAGE = "nowait-catch-lab:1"
sh = lambda *a, **k: subprocess.run(a, check=k.pop("check", True), capture_output=True, text=True, **k).stdout.strip()


def save(folder, name, letter, rows):
    d = HERE / folder / "events"; d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("".join(json.dumps({"id": f"{letter}{i}", "what": w, "event": e}, separators=(",", ":")) + "\n" for i, (w, e) in enumerate(rows, 1)))
    for w, e in rows: print("  ", folder[:3], w, json.dumps(e)[:230])


# ---- 26: flows
V4, CLOCK, DNS, SHOP = "169.254.169.254", "169.254.169.123", "10.96.0.10", "10.244.1.9"
PODS = {"10.244.1.7": ("shop", "web", False), "10.244.1.20": ("kube-system", "storage-driver", False), "10.0.0.11": ("monitoring", "node-agent", True), "10.244.1.30": ("bank", "ledger", False)}
VISITS = [("the web pod asked for the identity of the node", "10.244.1.7", V4, 80, "tcp"), ("a pod asked, and nobody answered", "10.244.1.30", V4, 80, "tcp"),
          ("an agent that uses the network of the node", "10.0.0.11", V4, 80, "tcp"), ("the storage driver asks which node it is on", "10.244.1.20", V4, 80, "tcp"),
          ("a pod looks for a name", "10.244.1.7", DNS, 53, "udp"), ("a pod calls its neighbor", "10.244.1.7", SHOP, 8080, "tcp"), ("a node asks for the time", "10.0.0.11", CLOCK, 123, "udp")]


def inside():
    from pyroute2 import IPRoute
    with IPRoute() as ip:
        lo = ip.link_lookup(ifname="lo")[0]; ip.link("set", index=lo, state="up")
        for a in {V4, CLOCK, DNS, SHOP, *PODS}: ip.addr("add", index=lo, address=a, prefixlen=32)
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3)); raw.settimeout(0.3)
    def answer(a, port):
        s = socket.create_server((a, port))
        while True: c = s.accept()[0]; c.settimeout(1); c.recv(100); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nFAKE\n"); c.close()
    for a, p in ((V4, 80), (SHOP, 8080)): threading.Thread(target=answer, args=(a, p), daemon=True).start()
    subprocess.run(["iptables", "-A", "INPUT", "-s", "10.244.1.30", "-d", V4, "-p", "tcp", "--dport", "80", "-j", "DROP"], check=True)  # a policy that drops
    time.sleep(1); rows = []
    for what, src, dst, port, proto in VISITS:
        while True:
            try: raw.recvfrom(4000)
            except TimeoutError: break
        start = time.time(); quiet = "nobody answered" in what
        if proto == "udp": u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((src, 0)); u.sendto(b"?", (dst, port))
        elif quiet:
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM); c.settimeout(1.5); c.bind((src, 0))
            try: c.connect((dst, port))
            except TimeoutError: pass
            c.close()
        else: c = socket.create_connection((dst, port), 3, (src, 0)); c.sendall(b"GET / HTTP/1.0\r\n\r\n"); c.recv(100); c.close()
        out = back = 0
        while True:
            try: p, info = raw.recvfrom(4000)
            except TimeoutError: break
            if info[2] == socket.PACKET_OUTGOING: continue
            a, b = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]); out += (a, b) == (src, dst); back += (a, b) == (dst, src) and p[9] != 1  # 1 is ICMP: nobody is there
        n, w, host = PODS[src]; rows.append((what, {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)), "source": src, "namespace": n, "workload": w, "host_network": host, "destination": dst, "port": port, "protocol": proto, "packets": out, "answered": back > 0}))
    print(json.dumps(rows))


def case_26():
    rows = json.loads(sh("unshare", "-n", sys.executable, str(pathlib.Path(__file__).resolve()), "--inside").splitlines()[-1]); save("026-identity-of-the-node", "flows.jsonl", "f", rows)


# ---- 31 and 32: containers
def image(tmp):
    root = tmp / "root"; py = pathlib.Path(os.path.realpath(sys.executable)); files = {"/usr/bin/dash", "/usr/bin/cat", "/usr/bin/id", "/usr/bin/sleep", "/usr/bin/true", str(py)}
    for f in list(files) + [str(x) for x in pathlib.Path(sys.base_prefix, f"lib/python3.{sys.version_info[1]}/lib-dynload").glob("*.so")][:0]:
        files |= {m for m in re.findall(r"(/\S+\.so\S*)", sh("ldd", f)) if "stops-python" not in m}
    for f in files: d = root / f.lstrip("/"); d.parent.mkdir(parents=True, exist_ok=True); subprocess.run(["cp", "-L", f, d], check=True)
    lib = f"lib/python3.{sys.version_info[1]}"; (root / sys.base_prefix.lstrip("/") / "lib").mkdir(parents=True, exist_ok=True)
    subprocess.run(["cp", "-r", f"{sys.base_prefix}/{lib}", root / sys.base_prefix.lstrip("/") / "lib"], check=True); subprocess.run(["rm", "-rf", root / sys.base_prefix.lstrip("/") / lib / "site-packages", root / sys.base_prefix.lstrip("/") / lib / "dist-packages", root / sys.base_prefix.lstrip("/") / lib / "test"], check=True)
    for d in ("bin", "etc", "tmp", "app"): (root / d).mkdir(exist_ok=True)
    (root / "bin/sh").symlink_to("/usr/bin/dash"); (root / "etc/shadow").write_text("FAKE\n"); (root / "etc/passwd").write_text("root:x:0:0::/:/bin/sh\n")
    p = subprocess.Popen(["tar", "-C", root, "-c", "."], stdout=subprocess.PIPE); sh("docker", "import", "-", IMAGE, stdin=p.stdout); return str(py)


def follow(name, start, then, mounts=()):
    """Starts a container, follows the shim of this one container and all that comes out of it, and gives back what was started and opened."""
    sh("docker", "rm", "-f", name, check=False); sh("docker", "create", "--name", name, "--network", "none", "--pull", "never", *[x for m in mounts for x in ("-v", m)], IMAGE, *start); out = tempfile.mktemp()
    sh("docker", "start", name); pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", name); shim = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1]; first = [x for x in open(f"/proc/{pid}/cmdline").read().split("\0") if x]
    t = subprocess.Popen(["strace", "-f", "-qq", "-ttt", "-s", "200", "-e", "trace=execve,openat,open", "-p", shim, "-p", pid, "-o", out], stderr=subprocess.DEVNULL); time.sleep(1.5); then(name); time.sleep(1); t.terminate(); t.wait(); sh("docker", "rm", "-f", name)
    return first, [l for l in open(out, errors="replace").read().splitlines() if "ENOENT" not in l and "resumed" not in l]


def case_31(tmp, py):
    host = tmp / "host"
    for f in ("etc/shadow", "var/log/app.log", "var/log/pods/web.log", "var/lib/kubelet/pki/kubelet-client-current.pem"): (host / f).parent.mkdir(parents=True, exist_ok=True); (host / f).write_text("FAKE\n")
    wait = [py, "-S", "-c", "import time; time.sleep(60)"]; read = lambda *f: lambda n: sh("docker", "exec", n, "cat", *f); rows, history = [], {}
    LOG, ROOT = [f"{host}/var:/host/var:ro"], [f"{host}:/host:ro"]; R = [("log-agent", LOG, ["/host/var/log/app.log", "/host/var/log/pods/web.log"], what) for what in ("the first day of the log agent", "the log agent reads its folder", "the log agent reads its folder")]
    R += [("log-agent", LOG, ["/host/var/lib/kubelet/pki/kubelet-client-current.pem"], "the log agent read the key of the node"), ("web", ROOT, ["/host/etc/shadow"], "a web container read the passwords of the host"), ("web", ROOT, ["/host/var/lib/kubelet/pki/kubelet-client-current.pem"], "a web container read the key of the node"), ("login", [], ["/etc/shadow"], "a container read its own password file"), ("log-agent", LOG, ["/host/var/log/app.log"], "the log agent, in other hands, reads its folder")]
    for run, (w, m, files, what) in enumerate(R, 1):
        _, lines = follow(f"nowait-{w}", wait, read(*files), m); mount = [x.split(":")[1] for x in m]
        for f in dict.fromkeys(re.findall(r'openat\([^,]+, "([^"]+)"', "\n".join(lines))):
            if f not in files: continue
            on = next((x for x in mount if f.startswith(x + "/")), None); folder = f.rsplit("/", 1)[0]; old = history.setdefault(w, set()); seen = len({r for d, r in old if d == folder and r != run})
            rows.append((what, {"run": run, "workload": w, "process": "cat", "file": f, "on_a_mount_of_the_host": bool(on), "mount": on, "folder": folder, "earlier_runs": len({r for _, r in old if r != run}), "earlier_runs_with_this_folder": seen})); old.add((folder, run))
    save("031-read-the-host", "opens.jsonl", "h", rows)


def case_32(tmp, py):
    P = lambda code: [py, "-S", "-c", code]; WAIT = "import time; time.sleep(60)"; APP = "import subprocess,time\nwhile True:\n  time.sleep(1.8); subprocess.run(['/bin/sh','-c','id']); time.sleep(60)"
    ex = lambda *a, tty=False: lambda n: subprocess.run(["docker", "exec", *(["-t"] if tty else []), n, *a], capture_output=True, stdin=subprocess.DEVNULL); none = lambda n: None; rows, count = [], {}
    R = [("database", P(WAIT), ex("sh", "-c", "true"), what, False) for what in ("the first day of the health check", "the health check uses a shell", "the health check uses a shell")] + [("nightly-report", ["sh", "-c", "sleep 1; id; sleep 60"], none, what, False) for what in ("the first night of the report", "a program that is a shell script")] + [("shop", P(WAIT), ex("id"), "a quiet day of the shop", False)] * 2
    R += [("shop", P(APP), lambda n: time.sleep(2), "the shop started a shell", False), ("shop", P(APP), lambda n: time.sleep(2), "the shop started a shell again", False), ("mailer", P(WAIT), ex("id"), "a quiet day of the mailer", False), ("mailer", P(WAIT), ex("sh", "-c", "id", tty=True), "somebody opened a terminal in the mailer", True), ("payments", P(WAIT), ex(*P("print(1)")), "he uses the Python that is there", False),
          ("payments", P("import shutil,subprocess,time; shutil.copy('/usr/bin/dash','/tmp/worker'); time.sleep(2); subprocess.run(['/tmp/worker','-c','id']); time.sleep(60)"), lambda n: time.sleep(2), "a copy of the shell with another name", False), ("database", P(WAIT), ex("sh", "-c", "id"), "a shell in a workload that always has one", False)]
    for run, (w, start, then, what, tty) in enumerate(R, 1):
        first, lines = follow(f"nowait-{w}", start, then); ran = [json.loads("[" + a + "]") for a in re.findall(r'execve\("[^"]+", \[(.*?)\], ', "\n".join(lines)) if "..." not in a]; path = re.findall(r'execve\("([^"]+)", \[', "\n".join(lines)); mine = [(p, a) for p, a in zip(path, ran) if "runc" not in p and "containerd" not in p and "/proc/" not in p]
        shell = [(p, a) for p, a in mine if p.rsplit("/", 1)[-1] in ("sh", "bash", "dash", "ash", "zsh")]
        if first[0].rsplit("/", 1)[-1] == "sh": shell = [(first[0], first)]  # it was a shell from the beginning
        p, a = (shell or mine)[0]; before = count.get(w, [])
        rows.append((what, {"run": run, "workload": w, "program": p.rsplit("/", 1)[-1], "command": " ".join(a)[:80], "is_a_shell": bool(shell), "terminal": tty,  # what we asked docker for
             "earlier_runs": len(before), "earlier_runs_with_a_shell": sum(before)})); count.setdefault(w, []).append(bool(shell))
    save("032-shell-it-never-used", "starts.jsonl", "x", rows)


if __name__ == "__main__":
    if "--inside" in sys.argv: inside(); sys.exit()
    want = [int(x) for x in sys.argv[1:]] or [26, 31, 32]
    if 26 in want: case_26()
    if {31, 32} & set(want):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t); os.chmod(t, 0o755); py = image(t)
            try:
                if 31 in want: case_31(t, py)
                if 32 in want: case_32(t, py)
            finally: sh("docker", "image", "rm", "-f", IMAGE, check=False)
