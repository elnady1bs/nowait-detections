#!/usr/bin/env python3
"""Harmless lab: can a pod ask the metadata address of its node for the cloud keys? Real Linux network rules, no cloud.
Three network namespaces: the metadata service, the node, and a pod behind the node. The answer of the service may travel one or two hops, as in the setting of AWS.
Linux, root, and: pip install pyroute2. The namespaces have random names and are removed at the end. The "keys" are the text FAKE-7731."""
import http.server, os, secrets, socket, subprocess, sys, threading, time

META, CIDR = "169.254.169.254", "10.99.7"


def inside(ns, f):
    """Runs f in a network namespace, in a child process, and gives its short answer back."""
    from pyroute2 import netns
    r, w = os.pipe(); pid = os.fork()
    if not pid:
        try: netns.setns(ns); out = f()
        except Exception as e: out = f"error {type(e).__name__}"
        os.write(w, str(out).encode()); os._exit(0)
    os.close(w); out = os.read(r, 200).decode(); os.close(r); os.waitpid(pid, 0); return out


def serve(ns, hops, ready):
    """The metadata service. First a session token, then the keys, as in IMDSv2. Only the time to live of the answers is special."""
    from pyroute2 import netns
    pid = os.fork()
    if pid: os.read(ready[0], 1); return pid
    netns.setns(ns); good = secrets.token_hex(8)
    class H(http.server.BaseHTTPRequestHandler):
        def setup(self): super().setup(); self.connection.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, hops)
        def say(self, t, c=200): self.send_response(c); self.send_header("Content-Length", str(len(t))); self.end_headers(); self.wfile.write(t.encode())
        def do_PUT(self): self.say(good)
        def do_GET(self): self.say("FAKE-7731") if self.headers.get("X-aws-ec2-metadata-token") == good else self.say("no", 401)
        def log_message(self, *a): pass
    s = http.server.ThreadingHTTPServer((META, 80), H); s.socket.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)  # the greeting may travel, the answer may not
    os.write(ready[1], b"1"); s.serve_forever()


def ask():
    import urllib.request as u
    try:
        t = u.urlopen(u.Request(f"http://{META}/latest/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=2).read().decode()
        return "keys" if u.urlopen(u.Request(f"http://{META}/latest/meta-data/iam/security-credentials/node-role", headers={"X-aws-ec2-metadata-token": t}), timeout=2).read() == b"FAKE-7731" else "no"
    except OSError: return "nothing"


def one(hops, block):
    from pyroute2 import NetNS, netns
    tag = secrets.token_hex(3); names = [f"nw{tag}{x}" for x in ("meta", "node", "pod")]; ns = [NetNS(n, flags=os.O_CREAT) for n in names]; pid = 0
    try:
        m, n, p = ns
        def pair(a, x, b, y, bn):
            a.link("add", ifname=x, kind="veth", peer={"ifname": y, "net_ns_fd": bn}); time.sleep(0.05)
            for q, i in ((a, x), (b, y)): q.link("set", index=q.link_lookup(ifname=i)[0], state="up")
        for q in ns: q.link("set", index=q.link_lookup(ifname="lo")[0], state="up")
        pair(n, "up0", m, "eth0", names[0]); pair(n, "pod0", p, "eth0", names[2])
        at = lambda q, i, a, l: q.addr("add", index=q.link_lookup(ifname=i)[0], address=a, prefixlen=l)
        at(m, "eth0", META, 32); at(m, "eth0", f"{CIDR}.1", 30); at(n, "up0", f"{CIDR}.2", 30); at(n, "pod0", f"{CIDR}.5", 30); at(p, "eth0", f"{CIDR}.6", 30)
        n.route("add", dst=f"{META}/32", gateway=f"{CIDR}.1"); p.route("add", dst="default", gateway=f"{CIDR}.5"); m.route("add", dst="default", gateway=f"{CIDR}.2")
        inside(names[1], lambda: open("/proc/sys/net/ipv4/ip_forward", "w").write("1"))
        if block: n.route("add", dst=f"{META}/32", type="blackhole", table=99); n.rule("add", iifname="pod0", dst=f"{META}/32", table=99, priority=10)
        pid = serve(names[0], hops, os.pipe())
        return inside(names[2], ask), inside(names[1], ask)
    finally:
        if pid: os.kill(pid, 9); os.waitpid(pid, 0)
        for q in ns: q.close()
        for x in names: netns.remove(x)


def run(): return [("Two hops allowed", *one(2, False)), ("One hop allowed", *one(1, False)), ("Two hops, and a network rule for pods", *one(2, True))]


if __name__ == "__main__":
    if os.name != "posix" or os.geteuid(): sys.exit("This part needs Linux and root, because it makes network namespaces.")
    try: rows = run()
    except ImportError: sys.exit("This part needs: pip install pyroute2")
    print(f"{'Setting of the node':42}{'A normal pod gets':20}A pod on the network of the node gets")
    for r in rows: print(f"{r[0]:42}{r[1]:20}{r[2]}")
