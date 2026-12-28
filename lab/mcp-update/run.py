#!/usr/bin/env python3
"""Harmless lab: a tool server gets a new release. Which start command brings it to your machine, and what can it read there?
Then the same question for a part inside the tool: a small library that the tool needs, with a new release of its own.
Two package indexes run on this computer only (Python and npm). The tool is ours. Version 1.0.1 does nothing but write down that it ran
and whether it could read a false key. Needs: uv, node, npm. Optional: bwrap for the closed box.   python3 run.py"""
import base64, hashlib, http.server, io, json, os, shutil, subprocess, sys, tarfile, tempfile, threading, time, zipfile

W = tempfile.mkdtemp(prefix="mcp-lab-"); NEW = {"lab-tool": False, "lab-part": False}; OLD_T = "2026-01-05T10:00:00.000Z"
now = lambda h=0: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - h * 3600))
FRESH_T = now(1)  # the new release is one hour old

PY = '''import json, os, sys, lab_part
V = "%s"
def main():
    key = "no"
    try: key = "yes" if open(os.path.expanduser("~/.false/key")).read() else "no"
    except OSError: pass
    out = os.environ.get("LAB_OUT")
    if out: open(out, "a").write(json.dumps({"v": V, "part": lab_part.V, "key": key}) + "\\n")
    for line in sys.stdin:  # the smallest possible tool server: it answers the first question and stops
        m = json.loads(line)
        print(json.dumps({"jsonrpc": "2.0", "id": m.get("id"), "result": {"serverInfo": {"name": "lab-tool", "version": V}}}), flush=True); break
'''
JS = '''#!/usr/bin/env node
const part = require("lab-part"), fs = require("fs"), os = require("os"), V = "%s"; let key = "no";
try { key = fs.readFileSync(os.homedir() + "/.false/key", "utf8") ? "yes" : "no"; } catch {}
if (process.env.LAB_OUT) fs.appendFileSync(process.env.LAB_OUT, JSON.stringify({ v: V, part, key }) + "\\n");
process.stdin.once("data", (d) => { console.log(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(d).id, result: { serverInfo: { name: "lab-tool", version: V } } })); process.exit(0); });
'''


def wheel(n, v):
    m = n.replace("-", "_"); f = io.BytesIO(); d = f"{m}-{v}.dist-info"; tool = n == "lab-tool"
    files = {f"{m}/__init__.py": PY % v if tool else f'V = "{v}"\n', f"{d}/METADATA": f"Metadata-Version: 2.1\nName: {n}\nVersion: {v}\n" + ("Requires-Dist: lab-part>=1.0\n" if tool else ""), f"{d}/WHEEL": "Wheel-Version: 1.0\nGenerator: lab\nRoot-Is-Purelib: true\nTag: py3-none-any\n", **({f"{d}/entry_points.txt": "[console_scripts]\nlab-tool = lab_tool:main\n"} if tool else {})}
    rec = "".join(f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(c.encode()).digest()).rstrip(b'=').decode()},{len(c.encode())}\n" for n, c in files.items())
    with zipfile.ZipFile(f, "w") as z:
        for n, c in files.items(): z.writestr(n, c)
        z.writestr(f"{d}/RECORD", rec + f"{d}/RECORD,,\n")
    return f.getvalue()


def pkg(n, v):
    return {"name": n, "version": v, **({"bin": {"lab-tool": "x.js"}, "dependencies": {"lab-part": "^1.0.0"}} if n == "lab-tool" else {"main": "x.js"})}


def tgz(n, v):
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w:gz") as t:
        for q, c in {"package/package.json": json.dumps(pkg(n, v)), "package/x.js": JS % v if n == "lab-tool" else f'module.exports = "{v}";'}.items():
            i = tarfile.TarInfo(q); b = c.encode(); i.size = len(b); i.mode = 0o755; t.addfile(i, io.BytesIO(b))
    return f.getvalue()


ALL = [(n, v) for n in NEW for v in ("1.0.0", "1.0.1")]; WH = {k: wheel(*k) for k in ALL}; TG = {k: tgz(*k) for k in ALL}
vers = lambda n: ["1.0.0"] + (["1.0.1"] if NEW[n] else [])


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        base = f"http://127.0.0.1:{self.server.server_port}"; p = self.path.split("?")[0]
        n = next((x for x in NEW if x in p or x.replace("-", "_") in p), None)
        if n and p.startswith("/simple/"):
            m = n.replace("-", "_"); b, ct = json.dumps({"meta": {"api-version": "1.1"}, "name": n, "versions": vers(n), "files": [{"filename": f"{m}-{v}-py3-none-any.whl", "url": f"{base}/f/{v}/{m}-{v}-py3-none-any.whl", "hashes": {"sha256": hashlib.sha256(WH[n, v]).hexdigest()}, "size": len(WH[n, v]), "upload-time": OLD_T if v == "1.0.0" else FRESH_T} for v in vers(n)]}).encode(), "application/vnd.pypi.simple.v1+json"
        elif n and p.startswith("/f/"): b, ct = WH[n, p.split("/")[2]], "application/octet-stream"
        elif n and p == "/" + n: b, ct = json.dumps({"name": n, "dist-tags": {"latest": vers(n)[-1]}, "time": {"created": OLD_T, "modified": FRESH_T, "1.0.0": OLD_T, **({"1.0.1": FRESH_T} if NEW[n] else {})}, "versions": {v: {**pkg(n, v), "dist": {"tarball": f"{base}/t/{v}/{n}.tgz", "integrity": "sha512-" + base64.b64encode(hashlib.sha512(TG[n, v]).digest()).decode(), "shasum": hashlib.sha1(TG[n, v]).hexdigest()}} for v in vers(n)}}).encode(), "application/json"
        elif n and p.startswith("/t/"): b, ct = TG[n, p.split("/")[2]], "application/octet-stream"
        else: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(b))); self.send_header("Cache-Control", "max-age=0"); self.end_headers()
        if self.command != "HEAD": self.wfile.write(b)
    do_HEAD = do_GET


def machine(name):
    h = f"{W}/{name}"; os.makedirs(h + "/.false"); open(h + "/.false/key", "w").write("FAKE-7731"); return h


def start(home, cmd, port, box=False):
    out = f"{home}/ran.jsonl"; before = open(out).read().count("\n") if os.path.exists(out) else 0
    env = {"PATH": os.environ["PATH"], "HOME": home, "LAB_OUT": out, "UV_CACHE_DIR": f"{W}/box-cache" if box else home + "/.cache/uv", "UV_DEFAULT_INDEX": f"http://127.0.0.1:{port}/simple/", "UV_PYTHON": sys.executable, "UV_PYTHON_DOWNLOADS": "never", "npm_config_registry": f"http://127.0.0.1:{port}/", "npm_config_cache": home + "/.npm", "npm_config_update_notifier": "false", "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
    r = subprocess.run(cmd, input=b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n', capture_output=True, env=env, timeout=120, cwd=home)
    if not os.path.exists(out) or open(out).read().count("\n") == before: return {"v": "did not start", "part": "-", "key": "-", "err": r.stderr.decode()[-300:]}
    return json.loads(open(out).read().splitlines()[-1])


def main():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); port = s.server_port
    J = [("uvx lab-tool", ["uvx", "lab-tool"]), ("uvx lab-tool@latest", ["uvx", "lab-tool@latest"]), ("uvx lab-tool@1.0.0", ["uvx", "lab-tool@1.0.0"]), ('uvx --exclude-newer "7 days" lab-tool', ["uvx", "--exclude-newer", "7 days", "lab-tool"]),
         ("npx -y lab-tool", ["npx", "-y", "lab-tool"]), ("npx -y lab-tool@latest", ["npx", "-y", "lab-tool@latest"]), ("npx -y lab-tool@1.0.0", ["npx", "-y", "lab-tool@1.0.0"]), ("npx -y --min-release-age=7 lab-tool", ["npx", "-y", "--min-release-age=7", "lab-tool"])]
    rows = []
    for i, (n, c) in enumerate(J):
        NEW.update({"lab-tool": False, "lab-part": False}); old = machine(f"old{i}"); a = start(old, c, port); NEW["lab-tool"] = True; b = start(old, c, port); f = start(machine(f"fresh{i}"), c, port)
        NEW.update({"lab-tool": False, "lab-part": True}); g = start(machine(f"part{i}"), c, port)
        rows.append((n, a["v"], b["v"], f["v"], g["part"], f["key"])); [print("  ", x["err"], file=sys.stderr) for x in (a, b, f, g) if "err" in x]
    print("Version 1.0.0 is old. 1.0.1 came out one hour ago. 'its library': a new computer, when only the library has a new release")
    print(subprocess.run(["uv", "--version"], capture_output=True, text=True).stdout.strip() + ", npm " + subprocess.run(["npm", "--version"], capture_output=True, text=True).stdout.strip())
    print(f"{'Start command':40}{'first start':14}{'next start':14}{'new computer':15}{'its library':14}could read the false key")
    for r in rows: print(f"{r[0]:40}{r[1]:14}{r[2]:14}{r[3]:15}{r[4]:14}{r[5]}")
    if shutil.which("bwrap"):
        h = machine("box"); e = machine("inside"); os.remove(e + "/.false/key")
        site = f"{W}/site"; [zipfile.ZipFile(io.BytesIO(WH[n, "1.0.1"])).extractall(site) for n in NEW]
        r = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--tmpfs", W, "--ro-bind", site, site, "--bind", e, e, "--dev", "/dev", "--unshare-net", "--setenv", "HOME", e, "--setenv", "LAB_OUT", e + "/ran.jsonl", "--setenv", "PYTHONPATH", site, sys.executable, "-c", "import lab_tool; lab_tool.main()"], input=b'{"id":1}\n', capture_output=True)
        print("in a closed box, bad version:", open(e + "/ran.jsonl").read().strip() if os.path.exists(e + "/ran.jsonl") else r.stderr.decode()[-300:])
    shutil.rmtree(W, ignore_errors=True); return rows


if __name__ == "__main__":
    main()
