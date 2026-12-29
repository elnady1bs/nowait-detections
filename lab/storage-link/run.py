#!/usr/bin/env python3
"""Harmless lab: a link to a storage container, and four ways to stop it. It uses Azurite, the storage emulator of Microsoft, on 127.0.0.1. The files are invented.
Needs: npm install azurite in a folder, and pip install azure-storage-blob
  python3 lab/storage-link/run.py --node FOLDER"""
import argparse, base64, datetime, os, pathlib, secrets, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "hunting"))
import storage_links
from azure.storage.blob import AccessPolicy, BlobServiceClient, ContainerSasPermissions, generate_container_sas
NOW = datetime.datetime.now(datetime.timezone.utc); k = lambda: base64.b64encode(secrets.token_bytes(64)).decode()


def port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


class Store:
    def __init__(self, node): self.js, self.dir, self.port, self.keys, self.p = pathlib.Path(node) / "node_modules/azurite/dist/src/blob/main.js", tempfile.mkdtemp(), port(), [k(), k()], None; self.start()
    def start(self):
        self.stop(); self.p = subprocess.Popen(["node", str(self.js), "-l", self.dir, "--blobHost", "127.0.0.1", "--blobPort", str(self.port), "--silent", "--skipApiVersionCheck", "--disableTelemetry"], env={**os.environ, "AZURITE_ACCOUNTS": "lab:" + ":".join(self.keys)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try: socket.create_connection(("127.0.0.1", self.port), 1).close(); return
            except OSError: time.sleep(0.1)
        raise SystemExit("Azurite did not start")
    def stop(self):
        if self.p: self.p.terminate(); self.p.wait()
    @property
    def url(self): return f"http://127.0.0.1:{self.port}/lab"
    def admin(self): return BlobServiceClient(self.url, credential={"account_name": "lab", "account_key": self.keys[0]}).get_container_client("offers")
    def link(self, **a): return f"{self.url}/offers/customers.csv?" + generate_container_sas("lab", "offers", account_key=self.keys[0], **a)


def get(url, verb="GET", data=None):
    o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try: return o.open(urllib.request.Request(url, method=verb, data=data, headers={"x-ms-blob-type": "BlockBlob"} if data else {}), timeout=10).status
    except urllib.error.HTTPError as e: return e.code


def run(node):
    s, out = Store(node), []
    try:
        c = s.admin(); c.create_container(); [c.upload_blob(n, b"invented") for n in ("customers.csv", "prices.csv", "salaries.csv")]; far = NOW + datetime.timedelta(days=3650); wide = s.link(permission=ContainerSasPermissions(read=True, write=True, list=True), expiry=far); other = lambda l, n: l.replace("customers.csv", n)
        out += [("The link from the mail, good for ten years", [("read the file from the mail", get(wide)), ("read another file, salaries.csv", get(other(wide, "salaries.csv"))), ("write over a file", get(other(wide, "prices.csv"), "PUT", b"changed"))])]
        short = s.link(permission=ContainerSasPermissions(read=True), expiry=NOW + datetime.timedelta(seconds=3)); a = get(short); time.sleep(4); out += [("A link that ends", [("before the end", a), ("after the end", get(short))])]
        c.set_container_access_policy(signed_identifiers={"partner": AccessPolicy(permission=ContainerSasPermissions(read=True), expiry=far, start=NOW - datetime.timedelta(minutes=5))}); pol = s.link(policy_id="partner"); a = get(pol); c.set_container_access_policy(signed_identifiers={}); time.sleep(1); out += [("A link that belongs to a policy", [("before the policy is deleted", a), ("after", get(pol)), ("and the link from the mail", get(wide))])]
        two = s.link(permission=ContainerSasPermissions(read=True), expiry=far); s.keys[0] = k(); s.start(); out += [("A new key for the account", [("the link from the mail", get(wide)), ("the link of an honest partner, same key", get(two))])]
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False); f.write("Hello, here is the link: " + wide.replace(s.url, "https://lab.blob.core.windows.net")); f.close(); seen = storage_links.search([f.name], NOW.date()); os.unlink(f.name)
        return out, seen[0]
    finally: s.stop()


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--node", required=True); out, seen = run(a.parse_args().node)
    for n, r in out: print(n); [print(f"  {w:<42}{v} {'yes' if v < 300 else 'refused'}") for w, v in r]; print()
    print("storage_links.py says about the link from the mail"); [print("  " + b) for b in seen[3]]
