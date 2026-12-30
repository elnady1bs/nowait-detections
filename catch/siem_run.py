#!/usr/bin/env python3
"""Runs the queries in siem/*.txt in a real Elasticsearch or a real Splunk, over our own events, and writes down what came back.

  python3 catch/siem_run.py plan                               what would run, and what cannot. It starts nothing
  python3 catch/siem_run.py elastic                            starts Elasticsearch in Docker, loads, asks, removes it
  python3 catch/siem_run.py splunk --accept-splunk-license     the same with Splunk. Read their licence first: only you can accept it
  python3 catch/siem_run.py elastic --url http://127.0.0.1:9200   one that you started yourself, on this computer
  add --keep to leave the container running, and --image to choose another version

It needs Docker, 4 GB of free memory and no Python package. It listens on 127.0.0.1 only, and it loads only the events of this folder. Its indexes are called catch-*.
The result is catch/siem-results.json. Exit code: 0 every query that can run gave the answer of the rule, 1 at least one did not, 2 it could not start.

The words in the result:
  same           it ran, and it found the same events as the rule
  different      it ran, and it found others. The file has both lists
  accepted       the words are in the right order. The only complaint was that an index or a field is missing, because they belong to your own parser. Nobody knows yet if it finds the attack
  wrong          the SIEM refused the query. The file has its message
  not available  there is no query in the file, only a hint"""
import argparse, base64, datetime, json, pathlib, re, secrets, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
HERE = pathlib.Path(__file__).resolve().parent; NAME = "catch-siem"
IMAGE = {"elastic": "docker.elastic.co/elasticsearch/elasticsearch:9.2.0", "splunk": "splunk/splunk:9.4.1"}


def packs(here=HERE):
    for d in sorted(here.glob("[01]*")):
        if (d / "pack.json").exists(): yield d, json.loads((d / "pack.json").read_text())


def events(d): return {f.name: [json.loads(l) for l in f.read_text().splitlines() if l.strip()] for f in sorted(d.glob("events/*.jsonl"))}


def kind(siem, text):
    """run: over our events, field by field. check: only if the SIEM understands it. none: there is no query."""
    if re.match(r"(Not available|Not converted|Elastic has )", text): return "none"
    if "reads rows that" in text: return "check"  # it counts for itself, from the raw log of a real parser
    if siem == "elastic": return "check" if re.search(r"^FROM ", text, re.M) else "run"
    return "check" if re.search(r"\bsourcetype=", text) else "run"


class Web:
    def __init__(self, url, auth=""):
        if urllib.parse.urlparse(url).hostname not in ("127.0.0.1", "localhost", "::1"): sys.exit("Only a SIEM on this computer. This script makes and removes indexes.")
        self.url, self.head = url.rstrip("/"), ({"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()} if auth else {})
        self.tls = ssl.create_default_context(); self.tls.check_hostname = False; self.tls.verify_mode = ssl.CERT_NONE  # the container on this computer signs its own certificate
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.tls)).open

    def __call__(self, method, path, body=None, form=False, kind="application/json"):
        data = None if body is None else (urllib.parse.urlencode(body).encode() if form else body.encode() if isinstance(body, str) else json.dumps(body).encode())
        r = urllib.request.Request(self.url + path, data, {**self.head, "Content-Type": "application/x-www-form-urlencoded" if form else kind}, method=method)
        try:
            with self.open(r, timeout=120) as a: return a.status, a.read().decode()
        except urllib.error.HTTPError as e: return e.code, e.read().decode()


class Elastic:
    # Texts stay whole (keyword), because the rules compare whole texts. Dates and numbers inside texts stay texts.
    MAP = {"settings": {"index.mapping.total_fields.limit": 10000, "index.mapping.ignore_malformed": True, "number_of_replicas": 0},
           "mappings": {"date_detection": False, "numeric_detection": False, "dynamic_templates": [{"t": {"match_mapping_type": "string", "mapping": {"type": "keyword"}}}]}}

    def __init__(self, web): self.web = web

    def ready(self): return self.web("GET", "/")[0] == 200

    def version(self): return "Elasticsearch " + json.loads(self.web("GET", "/")[1])["version"]["number"]

    def load(self, where, E):
        self.web("DELETE", f"/{where}"); s, t = self.web("PUT", f"/{where}", self.MAP)
        if s != 200: raise RuntimeError(t[:300])
        s, t = self.web("POST", f"/{where}/_bulk?refresh=true", "".join(json.dumps({"index": {"_id": e["id"]}}) + "\n" + json.dumps(e["event"]) + "\n" for e in E), kind="application/x-ndjson")
        if s != 200: raise RuntimeError(t[:300])
        return [i["index"]["_id"] for i in json.loads(t)["items"] if i["index"]["status"] >= 300]  # a line with another type in the same field is refused

    def ask(self, where, text):
        s, t = self.web("POST", f"/{where}/_search", {"size": 10000, "_source": False, "query": {"query_string": {"query": text.strip(), "analyze_wildcard": True}}})
        return ("ok", [h["_id"] for h in json.loads(t)["hits"]["hits"]]) if s == 200 else ("wrong", self.why(t))

    def check(self, text):
        # Our fields and indexes are not here, so exactly that complaint is fine. Every other one is a mistake in the query.
        s, t = self.web("POST", "/_query", {"query": text}); why = "" if s == 200 else self.why(t)
        parts = [l for l in why.splitlines() if l.strip() and not re.match(r"Found \d+ problems?", l)]
        return ("accepted", why) if s == 200 or (s == 400 and parts and all(re.search(r"Unknown (index|column) \[", l) for l in parts)) else ("wrong", why)

    def why(self, t):
        try: e = json.loads(t)["error"]; return (e.get("root_cause") or [e])[0].get("reason", "")[:1500]
        except (ValueError, KeyError, TypeError, IndexError): return t[:300]


class Splunk:
    def __init__(self, web): self.web = web

    def ready(self): return self.web("GET", "/services/server/info?output_mode=json")[0] == 200

    def version(self): return "Splunk " + json.loads(self.web("GET", "/services/server/info?output_mode=json")[1])["entry"][0]["content"]["version"]

    def load(self, where, E):
        self.web("POST", "/services/data/indexes", {"name": "catch"}, form=True)  # it says no when the index is there already, and that is fine
        self.web("POST", "/servicesNS/nobody/search/configs/conf-props", {"name": "catch:json", "KV_MODE": "json", "TRUNCATE": 0, "SHOULD_LINEMERGE": "false", "DATETIME_CONFIG": "CURRENT"}, form=True)
        for e in E:
            s, t = self.web("POST", "/services/receivers/simple?" + urllib.parse.urlencode({"index": "catch", "source": where, "sourcetype": "catch:json"}), json.dumps({"catch_id": e["id"], **e["event"]}, ensure_ascii=False))
            if s != 200: raise RuntimeError(t[:300])
        for _ in range(60):  # Splunk needs some seconds before a new line can be found
            if len(self.ask(where, "*")[1]) >= len(E): return []
            time.sleep(2)
        have = set(self.ask(where, "*")[1]); return [e["id"] for e in E if e["id"] not in have]

    def ask(self, where, text):
        text = "\n".join(l for l in text.strip().splitlines() if not l.startswith("`comment(")); first, _, rest = text.partition("\n|")
        q = f'search index=catch source="{where}" ({first.strip()})' + (f"\n|{rest}" if rest else "") + "\n| table catch_id"
        s, t = self.web("POST", "/services/search/v2/jobs", {"search": q, "exec_mode": "oneshot", "output_mode": "json", "count": 0, "earliest_time": "0", "latest_time": "+10y"}, form=True)
        return ("ok", [r["catch_id"] for r in json.loads(t)["results"] if r.get("catch_id")]) if s == 200 else ("wrong", t[:300])

    def check(self, text):
        s, t = self.web("POST", "/services/search/v2/parser", {"q": "search " + "\n".join(l for l in text.strip().splitlines() if not l.startswith("`comment(")), "parse_only": "true", "output_mode": "json"}, form=True)
        return ("accepted", "") if s == 200 else ("wrong", t[:300])


def run(name, siem, here=HERE):
    out = {}
    for d, p in packs(here):
        text, no = (d / "siem" / f"{name}.txt").read_text(), d.name[:3]; k = kind(name, text)
        if k == "none": out[no] = {"is": "not available"}; continue
        if k == "check": word, why = siem.check(text); out[no] = {"is": word, **({"says": why} if why else {})}; continue
        r = {"is": "same", "files": {}}
        for f, E in events(d).items():
            where = f"catch-{no}-{f.removesuffix('.jsonl')}".lower(); lost = siem.load(where, E); word, got = siem.ask(where, text)
            if word == "wrong": r = {"is": "wrong", "says": got}; break
            want = p["results"][next(v for v, r, _ in p["rules"] if r == "rule.yml")].get(f, []); x = {"lines": len(E), "rule": len(want), "query": len(set(got))}
            if set(got) != set(want): r["is"] = "different"; x |= {"only the rule": sorted(set(want) - set(got)), "only the query": sorted(set(got) - set(want))}
            if lost: x["not loaded"] = lost
            r["files"][f] = x
        out[no] = r
        print(f"{no}  {r['is']:<14}{p['title']}")
    return out


def docker(name, a):
    if subprocess.run(["docker", "info"], capture_output=True).returncode: sys.exit("Docker does not answer. Start it, or use --url.")
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True); word = "Aa1-" + secrets.token_urlsafe(18)
    if name == "elastic": url, auth, port, env = "http://127.0.0.1:9200", "", "127.0.0.1:9200:9200", ["discovery.type=single-node", "xpack.security.enabled=false", "ES_JAVA_OPTS=-Xms1g -Xmx1g"]
    else: url, auth, port, env = "https://127.0.0.1:8089", f"admin:{word}", "127.0.0.1:8089:8089", ["SPLUNK_START_ARGS=--accept-license", "SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com", "SPLUNK_PASSWORD"]
    r = subprocess.run(["docker", "run", "-d", "--name", NAME, "-p", port, *[x for e in env for x in ("-e", e)], a.image or IMAGE[name]], env={**__import__("os").environ, "SPLUNK_PASSWORD": word})
    if r.returncode: sys.exit("The container did not start.")
    return url, auth


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); p.add_argument("what", choices=["plan", "elastic", "splunk"]); p.add_argument("--url"); p.add_argument("--image"); p.add_argument("--keep", action="store_true"); p.add_argument("--accept-splunk-license", action="store_true"); p.add_argument("--out", default=str(HERE / "siem-results.json")); a = p.parse_args()
    if a.what == "plan":
        for name in ("elastic", "splunk"):
            K = {}
            for d, _ in packs(): K.setdefault(kind(name, (d / "siem" / f"{name}.txt").read_text()), []).append(d.name[:3])
            print(f"{name}\n  over our events ({len(K.get('run', []))}): {' '.join(K.get('run', []))}\n  only understood or not ({len(K.get('check', []))}): {' '.join(K.get('check', []))}\n  no query ({len(K.get('none', []))}): {' '.join(K.get('none', []))}")
        print("sentinel\n  not here: Sentinel runs only in the cloud of Microsoft."); return 0
    if a.what == "splunk" and not a.url and not a.accept_splunk_license: print("Read the licence of Splunk, then add --accept-splunk-license. This script does not accept it for you."); return 2
    env = __import__("os").environ; url, auth = (a.url, env.get("SIEM_LOGIN", "")) if a.url else docker(a.what, a)
    try:
        siem = {"elastic": Elastic, "splunk": Splunk}[a.what](Web(url, auth))
        for _ in range(150):
            try:
                if siem.ready(): break
            except OSError: pass
            time.sleep(2)
        else: print("It did not answer in five minutes."); return 2
        res = {"siem": siem.version(), "day": datetime.date.today().isoformat(), "packs": run(a.what, siem)}
    finally:
        if not a.url and not a.keep: subprocess.run(["docker", "rm", "-f", "-v", NAME], capture_output=True)
    f = pathlib.Path(a.out); both = json.loads(f.read_text()) if f.exists() else {}; both[a.what] = res; f.write_text(json.dumps(both, indent=1, ensure_ascii=False) + "\n")
    n = {}
    for r in res["packs"].values(): n[r["is"]] = n.get(r["is"], 0) + 1
    print(f"\n{res['siem']}: " + ", ".join(f"{v} {k}" for k, v in sorted(n.items())) + f"\nWritten to {f}"); return int(bool(n.get("different") or n.get("wrong")))


if __name__ == "__main__": sys.exit(main())
