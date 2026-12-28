import json, os, pathlib, shutil, subprocess, sys
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
web, rot, weak = load("hunting/web_process_story.py"), load("hunting/rotate_list.py"), load("hunting/weak_app.py")
ev = lambda t, **k: {"UtcTime": f"2026-12-01 10:00:{t:02d}", "Computer": "shop-1", **k}


def test_story():
    E = [ev(1, Image="/usr/bin/dash", ParentImage="/usr/bin/node", CommandLine="sh -c secret"), ev(2, Image="/usr/bin/node", TargetFilename="/srv/shop/.env"), ev(3, Image="/usr/bin/node", DestinationIp="169.254.169.254"),
         ev(4, Image="/usr/bin/node", DestinationHostname="db.example.com", DestinationIp="10.0.4.7"), ev(5, Image="/usr/bin/node", DestinationIp="203.0.113.9"), ev(6, Image="/usr/bin/node", TargetFilename="/home/deploy/.ssh/authorized_keys")]
    s = web.stories(E, ["10.0.4.0/24"])["shop-1"]
    assert s["sure"] and s["in"] and s["cloud"] and s["keys"] == ["/srv/shop/.env"] and s["out"] == {"203.0.113.9"} and s["stay"] == ["/home/deploy/.ssh/authorized_keys"] and "secret" not in json.dumps(s["line"])


def test_story_normal_days():
    start = web.stories([ev(1, Image="/usr/bin/node", TargetFilename="/srv/shop/.env")]); assert not start["shop-1"]["sure"]  # each start reads the settings
    assert not web.stories([ev(1, Image="/usr/bin/dash", ParentImage="/usr/sbin/sshd"), ev(2, Image="/usr/bin/vim", TargetFilename="/home/a/.ssh/authorized_keys"), ev(3, Image="/usr/bin/node", DestinationIp="127.0.0.1")])
    d = web.stories([{"Timestamp": "2026-12-01T10:00:00Z", "DeviceName": "w", "FileName": "bash", "InitiatingProcessFileName": "node"}, {"Timestamp": "2026-12-01T10:00:01Z", "DeviceName": "w", "InitiatingProcessFileName": "node", "RemoteIP": "203.0.113.9"}])
    assert d["w"]["sure"]  # the names of Defender work too
    assert web.base("/usr/sbin/php-fpm8.3") == "php-fpm" and web.base("C:\\x\\node.exe") == "node" and web.base("/usr/bin/python3.12") == "python3"


def test_rotation_order(tmp_path, capsys, monkeypatch):
    f = tmp_path / ".env"; f.write_text("# x\nPORT=80\nDATABASE_URL=postgres://u:topsecret@h/d\nexport OPENAI_API_KEY='sk-topsecret'\nAWS_SECRET_ACCESS_KEY=topsecret\nNEXT_PUBLIC_MAP_KEY=1\nNEXTAUTH_SECRET=topsecret\nVAULT_TOKEN=topsecret\nMYSTERY_TOKEN=a\n")
    R = rot.sort_names(rot.names_of(f.read_text())); assert [r[2] for r in R] == ["VAULT_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "DATABASE_URL", "NEXTAUTH_SECRET", "MYSTERY_TOKEN"]
    monkeypatch.setattr(sys, "argv", ["x", "--file", str(f)]); rot.main(); assert "topsecret" not in capsys.readouterr().out


def test_weak_versions(tmp_path):
    for n, p in {"a": {"node_modules/react-server-dom-webpack": {"version": "19.1.1"}, "node_modules/next": {"version": "16.0.3"}}, "b": {"node_modules/react-server-dom-webpack": {"version": "19.2.1"}}}.items():
        (tmp_path / n).mkdir(); (tmp_path / n / "package-lock.json").write_text(json.dumps({"packages": {"": {"name": n}, **p}}))
    (tmp_path / "c").mkdir(); (tmp_path / "c/yarn.lock").write_text('"react-server-dom-turbopack@^19.0.0":\n  version "19.0.0"\n'); (tmp_path / "d").mkdir(); (tmp_path / "d/pnpm-lock.yaml").write_text("packages:\n\n  react-server-dom-parcel@19.2.0(react@19.2.0):\n    resolution: {}\n  react-server-dom-parcel@19.0.1:\n    resolution: {}\n")
    out, seen, nxt = weak.look(tmp_path); assert seen == 4 and [(f.parent.name, v) for f, _, v, _ in out] == [("a", "19.1.1"), ("c", "19.0.0"), ("d", "19.2.0")] and [v for _, v in nxt] == ["16.0.3"]
    assert [v for _, _, v, _ in weak.look(tmp_path, [("next", "16.0.0", "16.0.7")])[0]] == ["16.0.3"]


@pytest.mark.parametrize("name,event,want", [
    ("web_server_writes_a_way_back.yml", {"Image": "/usr/bin/node", "TargetFilename": "/home/deploy/.ssh/authorized_keys"}, True), ("web_server_writes_a_way_back.yml", {"Image": "/usr/bin/node", "TargetFilename": "/srv/shop/cache/1"}, False),
    ("web_server_writes_a_way_back.yml", {"Image": "/usr/bin/ansible", "TargetFilename": "/home/deploy/.ssh/authorized_keys"}, False), ("aws_ai_model_access_requested.yml", {"eventSource": "bedrock.amazonaws.com", "eventName": "PutUseCaseForModelAccess"}, True), ("aws_ai_model_access_requested.yml", {"eventSource": "bedrock.amazonaws.com", "eventName": "InvokeModel"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_lab_one():
    n = shutil.which("node")
    if not n or int(subprocess.run([n, "-p", "process.versions.node.split('.')[0]"], capture_output=True, text=True).stdout) < 22: pytest.skip("needs Node 22 or newer")
    js = "require('./lab/keys-in-app/run.js').run().then(r => console.log(JSON.stringify(r)))"; R = json.loads(subprocess.run([n, "-e", js], cwd=ROOT, capture_output=True, text=True, timeout=120, check=True).stdout)
    assert [(r["shell"], r["key"] != "no", r["tomorrow"], r["after"]) for r in R] == [("yes", True, "YES", "no")] * 3 + [("no", True, "YES", "no"), ("yes", False, "no", "no"), ("no", False, "no", "no")] and R[4]["inside"] == 100 and R[5]["inside"] < 20


def test_lab_two():
    if not sys.platform.startswith("linux") or os.geteuid() or not os.path.exists("/usr/sbin/sshd"): pytest.skip("needs Linux, root and sshd")
    assert [r[1:] for r in load("lab/keys-in-app/after_patch.py").run()] == [("yes", "YES"), ("no", "no"), ("yes", "no"), ("yes", "no")]
