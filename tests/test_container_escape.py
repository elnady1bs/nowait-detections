from test_session import load

post = load("hunting/pod_privilege_posture.py")
hunt = load("hunting/escape_hunt.py")
lab = load("lab/container-escape/run.py")


def test_posture_privileged_sorts_first():
    flags = post.scan({
        "exceptions": [],
        "pods": [
            {"ns": "app", "name": "web", "hostPath": True},
            {"ns": "app", "name": "worker", "privileged": True},
        ],
    })
    assert len(flags) == 2
    assert "is privileged" in flags[0]       # full escape first
    assert "hostPath" in flags[1]


def test_posture_exception_is_passed():
    flags = post.scan({
        "exceptions": ["kube-system/node-agent"],
        "pods": [{"ns": "kube-system", "name": "node-agent", "privileged": True}],
    })
    assert flags == []


def test_posture_clean():
    flags = post.scan({"pods": [{"ns": "app", "name": "web"}]})
    assert flags == []


def test_hunt_spread_sorts_first():
    hits = hunt.look([
        {"type": "token_read", "pod": "app/web", "token_owner": "db/reader"},
        {"type": "host_process", "pod": "app/web", "on_node": True},
        {"type": "deploy", "kind": "DaemonSet", "privileged": True, "by": "node:ip-10-0-1-5"},
    ], known_agents=[], pipeline=["ci-deployer"])
    assert len(hits) == 3
    assert "DaemonSet" in hits[0]["reason"]   # the spread is loudest


def test_hunt_passes_pipeline_and_agents():
    hits = hunt.look([
        {"type": "deploy", "kind": "DaemonSet", "privileged": True, "by": "ci-deployer"},
        {"type": "host_process", "pod": "kube-system/node-agent", "on_node": True},
        {"type": "token_read", "pod": "app/web", "token_owner": "app/web"},
    ], known_agents=["kube-system/node-agent"], pipeline=["ci-deployer"])
    assert hits == []


def test_lab_no_controls_takes_the_fleet():
    r = lab.attack(privilege_allowed=True, node_identity_local=False, tokens_on_disk=True)
    assert r["escaped"] and r["fleet"] and r["tokens"] == lab.PODS_ON_NODE


def test_lab_admission_denies_escape():
    r = lab.attack(privilege_allowed=False, node_identity_local=False, tokens_on_disk=True)
    assert not r["escaped"] and not r["fleet"] and r["tokens"] == 0


def test_lab_local_identity_contains_escape():
    r = lab.attack(privilege_allowed=True, node_identity_local=True, tokens_on_disk=False)
    assert r["escaped"] and not r["fleet"] and r["tokens"] == 0
