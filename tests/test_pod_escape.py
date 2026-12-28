from test_session import load

esc = load("hunting/pod_can_escape.py")
rbac = load("hunting/who_can_make_pods.py")
lab = load("lab/pod-to-node/run.py")


def test_escape_pod_is_flagged():
    pod = {"kind": "Pod", "metadata": {"name": "x"},
           "spec": {"volumes": [{"name": "r", "hostPath": {"path": "/"}}],
                    "containers": [{"name": "c", "securityContext": {"privileged": True}}]}}
    fs = esc.findings(pod)
    assert any("host path /" in f for f in fs)
    assert any("privileged" in f for f in fs)


def test_benign_pod_is_clean():
    pod = {"kind": "Pod", "metadata": {"name": "web"},
           "spec": {"containers": [{"name": "c",
                    "securityContext": {"runAsNonRoot": True, "allowPrivilegeEscalation": False}}]}}
    assert esc.findings(pod) == []


def test_workload_template_is_read():
    deploy = {"kind": "Deployment", "metadata": {"name": "d"},
              "spec": {"template": {"spec": {"hostPID": True,
                       "containers": [{"name": "c"}]}}}}
    assert any("host process" in f for f in esc.findings(deploy))


def test_dangerous_capability_is_flagged():
    pod = {"kind": "Pod", "metadata": {"name": "x"},
           "spec": {"containers": [{"name": "c",
                    "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}}]}}
    assert any("SYS_ADMIN" in f for f in esc.findings(pod))


def test_rbac_lists_only_pod_makers_and_reachers():
    data = {"roles": [{"name": "dev", "rules": [{"resources": ["pods"], "verbs": ["create"]}]},
                      {"name": "viewer", "rules": [{"resources": ["pods"], "verbs": ["get", "list"]}]}],
            "bindings": [{"role": "dev", "subjects": ["alice"]},
                         {"role": "viewer", "subjects": ["bob"]}]}
    who = rbac.analyze(data)
    assert "alice" in who and "create" in who["alice"]
    assert "bob" not in who  # read-only is not a pod maker or reacher


def test_lab_escape_exposes_neighbour_tokens():
    assert esc.findings(lab.BENIGN) == []
    assert esc.findings(lab.ESCAPE)  # the escape pod is flagged
    # every neighbour has a readable token path once the host root is mounted
    assert all(lab.token_path(n).endswith("/token") for n in lab.NEIGHBOURS)


def test_a_harmless_folder_of_the_node_is_not_flagged():
    pod = lambda path: {"kind": "Pod", "spec": {"volumes": [{"name": "v", "hostPath": {"path": path}}], "containers": [{"name": "c"}]}}
    assert esc.findings(pod("/mnt/build-cache")) == []  # "/" in the list once matched every folder
    assert esc.findings(pod("/")) and esc.findings(pod("/var/lib/kubelet/pods"))
