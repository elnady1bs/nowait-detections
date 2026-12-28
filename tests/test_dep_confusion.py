from test_session import load

post = load("hunting/dependency_posture.py")
hunt = load("hunting/new_package_hunt.py")
lab = load("lab/dep-confusion/run.py")


def test_posture_public_fallback_sorts_first():
    flags = post.scan({"public_fallback_for_internal": True, "lockfile_pinned": False,
                       "install_scripts_enabled": True, "install_has_secrets": True, "install_has_network": True})
    assert len(flags) == 5
    assert "public fallback" in flags[0]


def test_posture_clean():
    flags = post.scan({"public_fallback_for_internal": False, "lockfile_pinned": True,
                       "install_scripts_enabled": False, "install_has_secrets": False, "install_has_network": False})
    assert flags == []


def test_hunt_near_miss_sorts_first():
    hits = hunt.look({
        "allow": ["express", "lodash", "internal-utils"],
        "dependencies": ["express", "left-pad", "expresss"],
    })
    assert len(hits) == 2
    assert "looks like approved package express" in hits[0]["reason"]
    assert "not on the allow-list" in hits[1]["reason"]


def test_hunt_install_network_flagged():
    hits = hunt.look({"allow": ["express"], "dependencies": ["express"],
                      "install_network": [{"host": "evil.example", "step": "postinstall"}]})
    assert len(hits) == 1 and "reached evil.example" in hits[0]["reason"]


def test_hunt_clean():
    hits = hunt.look({"allow": ["express", "lodash"], "dependencies": ["express", "lodash"]})
    assert hits == []


def test_lab_full_path_steals():
    r = lab.install(public_fallback=True, scripts_run=True, secrets_present=True, network_present=True)
    assert r["installed"] and r["stolen"]


def test_lab_private_registry_refuses():
    r = lab.install(public_fallback=False, scripts_run=True, secrets_present=True, network_present=True)
    assert not r["installed"] and not r["stolen"]


def test_lab_scripts_off_and_sandbox_stop_theft():
    assert lab.install(public_fallback=True, scripts_run=False, secrets_present=True, network_present=True)["stolen"] is False
    assert lab.install(public_fallback=True, scripts_run=True, secrets_present=False, network_present=False)["stolen"] is False
