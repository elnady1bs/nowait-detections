from test_session import load

post = load("hunting/purchase_bot_posture.py")
hunt = load("hunting/purchase_velocity_hunt.py")
lab = load("lab/purchase-bot/run.py")


def test_posture_page_only_sorts_first():
    flags = post.scan({"controls_on_api": False, "server_side_cap": False,
                       "mass_signup_stopped": False, "velocity_detection": False})
    assert len(flags) == 4
    assert "only on the page" in flags[0]


def test_posture_clean():
    flags = post.scan({"controls_on_api": True, "server_side_cap": True,
                       "mass_signup_stopped": True, "velocity_detection": True})
    assert flags == []


def test_hunt_fast_purchase_sorts_first():
    hits = hunt.look({
        "human_floor_ms": 2000,
        "purchases": [
            {"cart_to_checkout_ms": 120, "source": "203.0.113.0/24"},
            {"cart_to_checkout_ms": 140, "source": "203.0.113.0/24"},
        ],
        "resale_sightings": [{"item": "TKT-1"}],
    })
    assert hits[0]["rank"] == 0 and "faster than a human can" in hits[0]["reason"]
    assert any("shared network" in h["reason"] for h in hits)
    assert any("resale site" in h["reason"] for h in hits)


def test_hunt_human_speed_is_clean():
    hits = hunt.look({"human_floor_ms": 2000, "purchases": [{"cart_to_checkout_ms": 9000, "source": "a"}]})
    assert hits == []


def test_hunt_clean():
    hits = hunt.look({"human_floor_ms": 2000,
                      "purchases": [{"cart_to_checkout_ms": 5000, "source": "x"}, {"cart_to_checkout_ms": 6000, "source": "y"}]})
    assert hits == []


def test_lab_full_chain_harvests():
    r = lab.run(controls_on_api=False, server_side_cap=False, mass_signup_stopped=False)
    assert r["reached"] and r["harvested"]


def test_lab_api_controls_block():
    r = lab.run(controls_on_api=True, server_side_cap=False, mass_signup_stopped=False)
    assert not r["reached"] and not r["harvested"]


def test_lab_cap_alone_insufficient_with_army():
    r = lab.run(controls_on_api=False, server_side_cap=True, mass_signup_stopped=False)
    assert r["reached"] and r["harvested"]


def test_lab_cap_plus_no_army_bounds_it():
    r = lab.run(controls_on_api=False, server_side_cap=True, mass_signup_stopped=True)
    assert r["reached"] and not r["harvested"]
