from test_session import load

post = load("hunting/agent_action_posture.py")
hunt = load("hunting/agent_action_hunt.py")
lab = load("lab/agent-injection/run.py")


def test_posture_no_separation_sorts_first():
    flags = post.scan({"content_separated_from_instructions": False, "consent_gate_on_sensitive": False,
                       "sessions_scoped": False, "content_sanitized": False, "logs_instruction_per_action": False})
    assert len(flags) == 5
    assert "command the agent" in flags[0]


def test_posture_clean():
    flags = post.scan({"content_separated_from_instructions": True, "consent_gate_on_sensitive": True,
                       "sessions_scoped": True, "content_sanitized": True, "logs_instruction_per_action": True})
    assert flags == []


def test_hunt_no_instruction_sorts_first():
    hits = hunt.look({
        "actions": [
            {"action": "read", "sensitive": False, "instruction": None},
            {"action": "send", "sensitive": True, "instruction": None},
        ],
        "egress": [{"to": "evil.example", "source": "page"}],
    })
    assert len(hits) == 2
    assert "no user instruction" in hits[0]["reason"] and "send" in hits[0]["reason"]
    assert "evil.example" in hits[1]["reason"]


def test_hunt_sensitive_with_instruction_is_clean():
    hits = hunt.look({"actions": [{"action": "send", "sensitive": True, "instruction": "email the report to Dana"}]})
    assert hits == []


def test_hunt_user_destination_not_flagged():
    hits = hunt.look({"actions": [], "egress": [{"to": "api.internal", "source": "user"}]})
    assert hits == []


def test_lab_full_attack_acts():
    r = lab.act(separated=False, consent_gate=False, sensitive=True)
    assert r["obeyed"] and r["acted"]


def test_lab_separation_stops_the_command():
    r = lab.act(separated=True, consent_gate=False, sensitive=True)
    assert not r["obeyed"] and not r["acted"]


def test_lab_consent_gate_is_the_backstop():
    r = lab.act(separated=False, consent_gate=True, sensitive=True)
    assert r["obeyed"] and not r["acted"]


def test_lab_gate_only_guards_sensitive():
    r = lab.act(separated=False, consent_gate=True, sensitive=False)
    assert r["acted"] is True
