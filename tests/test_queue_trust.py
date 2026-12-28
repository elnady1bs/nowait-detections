from test_session import load

post = load("hunting/queue_trust_posture.py")
hunt = load("hunting/forged_message_hunt.py")
lab = load("lab/queue-trust/run.py")


def test_posture_privileged_shape_only_sorts_first():
    flags = post.scan({
        "broker_requires_producer_auth": False,
        "consumers": [
            {"name": "logs", "privileged": False, "checks": "shape", "records_producer": True},
            {"name": "payments", "privileged": True, "checks": "shape", "records_producer": True},
        ],
    })
    assert "payments" in flags[0] and "privileged action" in flags[0]
    assert any("anonymous producers" in f for f in flags)


def test_posture_clean():
    flags = post.scan({
        "broker_requires_producer_auth": True,
        "consumers": [{"name": "payments", "privileged": True, "checks": "producer", "records_producer": True}],
    })
    assert flags == []


def test_posture_flags_missing_producer_record():
    flags = post.scan({
        "broker_requires_producer_auth": True,
        "consumers": [{"name": "payments", "privileged": True, "checks": "producer", "records_producer": False}],
    })
    assert any("does not record the producer" in f for f in flags)


def test_hunt_no_producer_sorts_first():
    hits = hunt.look({
        "allowed": {"refund": "payments", "grant": "identity"},
        "events": [
            {"type": "action", "action": "grant", "producer": "orders"},
            {"type": "action", "action": "refund", "producer": None},
        ],
    })
    assert len(hits) == 2
    assert "no producer identity" in hits[0]["reason"]


def test_hunt_wrong_producer():
    hits = hunt.look({"allowed": {"grant": "identity"}, "events": [{"type": "action", "action": "grant", "producer": "orders"}]})
    assert len(hits) == 1 and "not identity which is allowed" in hits[0]["reason"]


def test_hunt_authorized_producer_is_quiet():
    hits = hunt.look({"allowed": {"refund": "payments"}, "events": [{"type": "action", "action": "refund", "producer": "payments"}]})
    assert hits == []


def test_lab_open_shape_only_obeys():
    assert lab.publish_forged(broker_auth=False, consumer_verifies_producer=False, consumer_authorizes_action=False)["obeyed"] is True


def test_lab_broker_auth_refuses():
    assert lab.publish_forged(broker_auth=True, consumer_verifies_producer=False, consumer_authorizes_action=False)["obeyed"] is False


def test_lab_verify_and_authorize_refuse():
    assert lab.publish_forged(broker_auth=False, consumer_verifies_producer=True, consumer_authorizes_action=False)["obeyed"] is False
    assert lab.publish_forged(broker_auth=False, consumer_verifies_producer=False, consumer_authorizes_action=True)["obeyed"] is False
