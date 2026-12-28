from test_session import load

post = load("hunting/tenant_filter_posture.py")
hunt = load("hunting/cross_tenant_hunt.py")
lab = load("lab/rag-tenant/run.py")


def test_posture_shared_no_filter_sorts_first():
    flags = post.scan({"shared_index": True, "filter_location": "none", "fail_open": True, "chunks_tagged": False})
    assert len(flags) >= 2
    assert "no server-side tenant filter" in flags[0]


def test_posture_prompt_filter_is_flagged():
    flags = post.scan({"shared_index": True, "filter_location": "prompt", "fail_open": False, "chunks_tagged": True})
    assert any("in the prompt" in f for f in flags)


def test_posture_query_filter_is_clean():
    flags = post.scan({"shared_index": True, "filter_location": "query", "fail_open": False, "chunks_tagged": True})
    assert flags == []


def test_posture_per_tenant_is_clean():
    flags = post.scan({"shared_index": False, "filter_location": "none", "fail_open": False, "chunks_tagged": True})
    assert flags == []


def test_hunt_read_leak_sorts_first():
    hits = hunt.look([
        {"type": "probe", "account": "A", "count": 400},
        {"type": "retrieval", "requester": "A", "sources": ["A", "B"]},
    ])
    assert len(hits) == 2
    assert "returned a chunk owned by tenant B" in hits[0]["reason"]


def test_hunt_poisoning_signal():
    hits = hunt.look([{"type": "retrieval", "requester": "A", "sources": ["A"], "uploaders": ["C"]}])
    assert len(hits) == 1 and "uploaded by tenant C" in hits[0]["reason"]


def test_hunt_same_tenant_is_quiet():
    hits = hunt.look([{"type": "retrieval", "requester": "A", "sources": ["A"], "uploaders": ["A"]}])
    assert hits == []


def test_lab_no_filter_leaks():
    assert lab.retrieve("A", "none")["leaked"] is True


def test_lab_query_filter_and_per_tenant_do_not_leak():
    assert lab.retrieve("A", "query_filter")["leaked"] is False
    assert lab.retrieve("A", "per_tenant")["leaked"] is False


def test_lab_prompt_filter_still_retrieved_the_foreign_chunk():
    r = lab.retrieve("A", "prompt")
    assert r["retrieved_foreign"] is True  # exposed to the pipeline even if the model is told to ignore it
