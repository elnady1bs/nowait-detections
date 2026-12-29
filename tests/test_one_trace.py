import collections
from test_session import load


def test_two_orders_can_be_told_apart_and_the_queue_loses_the_thread():
    e = load("lab/one-trace/run.py").run(); by = collections.defaultdict(list); [by[x["trace_id"]].append(x["service"]) for x in e]
    assert sorted(len(v) for v in by.values()) == [1, 1, 6, 6] and [v for v in by.values() if len(v) == 1] == [["mail"], ["mail"]]
