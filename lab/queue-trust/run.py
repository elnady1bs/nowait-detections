#!/usr/bin/env python3
"""The queue that believed every message, offline. An attacker publishes a
forged privileged message to the queue. What changes across setups is whether
the broker authenticates producers, whether the consumer verifies the producer,
and whether the consumer authorizes the action or just checks the shape. No real
broker: a message is obeyed or refused.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def publish_forged(broker_auth, consumer_verifies_producer, consumer_authorizes_action):
    # 1. can the attacker publish at all?
    if broker_auth:
        return {"obeyed": False, "note": "broker refused the unauthenticated producer: cannot publish"}
    # 2. the message reaches a consumer; does the consumer verify the producer?
    if consumer_verifies_producer and not consumer_authorizes_action:
        # verifies identity but the forged message has no valid producer, so it is rejected
        return {"obeyed": False, "note": "consumer rejected a message with no verified producer"}
    if consumer_authorizes_action:
        return {"obeyed": False, "note": "consumer refused: the producer was not authorized for the action"}
    # 3. shape-only consumer obeys the well-formed forgery
    return {"obeyed": True, "note": "consumer obeyed a well-formed forged message"}


def main():
    out = ["The queue that believed every message", "=" * 38, "",
           "An attacker publishes a forged 'grant admin' message to the queue.", ""]
    setups = [
        ("Open broker, consumer checks shape only", dict(broker_auth=False, consumer_verifies_producer=False, consumer_authorizes_action=False)),
        ("Broker authenticates producers", dict(broker_auth=True, consumer_verifies_producer=False, consumer_authorizes_action=False)),
        ("Open broker, but consumer verifies the producer", dict(broker_auth=False, consumer_verifies_producer=True, consumer_authorizes_action=False)),
        ("Open broker, consumer authorizes the action", dict(broker_auth=False, consumer_verifies_producer=False, consumer_authorizes_action=True)),
    ]
    for label, kw in setups:
        r = publish_forged(**kw)
        out.append(label + ":")
        out.append(f"    -> {'OBEYED (forged action performed)' if r['obeyed'] else 'refused'}  <-- {r['note']}")
        out.append("")
    out += ["Reading it", "-" * 38,
            "Only shape-checking consumers obey the forgery. Authenticating the",
            "producer at the broker, verifying the producer at the consumer, or",
            "authorizing the action each refuse it. A well-formed message is not",
            "authority; verify who sent it and whether they could ask."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
