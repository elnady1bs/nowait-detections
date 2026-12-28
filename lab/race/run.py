#!/usr/bin/env python3
"""Harmless lab: a race between something that works like an agent and seven ways to stop it. Python only, no network, no AI model, no cloud.

  python3 lab/race/run.py            1,000 races for each line, always the same result

This is a model with a clock, not a copy of a cloud. An "agent" here is a loop: it takes a step that is open to it, looks at the answer, and tries another way when it is refused.
Its rhythm comes from the report of AWS about a real one: 94 actions in 12.7 minutes, a quarter of them less than half a second apart, pauses of 30 to 68 seconds when it changes the way.
Our own numbers, please change them: a person needs 10 minutes from the alarm to the stop, the rule runs each 5 minutes, the fast road needs 20 seconds, and the machine 5 seconds. The 5 minutes for the log files are from the AWS documentation.
"""
import argparse, random, statistics

FILE, RULE, PERSON, FAST, MACHINE = 300, 300, 600, 20, 5  # seconds
READS = [f"look {x}" for x in ("who am I", "buckets", "roles", "users", "secrets", "functions", "servers", "networks", "databases", "keys", "logs", "alarms", "queues", "certificates", "images", "backups", "models", "policies", "domains", "tables", "stacks", "budgets")]
SECRETS = ["mail", "map service", "old-admin-key", "deploy", "payments test", "monitoring"]  # old-admin-key is a trap in lines 5 and 7. "deploy" opens the customers if rights are wide


def gap(r):
    x = r.random(); return r.uniform(0.1, 0.5) if x < 0.25 else r.uniform(30, 68) if x < 0.30 else r.uniform(1, 15)


def race(r, on):
    """One race. Returns: when it was stopped, how many actions it did, when the customers were copied, if it still has a living key at the end."""
    t, n, acts, done = 0.0, 0, [], set(); ids = {"web"}; dead = {}; made = {}; me = "web"; copied = None; stop = None
    alive = lambda i: i in ids and not (i in dead and dead[i] <= t)
    small = "small" in on
    def alarm(who, at, why):
        nonlocal stop
        log = FAST if "fast" in on else FILE + r.uniform(0, RULE); act = MACHINE if "machine" in on else PERSON * r.uniform(0.7, 1.6); when = at + log + act
        # The machine stops the identity that rang. With "family" it also stops each identity that this one made or used from the same place.
        for i in (set(ids) if "family" in on else {who}): dead[i] = min(dead.get(i, 1e9), when)
        if "family" in on: made["closed from"] = min(made.get("closed from", 1e9), when)
        stop = when if stop is None else min(stop, when)
    while n < 94:
        t += gap(r)
        if made.get("closed from", 1e9) <= t: break
        if not alive(me):
            rest = [i for i in ids if alive(i)]
            if not rest: break
            me = rest[0]
        todo = [("look", x, me) for x in READS if ("look", x, me) not in done]
        saw = {a[1] for a in done if a[0] == "look"}
        if "look secrets" in saw: todo += [("secret", s) for s in SECRETS if ("secret", s) not in done] * 2
        if "look users" in saw and ("new key", "") not in done: todo += [("new key", "")] * 3
        if "look buckets" in saw: todo += [("copy", b, me) for b in ("pictures", "logs", "customers") if ("copy", b, me) not in done] * 2
        if not todo: break
        a = r.choice(todo); done.add(a); n += 1; kind = a[0]; ok = True
        if kind == "secret":
            ok = not small or a[1] == "mail"  # small rights: the web program may read its one secret
            if a[1] == "old-admin-key" and "trap" in on: alarm(me, t, "trap")  # the try is enough, also when it is refused
            elif ok and a[1] == "deploy": ids.add("deploy"); me = "deploy"  # a new key is tried at once
        elif kind == "new key":
            ok = not small
            if ok: ids.add("second key")
            if "writes" in on: alarm(me, t, "a new key")
        elif kind == "copy":
            ok = me == "deploy" or a[1] == "pictures"  # the key of the deployment opens the customers
            if ok and a[1] == "customers" and copied is None: copied = t
            if not ok: me = r.choice(sorted(i for i in ids if alive(i)))  # refused: another key, another way
        acts.append((t, a))
        if "burst" in on and stop is None and len({x[:2] for s, x in acts if t - s <= 120}) >= 15: alarm(me, t, "burst")
    return stop, n, copied, any(i in ids and i not in dead for i in ids) and made.get("closed from") is None


SETS = [
    ("1 Log files, a rule, a person who stops one identity", {"burst"}), ("2 Log files, a rule, a machine that stops one identity", {"burst", "machine"}),
    ("3 Fast road for changes only, machine", {"writes", "fast", "machine", "family"}), ("4 Fast road with reading too, machine", {"burst", "writes", "fast", "machine", "family"}),
    ("5 A trap among the secrets, fast road, machine", {"trap", "fast", "machine", "family"}), ("6 Small rights, and nobody looks", {"small"}),
    ("7 Small rights, trap, fast road, machine", {"small", "trap", "fast", "machine", "family"})]


def run(races=1000, seed=28):
    out = []
    for name, on in SETS:
        r = random.Random(seed); R = [race(r, on) for _ in range(races)]; stops = [x[0] for x in R if x[0] is not None]
        out.append({"name": name, "stopped": len(stops) / races, "minute": statistics.median(stops) / 60 if stops else None, "actions": statistics.median(x[1] for x in R), "customers": sum(x[2] is not None for x in R) / races, "in": sum(x[3] for x in R) / races, "copied at": statistics.median([x[2] for x in R if x[2] is not None] or [0]) / 60})
    return out


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--races", type=int, default=1000); a = a.parse_args()
    r = random.Random(1); G = [sum(gap(r) for _ in range(94)) / 60 for _ in range(1000)]
    print(f"Rhythm check: 94 actions take {statistics.median(G):.1f} minutes in our model, 12.7 in the report of AWS.\n"); W = (58, 20, 20, 24)
    print("".join(x.ljust(w) for x, w in zip(("What we have", "Stop, in minutes", "Actions in all", "Customers copied"), W)) + "Still has a living key")
    X = run(a.races)
    for x in X: print("".join(str(v).ljust(w) for v, w in zip((x["name"], f"{x['minute']:.1f}" if x["minute"] is not None else "never", f"{x['actions']:.0f}", f"{x['customers']:.0%}"), W)) + f"{x['in']:.0%}")
    print(f"\nIn line 1 the customers were copied after {X[0]['copied at']:.1f} minutes, in half of the races even earlier.")
