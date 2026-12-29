"""A small reader for the part of Sigma that our rules use. It is here so that a rule can be tested without a SIEM and without packages, except PyYAML.

Known: contains, startswith, endswith, re, i, exists, fieldref, gte, all, cased, null, lists, lists of maps, and "and / or / not / 1 of x* / all of x*". Anything else is an error, and never a silent "no".
A field may go through a list: requestObject.spec.containers.securityContext.privileged is true when it is true for one container. A SIEM may need an extra step for that.
"""
import re
KNOWN = {"contains", "startswith", "endswith", "re", "i", "exists", "fieldref", "all", "cased", "gte"}


def values(event, path):
    """Every value at this path. First the whole name (some fields have dots in it), then step by step."""
    if isinstance(event, list): return [v for x in event for v in values(x, path)]
    if not isinstance(event, dict): return []
    if path in event: return event[path] if isinstance(event[path], list) else [event[path]]
    out, parts = [], path.split(".")
    for i in range(1, len(parts)):
        head = ".".join(parts[:i])
        if head in event: out += values(event[head], ".".join(parts[i:]))
    return out


def test(event, key, want):
    name, *mods = key.split("|"); bad = set(mods) - KNOWN
    if bad: raise ValueError(f"this reader does not know {bad}")
    have = [v for v in values(event, name) if v is not None]
    if "exists" in mods: return bool(have) == want
    wants = want if isinstance(want, list) else [want]
    def one(w):
        if w is None: return not have
        if "fieldref" in mods: return any(v == o for v in have for o in values(event, w) if o is not None)
        if "gte" in mods: return any(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= w for v in have)
        if "re" in mods: return any(re.search(w, str(v), re.I if "i" in mods else 0) for v in have)
        if isinstance(w, (bool, int)): return any(v == w and isinstance(v, bool) == isinstance(w, bool) for v in have)
        low = (lambda s: str(s)) if "cased" in mods else (lambda s: str(s).lower()); w = low(w)
        f = str.__contains__ if "contains" in mods else str.startswith if "startswith" in mods else str.endswith if "endswith" in mods else str.__eq__
        return any(f(low(v), w) for v in have)
    return (all if "all" in mods else any)(one(w) for w in wants)


def block(event, b): return any(block(event, x) for x in b) if isinstance(b, list) else all(test(event, k, v) for k, v in b.items())


def fires(rule, event):
    d = rule["detection"]; names = [n for n in d if n != "condition"]; words = re.findall(r"\(|\)|[\w*]+", d["condition"]); at = 0
    def peek(): return words[at] if at < len(words) else None
    def take():
        nonlocal at; at += 1; return words[at - 1]
    def either():
        v = both()
        while peek() == "or": take(); w = both(); v = v or w
        return v
    def both():
        v = single()
        while peek() == "and": take(); w = single(); v = v and w
        return v
    def single():
        w = take()
        if w == "not": return not single()
        if w == "(":
            v = either()
            if take() != ")": raise ValueError("a bracket is open")
            return v
        if w in ("1", "all") and peek() == "of":
            take(); p = take(); m = [n for n in names if re.fullmatch(p.replace("*", ".*"), n)]
            if not m: raise ValueError(f"nothing is called {p}")
            return (any if w == "1" else all)(block(event, d[n]) for n in m)
        if w not in names: raise ValueError(f"the condition names {w}, and the rule has no such part")
        return block(event, d[w])
    v = either()
    if at != len(words): raise ValueError("the condition has words left over")
    return bool(v)
