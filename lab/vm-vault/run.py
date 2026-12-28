#!/usr/bin/env python3
"""The VM that could read the vault, offline. An attacker has reached a VM (via
its service or an SSRF) and tries to turn that into the vault's secrets. What
changes across setups is whether the metadata service is IMDSv2-only (so an SSRF
cannot mint the token) and whether the VM's role is scoped to its named secrets
(so a token reads one, not all). No real cloud: a token is minted or not, and a
read returns one secret, all of them, or none.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def steal(imdsv2, scoped):
    # 1. the attacker reaches the metadata address; can they mint the token?
    if imdsv2:
        return {"token": False, "secrets": "none", "breached": False,
                "note": "IMDSv2 required: the SSRF could not mint a token"}
    # 2. token in hand. how much of the vault does the role let it read?
    if scoped:
        return {"token": True, "secrets": "one", "breached": False,
                "note": "scoped role: the token reads only the workload's one secret"}
    return {"token": True, "secrets": "all", "breached": True,
            "note": "wildcard role: the token reads every secret in the vault"}


def main():
    out = ["The VM that could read the vault", "=" * 32, "",
           "An attacker has reached the VM and tries to reach the vault.", ""]
    setups = [
        ("Old metadata (request-only), wildcard role", dict(imdsv2=False, scoped=False)),
        ("IMDSv2 required, wildcard role", dict(imdsv2=True, scoped=False)),
        ("Old metadata, role scoped to named secrets", dict(imdsv2=False, scoped=True)),
        ("IMDSv2 required and role scoped", dict(imdsv2=True, scoped=True)),
    ]
    for label, kw in setups:
        r = steal(**kw)
        out.append(label + ":")
        out.append(f"    token minted: {'yes' if r['token'] else 'no'}, secrets read: {r['secrets']}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'WHOLE VAULT STOLEN' if r['breached'] else 'bounded or nothing'}")
        out.append("")
    out += ["Reading it", "-" * 32,
            "IMDSv2 stops the SSRF from minting the token: no token, no read. A",
            "scoped role bounds the read to the one secret the workload uses, so",
            "even a stolen token is not the vault. Either layer alone prevents the",
            "full breach; both together leave the attacker with nothing."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
