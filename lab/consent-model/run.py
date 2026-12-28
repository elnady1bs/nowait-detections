#!/usr/bin/env python3
"""Harmless lab: a person said yes to a strange app. What ends its access to the mailbox, and what only looks like it?

  python3 lab/consent-model/run.py

THIS IS A MODEL. No cloud, no account, no network. A small sign-in service in this file follows the rules that Microsoft writes down for Entra ID:
  which change ends which token:  https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
  what a disabled app can do:     https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing
  what taking back a yes does:    https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions
So it does not prove how Entra behaves. It shows what follows from these rules when you put them together. Try the last table in a test tenant.
"""
import itertools

HOUR = 60  # minutes. An access token lives for about one hour, a refresh token for 90 days
# Microsoft's table, for refresh tokens. "phone" is a program on a device, "server" is a program that keeps its own secret. True: this change ends the token.
ENDS = {"The user changes the password": {"phone": True, "passkey phone": False, "server": False}, "Admin sets a new password (Entra portal)": {"phone": True, "passkey phone": True, "server": False}, "Admin sets a new password (M365 portal)": {"phone": True, "passkey phone": True, "server": True},
        "Admin ends all sessions": {"phone": True, "passkey phone": True, "server": True}}


class Entra:
    """The small sign-in service: one user, one mailbox, apps, and a list of who said yes to what."""
    def __init__(self, consent="anyone"): self.t = 0; self.grants, self.off, self.gone, self.refresh, self.access, self.consent, self.asked = set(), set(), set(), {}, {}, consent, 0

    def sign_in(self, app, kind, verified=False, scope="Mail.Read"):
        """The user opens the link. Is there a question, and does the app get in?"""
        if app in self.off: return "refused"
        silent = app in self.grants
        if not silent:
            may = {"anyone": True, "low": verified and scope == "User.Read", "nobody": False}[self.consent]
            if not may: return "refused"
            self.asked += 1; self.grants.add(app); self.gone.discard(app)
        self.refresh[app] = (kind, self.t); self.access[app] = self.t; return "in, no question" if silent else "in, after a question"

    def renew(self, app):
        if app in self.refresh and app in self.grants and app not in self.off and self.t - self.refresh[app][1] < 90 * 24 * HOUR: self.access[app] = self.t

    def reads(self, app): return app in self.access and self.t - self.access[app] < HOUR

    def do(self, what, app):
        if what in ENDS: self.refresh = {a: r for a, r in self.refresh.items() if not ENDS[what][r[0]]}
        elif what == "The yes is taken back": self.grants.discard(app)
        elif what == "The app is switched off": self.off.add(app)
        elif what == "The app is deleted": self.grants.discard(app); self.refresh.pop(app, None); self.off.discard(app)
        elif what == "Users may not say yes any more": self.consent = "nobody"
        elif what != "Nothing": raise ValueError(what)


def story(steps, kind="server", consent="anyone"):
    """The user said yes. Then these steps, one after the other. Look now, two hours later, and after the user opens the same link again."""
    e = Entra(consent); first = e.sign_in("strange app", kind)
    if first == "refused": return first, False, False, "refused"
    for s in steps: e.do(s, "strange app")
    now = e.reads("strange app")
    for _ in range(4): e.t += 30; e.renew("strange app")
    return first, now, e.reads("strange app"), e.sign_in("strange app", kind)


ALONE = ["Nothing", *ENDS, "The yes is taken back", "The app is switched off", "The app is deleted", "Users may not say yes any more"]
PAIRS = [("Admin ends all sessions", "The yes is taken back"), ("The yes is taken back", "Users may not say yes any more"), ("The app is switched off", "The yes is taken back")]


def run():
    return {"alone": {(s, k): story([s], k)[1:] for s, k in itertools.product(ALONE, ("phone", "passkey phone", "server"))}, "pairs": {p: story(p)[1:] for p in PAIRS},
            "before": {c: Entra(c).sign_in("strange app", "server") for c in ("anyone", "low", "nobody")}, "calendar": Entra("low").sign_in("calendar helper", "server", True, "User.Read")}


if __name__ == "__main__":
    r = run(); y = lambda v: "READS" if v else "no"; print("A model of the written rules, not a test of Entra ID.\n")
    print(f"{'What we do after the yes':<44}{'Right now':<12}{'Two hours later, the app is':<42}{'The user opens':<22}\n{'':<56}{'on a phone':<13}{'phone+passkey':<16}{'on a server':<13}{'the link again'}")
    for s in ALONE: a = r["alone"]; print(f"{s:<44}{y(a[s, 'server'][0]):<12}{y(a[s, 'phone'][1]):<13}{y(a[s, 'passkey phone'][1]):<16}{y(a[s, 'server'][1]):<13}{a[s, 'server'][2]}")
    print("\nTwo steps together, app on a server")
    for p in PAIRS: v = r["pairs"][p]; print(f"{' + '.join(p):<72}{y(v[0]):<8}{y(v[1]):<8}{v[2]}")
    print("\nIf the setting had been different before the click"); names = {"anyone": "Everybody may say yes to everything", "low": "Only checked publishers, only small rights", "nobody": "An admin says yes"}
    for c, v in r["before"].items(): print(f"{names[c]:<44}strange app that wants the mail: {v}")
    print(f"{names['low']:<44}calendar helper of a checked publisher that wants the name: {r['calendar']}")
