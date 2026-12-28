#!/usr/bin/env python3
"""A stranger was in this server. Which keys do we change, and which one first? Reads the NAMES of the settings and gives a list in order. It prints no value and sends nothing.

  sudo rotate_list.py --pid 4312              the program that runs now (Linux)
  rotate_list.py --file .env --file worker.env
  rotate_list.py --names names.txt            one name in each line, if you do not want to give a script your keys

The order comes from one question: what does a thief lose you in the first hour? Money and new servers, then data, then the rest. It is a start. Your own list is better, because you know what a name means.
"""
import argparse, pathlib, re, sys

KINDS = [  # order, kind, name, first the limit that works now, then the change
    (1, "Cloud account", r"^(AWS_(ACCESS_KEY|SECRET|SESSION)|AZURE_CLIENT_(SECRET|CERT)|ARM_CLIENT_SECRET|GOOGLE_(APPLICATION_)?CRED|GCP_|DO_TOKEN|DIGITALOCEAN|HCLOUD|HETZNER|CLOUDFLARE|CF_API)", "switch the key off, close open sessions, then look for new users, keys and servers"),
    (0, "Secrets manager", r"VAULT|INFISICAL|DOPPLER|SECRETS?_MANAGER|KEYVAULT|OP_SERVICE", "switch it off first of all: it opens all others. Then change everything that it could read"),
    (2, "Payments and coins", r"STRIPE|PAYPAL|ADYEN|BRAINTREE|CHECKOUT_|BINANCE|WALLET|MNEMONIC|PRIVATE_KEY_ETH", "stop refunds and payouts, then change the key"),
    (3, "AI service", r"OPENAI|ANTHROPIC|CLAUDE|GEMINI|OPENROUTER|MISTRAL|COHERE|HUGGING|HF_TOKEN|AI_(API_)?KEY|LLM_", "set a hard limit today, then change the key and read the bill since the first strange day"),
    (3, "Code and builds", r"GITHUB|GH_TOKEN|GITLAB|BITBUCKET|NPM_TOKEN|PYPI|DOCKER_(PASS|TOKEN)|REGISTRY_(PASS|TOKEN)", "end the token, then look for new keys, workflows and releases"),
    (4, "Database", r"DATABASE_URL|DB_PASS|(PG|POSTGRES|MYSQL|MONGO|REDIS|MARIADB)[A-Z_]*(PASS|URL|URI|DSN)|PGPASSWORD", "new password for this account, and close its open connections"),
    (5, "Signs our own sessions", r"JWT|SESSION_SECRET|COOKIE_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|SIGNING_|ENCRYPTION_KEY", "with this he can make a login of any customer. Change it, and all customers sign in again"),
    (6, "Mail and messages", r"SENDGRID|MAILGUN|SMTP|TWILIO|SLACK|TELEGRAM|POSTMARK|RESEND_|SES_", "change it, and look at what was sent in your name"),
    (7, "Something secret", r"(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL)", "find the owner, ask what it opens, then change it"),
]
SHOWN = re.compile(r"^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)")  # these go to the browser of every visitor


def sort_names(names):
    out, seen = [], set()
    for n in names:
        n = n.strip()
        if not n or n in seen: continue
        seen.add(n); k = next(((o, k, w) for o, k, r, w in KINDS if re.search(r, SHOWN.sub("", n).upper())), None)
        if k: out.append((k[0], k[1], n, k[2], bool(SHOWN.match(n))))
    return sorted(out, key=lambda x: (x[0], x[1], x[2]))


def names_of(text): return [m.group(1) for l in text.splitlines() if (m := re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*\S", l))]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--pid"); a.add_argument("--file", action="append", default=[]); a.add_argument("--names"); a = a.parse_args(); N = []
    if a.pid: N += [x.split(b"=", 1)[0].decode("utf-8", "replace") for x in pathlib.Path(f"/proc/{int(a.pid)}/environ").read_bytes().split(b"\0") if b"=" in x]
    for f in a.file: N += names_of(pathlib.Path(f).read_text(encoding="utf-8-sig"))
    if a.names: N += pathlib.Path(a.names).read_text(encoding="utf-8-sig").splitlines()
    if not N: sys.exit("Give me --pid, --file or --names. I found no name of a setting.")
    R = sort_names(N); last = None
    for i, (o, kind, n, what, shown) in enumerate(R, 1):
        if kind != last: print(f"\n{kind}: {what}")
        print(f"  {i}. {n}" + ("   This one goes to the browser of every visitor, by its name. It was never secret." if shown else "")); last = kind
    print(f"\n{len(R)} of {len(set(N))} settings look like a key." if R else "No name looks like a key. Look also for files, and for the cloud role of the server.")
    print("Not in this list: the cloud role of the server, files with keys, and keys that carry a strange name. Ask the person who wrote the program.")


if __name__ == "__main__":
    main()
