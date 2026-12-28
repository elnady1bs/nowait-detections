#!/usr/bin/env python3
"""The whole of Kerberoasting's maths, measured. Defensive: it turns a password
into a Kerberos key the way Active Directory does, times it, and from that shows
why RC4 plus a short password falls and why AES or a long one holds. It computes
no ticket and attacks nothing.

  RC4-HMAC (etype 23) key = MD4(UTF-16LE(password))            -- one hash
  AES256   (etype 18) key = PBKDF2-HMAC-SHA1(password, 4096)   -- 4096 rounds

Run:  python3 kdf_cost.py
"""
import hashlib, time, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from md4 import md4

def rc4_key(pw):  return md4(pw.encode("utf-16-le"))
def aes_key(pw, salt): return hashlib.pbkdf2_hmac("sha1", pw.encode(), salt, 4096, 32)

def per_guess(fn, n=15000):
    t = time.perf_counter()
    for i in range(n): fn(f"Guess{i}!")
    return (time.perf_counter() - t) / n

def human(s):
    if s < 1:   return f"{s*1000:.0f} ms"
    if s < 90:  return f"{s:.0f} s"
    m = s/60
    if m < 90:  return f"{m:.0f} min"
    h = m/60
    if h < 48:  return f"{h:.0f} hours"
    d = h/24
    if d < 730: return f"{d:.0f} days"
    y = d/365
    if y < 1e6: return f"{y:,.0f} years"
    return "longer than the universe"

def main():
    salt = b"LAB.LOCALhostsvc"
    rc4 = per_guess(rc4_key)
    aes = per_guess(lambda pw: aes_key(pw, salt))
    # One real, public GPU figure: hashcat mode 13100 (Kerberos 5, etype 23,
    # TGS-REP) on one RTX 5090, about 4.1 GH/s (hashcat forum, thread 12487,
    # Feb 2025). This is RC4. We do not have a measured AES card figure, so this
    # table is RC4 only; the text says what AES changes.
    GPU_RC4 = 4.1e9
    sets = {"a-z": 26, "a-z 0-9": 36, "a-z A-Z 0-9": 62, "all + symbols": 95}
    lengths = [8, 10, 12, 14, 20, 25]

    o = []
    o.append("Kerberos key cost, measured on this machine")
    o.append("=" * 52)
    o.append(f"python {sys.version.split()[0]} (one core)")
    o.append(f"RC4-HMAC  key = one MD4            : {rc4*1e9:9.0f} ns per guess")
    o.append(f"AES256    key = PBKDF2-SHA1 x4096  : {aes*1e9:9.0f} ns per guess")
    o.append("")
    o.append("The point is not these two numbers (this MD4 is plain Python and")
    o.append("slow). The point is the shape: RC4 is ONE hash per guess, AES is")
    o.append("4096 rounds per guess, by design. An attacker asks for an RC4")
    o.append("ticket exactly to skip those 4096 rounds.")
    o.append("")
    o.append("Average time to crack a random service-account password,")
    o.append("RC4 ticket, one RTX 5090 at 4.1 billion guesses a second")
    o.append("(public hashcat figure; AES would move every cell far to the right)")
    o.append("")
    head = "  len | " + " | ".join(f"{k:>14}" for k in sets)
    o.append(head); o.append("  " + "-" * (len(head) - 2))
    for L in lengths:
        cells = [f"{human((size**L/2)/GPU_RC4):>14}" for size in sets.values()]
        o.append(f"  {L:>3} | " + " | ".join(cells))
    o.append("")
    o.append("Reading it")
    o.append("-" * 52)
    o.append("The 12-character, all-symbols line is where a password starts to")
    o.append("hold on RC4. Microsoft's floor for a hand-set service account is")
    o.append("14 characters. A gMSA password is 120 random characters, off this")
    o.append("table on any encryption type. Long password OR AES helps; with")
    o.append("both, the ticket the attacker carried home is useless.")
    txt = "\n".join(o)
    print(txt)
    open("results-2026-12-28.txt", "w").write(txt + "\n")

if __name__ == "__main__":
    main()
