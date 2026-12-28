"""A small, self-contained MD4 (RFC 1320).

Modern OpenSSL refuses MD4, but Active Directory still derives the RC4-HMAC
Kerberos key as MD4(UTF-16LE(password)) -- which is the whole reason RC4 service
tickets crack fast. We implement MD4 here only to measure that cost honestly.
It hashes; it attacks nothing.
"""
import struct

def _lrot(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def md4(msg: bytes) -> bytes:
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    ml = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg += b"\x80"
    while len(msg) % 64 != 56:
        msg += b"\x00"
    msg += struct.pack("<Q", ml)
    for off in range(0, len(msg), 64):
        X = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d
        for i in (0, 4, 8, 12):
            a = _lrot(a + ((b & c) | (~b & d)) + X[i],     3)
            d = _lrot(d + ((a & b) | (~a & c)) + X[i + 1], 7)
            c = _lrot(c + ((d & a) | (~d & b)) + X[i + 2], 11)
            b = _lrot(b + ((c & d) | (~c & a)) + X[i + 3], 19)
        for i in (0, 1, 2, 3):
            a = _lrot(a + ((b & c) | (b & d) | (c & d)) + X[i] + 0x5A827999,      3)
            d = _lrot(d + ((a & b) | (a & c) | (b & c)) + X[i + 4] + 0x5A827999,  5)
            c = _lrot(c + ((d & a) | (d & b) | (a & b)) + X[i + 8] + 0x5A827999,  9)
            b = _lrot(b + ((c & d) | (c & a) | (d & a)) + X[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):
            a = _lrot(a + (b ^ c ^ d) + X[i] + 0x6ED9EBA1,      3)
            d = _lrot(d + (a ^ b ^ c) + X[i + 8] + 0x6ED9EBA1,  9)
            c = _lrot(c + (d ^ a ^ b) + X[i + 4] + 0x6ED9EBA1,  11)
            b = _lrot(b + (c ^ d ^ a) + X[i + 12] + 0x6ED9EBA1, 15)
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)

if __name__ == "__main__":
    # RFC 1320 test vectors.
    assert md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    print("md4 self-test ok")
