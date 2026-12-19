#!/usr/bin/env python3
"""Verify a round-reduced SHA-256 semi-free-start (SFS) collision. Python 3.8+, standard library only.

Usage:  python verify_sfs.py witnesses/witness_41r.json [more.json ...]
        python verify_sfs.py --selftest

A witness JSON has: "rounds" (n), "cv" (64 hex chars, eight big-endian 32-bit words), "m1" and "m2" (each 128 hex chars =
one 64-byte block, sixteen big-endian words) and optionally "digest" (the claimed common output).
The check: run n rounds of the FIPS 180-4 SHA-256 compression function from the chaining value cv on each block
(round constants K[0..n-1], full message schedule, feed-forward addition of cv); the two outputs must be equal, the
blocks must differ. Nothing else is trusted: the constants are derived here from the primes (fractional parts of
cube roots), not typed in, and --selftest checks the code against hashlib on 'abc' and the empty message.
"""
import hashlib, json, sys

M32 = 0xFFFFFFFF

def _primes(k):
    out, c = [], 2
    while len(out) < k:
        if all(c % p for p in out):
            out.append(c)
        c += 1
    return out

def _icbrt(n):
    lo, hi = 0, 1 << ((n.bit_length() // 3) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid * mid * mid <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo

def _isqrt(n):
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y

P = _primes(64)
K = [_icbrt(p << 96) & M32 for p in P]
IV = [_isqrt(p << 64) & M32 for p in P[:8]]

def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32

def schedule(block, rows):
    w = list(block)
    while len(w) < rows:
        i = len(w)
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
    return w

def compress(cv, block, rounds):
    """Return (feed-forward output, list of states after each round 0..rounds)."""
    w = schedule(block, max(rounds, 16))
    a, b, c, d, e, f, g, h = cv
    states = [(a, b, c, d, e, f, g, h)]
    for i in range(rounds):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ (~e & M32 & g)
        t1 = (h + S1 + ch + K[i] + w[i]) & M32
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
        states.append((a, b, c, d, e, f, g, h))
    out = [(x + y) & M32 for x, y in zip(cv, states[-1])]
    return out, states

def words(hexstr, n):
    hexstr = hexstr.strip().lower()
    assert len(hexstr) == 8 * n and all(ch in "0123456789abcdef" for ch in hexstr), "bad hex length/characters"
    return [int(hexstr[8 * i:8 * i + 8], 16) for i in range(n)]

def hexw(ws): return "".join("%08x" % x for x in ws)

def selftest():
    for msg in (b"abc", b""):
        pad = msg + b"\x80" + bytes((55 - len(msg)) % 64) + (8 * len(msg)).to_bytes(8, "big")
        assert len(pad) == 64
        blk = [int.from_bytes(pad[i:i + 4], "big") for i in range(0, 64, 4)]
        got = hexw(compress(IV, blk, 64)[0])
        want = hashlib.sha256(msg).hexdigest()
        assert got == want, (msg, got, want)
    print("selftest PASS: 64-round code equals hashlib.sha256 on 'abc' and on the empty message; K[0]=%08x K[63]=%08x IV[0]=%08x" % (K[0], K[63], IV[0]))

def verify(path):
    j = json.load(open(path, encoding="utf-8"))
    n = int(j["rounds"]); cv = words(j["cv"], 8); m1 = words(j["m1"], 16); m2 = words(j["m2"], 16)
    o1, s1 = compress(cv, m1, n); o2, s2 = compress(cv, m2, n)
    w1, w2 = schedule(m1, n), schedule(m2, n)
    differ = [i + 1 for i in range(n) if s1[i + 1] != s2[i + 1]]
    sched = [i for i in range(n) if w1[i] != w2[i]]
    ok = (o1 == o2) and (m1 != m2)
    print("%s: %d rounds" % (path, n))
    print("  cv      %s" % hexw(cv))
    print("  output1 %s" % hexw(o1))
    print("  output2 %s" % hexw(o2))
    print("  blocks differ: %s (message words %s)" % (m1 != m2, [i for i in range(16) if m1[i] != m2[i]]))
    print("  schedule words W[i] that differ: %s" % sched)
    print("  states differ after rounds %s .. %s, equal after round %s through %d" % (differ[0] if differ else '-', differ[-1] if differ else '-', (differ[-1] + 1) if differ else 0, n))
    if "digest" in j and j["digest"]:
        print("  claimed digest matches: %s" % (j["digest"].lower() == hexw(o1)))
        ok = ok and j["digest"].lower() == hexw(o1)
    print("  %s" % ("PASS" if ok else "FAIL"))
    return ok

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args == ["--selftest"]:
        selftest(); sys.exit(0)
    selftest()
    res = [verify(a) for a in args]
    sys.exit(0 if all(res) else 1)
