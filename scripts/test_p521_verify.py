#!/usr/bin/env python3
"""Tests harness/common/ecc/p521_verify.c on this machine against two references:
Python's cryptography package (OpenSSL) for SHA-512 digests, and a plain Python ECDSA
for the other digest lengths and the edge cases.

It builds the desktop driver (p521_verify_driver.c) into harness/linux/build/p521v-test/
and checks, for valid signatures and for altered ones, that one-core verification and
verification in parts both give the reference's answer:

- valid signatures, and (r, n - s), which is valid too;
- one flipped bit in r, s, the digest, Q's x, or Q's y;
- r or s of 0, n, n + 1, or 2^528 - 1; another key; Q negated; Q's x or y of p or more;
- an all-zero digest (e = 0, so u1 = 0), and digests of 32, 65, 66, and 80 bytes
  (truncated to 521 bits);
- the final check's r + n case, which real signatures reach with odds of about 2^-260,
  on made-up points.

    .venv/bin/python -I scripts/test_p521_verify.py [--cases N] [--seed S] [--time]

P521V_CFLAGS adds compiler options to the build (sanitizers, for example). To test a
driver built for another processor instead, set P521V_DRIVER to its path and
P521V_RUNNER to the command that runs it (for example "qemu-arm-static -cpu arm1176").
"""

import argparse
import os
import random
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)

P = 2**521 - 1
A = P - 3
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
N = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
G = (
    0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ECC = os.path.join(ROOT, "harness", "common", "ecc")
OUT_DIR = os.path.join(ROOT, "harness", "linux", "build", "p521v-test")
EXTRA_CFLAGS = os.environ.get("P521V_CFLAGS", "").split()


# ---- A plain reference: Jacobian points, a = -3 ----


def jdouble(p):
    x, y, z = p
    if z == 0 or y == 0:
        return (1, 1, 0)
    delta = z * z % P
    gamma = y * y % P
    beta = x * gamma % P
    alpha = 3 * (x - delta) * (x + delta) % P
    x3 = (alpha * alpha - 8 * beta) % P
    z3 = ((y + z) ** 2 - gamma - delta) % P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P
    return (x3, y3, z3)


def jadd(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1z1, z2z2 = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2z2 % P, q[0] * z1z1 % P
    s1, s2 = p[1] * q[2] * z2z2 % P, q[1] * p[2] * z1z1 % P
    if u1 == u2:
        return jdouble(p) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    return (x3, y3, p[2] * q[2] * h % P)


def jmul(k, pt):
    acc, base = (1, 1, 0), (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = jadd(acc, base)
        base = jdouble(base)
        k >>= 1
    return acc


def affine(p):
    if p[2] == 0:
        return None
    zi = pow(p[2], -1, P)
    return (p[0] * zi * zi % P, p[1] * zi * zi * zi % P)


def on_curve(x, y):
    return x < P and y < P and (y * y - (x**3 - 3 * x + B)) % P == 0


def e_of(digest):
    e = int.from_bytes(digest, "big") if digest else 0
    bits = 8 * len(digest)
    return e >> (bits - 521) if bits > 521 else e


def py_verify(q, digest, r, s):
    if not (1 <= r < N and 1 <= s < N) or not on_curve(*q):
        return 0
    w = pow(s, -1, N)
    u1, u2 = e_of(digest) * w % N, r * w % N
    rr = affine(jadd(jmul(u1, G), jmul(u2, q)))
    return int(rr is not None and rr[0] % N == r)


def py_sign(d, digest, rng):
    while True:
        k = rng.randrange(1, N)
        r = affine(jmul(k, G))[0] % N
        s = pow(k, -1, N) * (e_of(digest) + r * d) % N
        if r and s:
            return r, s


def oracle(q, digest, r, s):
    """OpenSSL's answer where it can give one, else the plain reference's"""
    if not (1 <= r < N and 1 <= s < N) or not on_curve(*q):
        return 0
    if len(digest) != 64:
        return py_verify(q, digest, r, s)
    pub = ec.EllipticCurvePublicNumbers(q[0], q[1], ec.SECP521R1()).public_key()
    try:
        pub.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA512())))
        return 1
    except InvalidSignature:
        return 0


# ---- The driver ----


def h(v, nbytes=66):
    return "%0*x" % (2 * nbytes, v)


def build():
    os.makedirs(OUT_DIR, exist_ok=True)
    exe = os.path.join(OUT_DIR, "driver")
    subprocess.run(
        ["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", *EXTRA_CFLAGS, "-I", ECC,
         os.path.join(ECC, "p521_verify.c"), os.path.join(ECC, "p521_verify_driver.c"),
         "-o", exe],
        check=True,
    )
    return exe


class Driver:
    def __init__(self, exe):
        runner = os.environ.get("P521V_RUNNER", "").split()
        self.proc = subprocess.Popen(
            runner + [exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def ask(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        reply = self.proc.stdout.readline().split()
        if not reply or reply[0] == "error":
            raise RuntimeError("driver refused: " + line[:80])
        return reply[1:]

    def verify(self, q, digest, r, s):
        one, split = self.ask(
            "v %s%s %s %s%s" % (h(q[0]), h(q[1]), digest.hex() or "-", h(r), h(s))
        )
        return int(one), int(split)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=300, help="random keys and messages")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--time", action="store_true", help="also time 200 verifications")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    drv = Driver(os.environ.get("P521V_DRIVER") or build())
    counts = {}
    failures = []

    def check(label, q, digest, r, s, want=None):
        want = oracle(q, digest, r, s) if want is None else want
        got = drv.verify(q, digest, r, s)
        key = (label, want)
        counts[key] = counts.get(key, 0) + 1
        if got != (want, want):
            failures.append((label, want, got))

    def flip(v, bits=528):
        return v ^ (1 << rng.randrange(bits))

    def flip_byte(data):
        out = bytearray(data)
        out[rng.randrange(len(out))] ^= 1 << rng.randrange(8)
        return bytes(out)

    for i in range(args.cases):
        d = rng.randrange(1, N)
        priv = ec.derive_private_key(d, ec.SECP521R1())
        pn = priv.public_key().public_numbers()
        q = (pn.x, pn.y)
        digest = rng.randbytes(64)
        r, s = decode_dss_signature(priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA512()))))
        check("valid", q, digest, r, s, want=1)
        check("valid, n - s", q, digest, r, N - s, want=1)
        check("flipped bit in r", q, digest, flip(r), s)
        check("flipped bit in s", q, digest, r, flip(s))
        check("flipped bit in the digest", q, flip_byte(digest), r, s)
        check("flipped bit in Q's x", (flip(q[0]), q[1]), digest, r, s)
        check("flipped bit in Q's y", (q[0], flip(q[1])), digest, r, s)
        if i < 20:
            check("another key", affine(jmul(rng.randrange(1, N), G)), digest, r, s, want=0)
            check("Q negated", (q[0], P - q[1]), digest, r, s, want=0)
            for label, rr, ss in (
                ("r = 0", 0, s), ("s = 0", r, 0), ("r = n", N, s), ("s = n", r, N),
                ("r = n + 1", N + 1, s), ("s = n + 1", r, N + 1),
                ("r = 2^528 - 1", 2**528 - 1, s), ("s = 2^528 - 1", r, 2**528 - 1),
                ("r = s swapped", s, r),
            ):
                check(label, q, digest, rr, ss)
            check("Q's x of p or more", (q[0] + P, q[1]) if q[0] + P < 2**528 else (P, q[1]), digest, r, s, want=0)
            check("Q's y of p or more", (q[0], q[1] + P) if q[1] + P < 2**528 else (q[0], P), digest, r, s, want=0)
        if i < 10:
            zero = bytes(64)
            rz, sz = decode_dss_signature(priv.sign(zero, ec.ECDSA(Prehashed(hashes.SHA512()))))
            check("all-zero digest (u1 = 0)", q, zero, rz, sz, want=1)
            for dlen in (32, 65, 66, 80):
                dg = rng.randbytes(dlen)
                rr, ss = py_sign(d, dg, rng)
                check("valid, %d-byte digest" % dlen, q, dg, rr, ss, want=1)
                check("flipped bit, %d-byte digest" % dlen, q, dg, flip(rr), ss)

    # the final check on made-up points: x is r or r + n, or neither
    small = P - N  # r + n < p exactly when r < p - n
    for i in range(200):
        z = rng.randrange(1, P)
        zz = z * z % P
        y = rng.randrange(P)
        if i % 2:
            r = rng.randrange(1, small)
        else:
            r = rng.randrange(small, N)
        for label, x, want in (
            ("x = r", r, 1),
            ("x = r + n", (r + N) % P, int(r + N < P)),
            ("x = r + 1", r + 1, 0),
        ):
            got = drv.ask("x %s %s %s %s" % (h(x * zz % P), h(y), h(z), h(r)))
            key = ("final check, " + label + (", r + n < p" if r < small else ""), want)
            counts[key] = counts.get(key, 0) + 1
            if int(got[0]) != want:
                failures.append((key[0], want, got))
    got = drv.ask("x %s %s %s %s" % (h(5), h(1), h(0), h(5)))
    if got != ["0"]:
        failures.append(("final check at infinity", 0, got))

    width = max(len(k[0]) for k in counts)
    for (label, want), n in sorted(counts.items()):
        print("%-*s  expected %s  %4d cases" % (width, label, "valid    " if want else "not valid", n))
    total = sum(counts.values())
    if failures:
        print("FAILED: %d of %d cases" % (len(failures), total))
        for f in failures[:20]:
            print("  ", f)
        sys.exit(1)
    print("all %d cases match the references, one core and in parts" % total)

    if args.time:
        d = rng.randrange(1, N)
        priv = ec.derive_private_key(d, ec.SECP521R1())
        pn = priv.public_key().public_numbers()
        digest = rng.randbytes(64)
        r, s = decode_dss_signature(priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA512()))))
        one, split = drv.ask("t %s%s %s %s%s 200" % (h(pn.x), h(pn.y), digest.hex(), h(r), h(s)))
        print("this machine: %s us on one core, %s us in parts on one thread" % (one, split))


if __name__ == "__main__":
    main()
