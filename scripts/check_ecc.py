#!/usr/bin/env python3
"""
Check the round-5 elliptic-curve outputs (job set "ecc", harness/common/op_ecc.c) against
independent implementations on the host.

Every output of the job set is deterministic, so this script recomputes each one and
compares its SHA-256 with the capture's out_sha256 column (and its length with out_bytes):
  - mbedTLS ECDSA: OpenSSL's deterministic ECDSA (RFC 6979) through the cryptography
    package; P-521 signs SHA-512(message), secp256k1 signs SHA-256(message). Output r || s
    as signed, without normalizing s.
  - libsecp256k1 ECDSA: the same OpenSSL signature, with s replaced by n - s when s > n/2
    (libsecp256k1 always returns the lower s).
  - libsecp256k1 BIP340: the BIP340 signing algorithm, written out below from the BIP's
    specification, over the same 32-byte SHA-256(message) with aux_rand = 32 zero bytes;
    its point multiplications run in OpenSSL.
  - Key generation: d || the compressed public key, from OpenSSL.
The verify ops output the signature they checked, so they are compared the same way. Sign
and verify rows must also report verified = 1.

Before reading any capture, it checks both reference paths on published vectors: RFC 6979
appendix A.2.7 (P-521 with SHA-512, messages "sample" and "test") and BIP340's signing
vectors 0 to 3.

The openssl_ ops of the Linux builds (ECC=1), the wolfssl_p521_ ops of the builds that
link wolfSSL (Linux ECC_WOLF=...), own_p521_verify, and own_p521_verify_dual sign and
verify the same digests with the same keys, so their outputs are compared with those of
the matching mbedtls_ ops.

Usage: check_ecc.py CAPTURE [CAPTURE ...]   (esp_capture.py logs or pq_bench CSV files)
Exit status 0 when every row matches and every op that all builds share is present.
"""
import argparse
import hashlib
import sys
from collections import defaultdict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P521_N = int(
    "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
    "FFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16)

# Every build has these ops; the OpenSSL ops exist only in Linux builds and the wolfSSL
# ops only in builds that link wolfSSL, and their outputs are the same bytes as the
# matching mbedTLS ops.
OPS = [
    "libsecp_keygen", "libsecp_ecdsa_sign", "libsecp_ecdsa_verify", "libsecp_schnorr_sign",
    "libsecp_schnorr_verify", "mbedtls_k1_keygen", "mbedtls_k1_sign", "mbedtls_k1_verify",
    "mbedtls_p521_keygen", "mbedtls_p521_sign", "mbedtls_p521_verify",
]
OPENSSL_OPS = [op.replace("mbedtls_", "openssl_") for op in OPS if op.startswith("mbedtls_")]
WOLFSSL_OPS = [op.replace("mbedtls_", "wolfssl_") for op in OPS if op.startswith("mbedtls_p521_")]
# this harness's own P-521 verification (harness/common/ecc/p521_verify.c), in the builds
# made after it was written; its output is mbedtls_p521_verify's
OWN_OPS = ["own_p521_verify", "own_p521_verify_dual"]
OPTIONAL_OPS = OPENSSL_OPS + WOLFSSL_OPS + OWN_OPS


def run_input(x):
    """harness/common/common.c run_input(): x as a 32-byte big-endian integer"""
    return x.to_bytes(32, "big")


def k1_privkey(seed):
    d = int.from_bytes(hashlib.sha256(seed).digest(), "big")
    if not 1 <= d < K1_N:
        raise ValueError("seed gives an out-of-range secp256k1 key")
    return d


def p521_privkey(seed):
    return int.from_bytes(hashlib.sha512(seed).digest(), "big")


def point(curve, k):
    """k*G as affine (x, y), computed by OpenSSL"""
    nums = ec.derive_private_key(k, curve).public_key().public_numbers()
    return nums.x, nums.y


def keygen_output(curve, d, dlen):
    pub = ec.derive_private_key(d, curve).public_key()
    return d.to_bytes(dlen, "big") + pub.public_bytes(Encoding.X962,
                                                       PublicFormat.CompressedPoint)


def ecdsa_rs(curve, d, data, hash_alg, prehashed):
    """OpenSSL's deterministic ECDSA (RFC 6979); returns (r, s)"""
    alg = ec.ECDSA(utils.Prehashed(hash_alg) if prehashed else hash_alg,
                   deterministic_signing=True)
    der = ec.derive_private_key(d, curve).sign(data, alg)
    return utils.decode_dss_signature(der)


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def bip340_sign(msg, seckey, aux):
    """BIP340 "Default Signing", with the point multiplications done by OpenSSL"""
    k1 = ec.SECP256K1()
    d0 = int.from_bytes(seckey, "big")
    if not 1 <= d0 < K1_N:
        raise ValueError("bad secret key")
    px, py = point(k1, d0)
    d = d0 if py % 2 == 0 else K1_N - d0
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), tagged_hash("BIP0340/aux", aux)))
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px.to_bytes(32, "big") + msg),
                        "big") % K1_N
    if k0 == 0:
        raise ValueError("nonce is zero")
    rx, ry = point(k1, k0)
    k = k0 if ry % 2 == 0 else K1_N - k0
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx.to_bytes(32, "big")
                                   + px.to_bytes(32, "big") + msg), "big") % K1_N
    return rx.to_bytes(32, "big") + ((k + e * d) % K1_N).to_bytes(32, "big")


# RFC 6979, appendix A.2.7: P-521 key pair, and the SHA-512 signatures of "sample" and "test"
RFC6979_P521_X = int(
    "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C"
    "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538", 16)
RFC6979_P521_UX = int(
    "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD3"
    "71123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4", 16)
RFC6979_P521_SHA512 = [
    (b"sample",
     "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1"
     "74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
     "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2"
     "82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A"),
    (b"test",
     "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10"
     "CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
     "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78"
     "A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3"),
]

# BIP340 test-vectors.csv, signing vectors 0 to 3: secret key, public key, aux_rand,
# message, signature
BIP340_VECTORS = [
    ("0000000000000000000000000000000000000000000000000000000000000003",
     "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
     "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"),
    ("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
     "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
     "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
     "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"),
    ("C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
     "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
     "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
     "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
     "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B"
     "AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7"),
    ("0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
     "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
     "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC"
     "97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3"),
]


def self_test():
    """Returns a list of failure descriptions (empty if both reference paths pass)."""
    fails = []
    p521 = ec.SECP521R1()
    if point(p521, RFC6979_P521_X)[0] != RFC6979_P521_UX:
        fails.append("RFC 6979 A.2.7 public key")
    for msg, r_hex, s_hex in RFC6979_P521_SHA512:
        r, s = ecdsa_rs(p521, RFC6979_P521_X, msg, hashes.SHA512(), False)
        if (r, s) != (int(r_hex, 16), int(s_hex, 16)):
            fails.append(f"RFC 6979 A.2.7 SHA-512 signature of {msg!r}")
    for i, (sk, pk, aux, msg, sig) in enumerate(BIP340_VECTORS):
        b = bytes.fromhex
        if point(ec.SECP256K1(), int(sk, 16))[0] != int(pk, 16):
            fails.append(f"BIP340 vector {i} public key")
        if bip340_sign(b(msg), b(sk), b(aux)) != b(sig):
            fails.append(f"BIP340 vector {i} signature")
    return fails


class Expected:
    """Expected output bytes per (op, run), cached"""

    def __init__(self):
        self.cache = {}
        self.k1 = ec.SECP256K1()
        self.p521 = ec.SECP521R1()
        self.k1_d0 = k1_privkey(run_input(0))
        self.p521_d0 = p521_privkey(run_input(0))

    def get(self, op, x):
        key = (op.replace("_verify", "_sign").replace("openssl_", "mbedtls_")
               .replace("wolfssl_", "mbedtls_").replace("own_", "mbedtls_")
               .replace("_dual", ""), x)
        if key not in self.cache:
            self.cache[key] = self._compute(key[0], x)
        return self.cache[key]

    def _compute(self, op, x):
        msg = run_input(x)
        if op in ("libsecp_keygen", "mbedtls_k1_keygen"):
            return keygen_output(self.k1, k1_privkey(run_input(x)), 32)
        if op == "mbedtls_p521_keygen":
            return keygen_output(self.p521, p521_privkey(run_input(x)), 66)
        if op == "mbedtls_p521_sign":
            r, s = ecdsa_rs(self.p521, self.p521_d0, msg, hashes.SHA512(), False)
            return r.to_bytes(66, "big") + s.to_bytes(66, "big")
        digest = hashlib.sha256(msg).digest()
        if op in ("mbedtls_k1_sign", "libsecp_ecdsa_sign"):
            r, s = ecdsa_rs(self.k1, self.k1_d0, digest, hashes.SHA256(), True)
            if op == "libsecp_ecdsa_sign" and s > K1_N // 2:
                s = K1_N - s
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if op == "libsecp_schnorr_sign":
            return bip340_sign(digest, self.k1_d0.to_bytes(32, "big"), bytes(32))
        raise KeyError(op)


def read_rows(path):
    """The benchmark rows of one capture, as dicts keyed by the CSV header"""
    rows = []
    header = None
    with open(path, "rb") as f:
        for raw in f:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("board,build,"):
                header = line.split(",")
                continue
            if header is None or not line or line.startswith("#"):
                continue
            fields = line.split(",")
            if len(fields) == len(header):
                rows.append(dict(zip(header, fields)))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("captures", nargs="+")
    args = ap.parse_args()

    fails = self_test()
    if fails:
        print("FAIL: reference self-test: " + "; ".join(fails))
        return 1

    exp = Expected()
    per_op = defaultdict(lambda: [0, 0])  # op -> [rows, matched]
    problems = []
    for path in args.captures:
        for row in read_rows(path):
            op = row["op"]
            if op not in OPS and op not in OPTIONAL_OPS:
                continue
            x = int(row["run"])
            want = exp.get(op, x)
            ok = (row["out_sha256"] == hashlib.sha256(want).hexdigest()
                  and int(row["out_bytes"]) == len(want))
            want_verified = "-1" if op.endswith("_keygen") else "1"
            if row["verified"] != want_verified:
                ok = False
            per_op[op][0] += 1
            per_op[op][1] += ok
            if not ok and len(problems) < 20:
                problems.append(f"{path}: {op} run {x} ({row['build']})")

    missing = [op for op in OPS if op not in per_op]
    total = sum(v[0] for v in per_op.values())
    matched = sum(v[1] for v in per_op.values())
    if total and matched == total and not missing:
        print(f"OK: all {total} rows match the host reference "
              f"({len(per_op)} ops; RFC 6979 and BIP340 self-tests passed)")
        return 0
    print(f"FAIL: {matched} of {total} rows match"
          + (f"; ops missing: {', '.join(missing)}" if missing else ""))
    for op in OPS + OPTIONAL_OPS:
        if op in per_op and per_op[op][1] != per_op[op][0]:
            print(f"  {op}: {per_op[op][1]} of {per_op[op][0]}")
    for p in problems:
        print("  " + p)
    return 1


if __name__ == "__main__":
    sys.exit(main())
