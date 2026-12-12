#!/usr/bin/env python3
"""
Compare this benchmark's SHRINCS code with the SHRINCS draft's reference implementation,
byte for byte, on the host.

    git clone https://github.com/SHRINCS/shrincs-bip DIR && git -C DIR checkout 4a01ad5
    make -C harness/linux ROUND=r6 SBIP=1
    python3 -I scripts/check_shrincs_draft.py --draft DIR \\
        --bench harness/linux/build/r6-host-shrincsB-openssl-sbip/pq_bench [-n 10]

The reference is DIR/impl/shrincs.py, which imports only the standard library. It computes
every node it needs from scratch, so a stateless signature takes it several seconds.

First, the reference itself: it must reproduce the fingerprints of the draft's two test
vector files (DIR/test_vectors/*.csv.fp), which are all the draft publishes of them.

Stateless path: the report times it as the SPHINCS+ 2^40 operations (sphincs40_keygen and
sphincs40_sign). Each key and signature that the host build makes must equal the
reference's:

  * key generation: xmss_node() for the top tree's root, from the same seeds
  * signing: slh_dsa_sign() with an empty context and no extra randomness
  * verification: slh_dsa_verify() accepts the host's signature, and rejects it for
    another message

A SHRINCS signature is slh_dsa_sign() over the 16-byte stateful root followed by the
message, with one indicator byte in front. The sphincs40 operations sign the 32-byte
message alone; sbip_sign_sl makes the whole SHRINCS signature.

Stateful path, and whole SHRINCS keys and signatures (op_shrincs_bip.c, SBIP=1 builds):

  * sbip_keygen_T: the secret key equals shrincs_keygen()'s, for every tree T
  * sbip_tree_T: every stored node equals fxmss_node()'s (trees of up to 256 leaves)
  * sbip_sign_T and sbip_signk_T: the signature, made with and without the tree's nodes in
    memory, equals shrincs_sign()'s for the same state counter
  * sbip_sign_sl: the same for a stateless signature
  * shrincs_verify() accepts each signature, and rejects it for another message

For signatures from the larger trees, the reference's fxmss_node() is given a memory of
the nodes it has computed. Its result is the same, and one tree then serves every
signature.

--write-reference FILE saves the host build's rows for every sbip operation, which
scripts/check_sbip.py compares the boards' outputs with.
"""
import argparse
import functools
import hashlib
import importlib.util
import multiprocessing
import os
import subprocess
import sys
import tempfile

REF = None  # the reference module, loaded in every worker process

TREES = (("u31", 0, 31), ("u255", 0, 255), ("b8", 1, 8), ("b10", 1, 10), ("b12", 1, 12))

# harness/common/op_slh.c, SK_CUSTOM_HEX: SK.seed, SK.prf, PK.seed, PK.root
SPHINCS40_KEY = bytes.fromhex(
    "e39c0e870f7e0270c5e8bc4ecb8447f59acf02c625e6da1e2018140412e2c8d6"
    "9fc70fec2531104d439e8409a144308e99a230a89e6ccc8fd40855d7f519029d"
)


def load_reference(draft):
    global REF
    path = os.path.join(draft, "impl", "shrincs.py")
    spec = importlib.util.spec_from_file_location("shrincs_reference", path)
    REF = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = REF  # dataclasses look their module up by name
    spec.loader.exec_module(REF)
    # Its recursion goes through the cache.
    REF.fxmss_node = functools.cache(REF.fxmss_node)


def fields(key):
    return [key[i : i + 16] for i in range(0, len(key), 16)]


def check_stateless_key(job):
    run, ours = job
    seeds = fields(hashlib.sha512(run.to_bytes(32, "big")).digest()[:48])
    sk_seed, sk_prf, pk_seed = seeds
    root = REF.xmss_node(
        sk_seed, 0, REF.SPHX_XMSS_HEIGHT, pk_seed, REF.SPHX_LAYER_COUNT - 1, 0
    )
    return ours == sk_seed + sk_prf + pk_seed + root


def check_stateless_signature(job):
    run, ours = job
    sk_seed, sk_prf, pk_seed, root = fields(SPHINCS40_KEY)
    message = run.to_bytes(32, "big")
    other = (run + 1).to_bytes(32, "big")
    return (
        ours == REF.slh_dsa_sign(message, b"", sk_seed, sk_prf, pk_seed, root, None)
        and REF.slh_dsa_verify(message, ours, b"", pk_seed, root)
        and not REF.slh_dsa_verify(other, ours, b"", pk_seed, root)
    )


def vector_fingerprints(draft):
    """The draft's test vector files, regenerated as its gen_test_vectors.py writes them.

    Since December 2026 the draft keeps the generator in tools/ and the files in vectors/;
    earlier commits keep them at the top level and in test_vectors/.
    """
    sys.path.insert(0, draft)
    import impl.shrincs
    if os.path.exists(os.path.join(draft, "tools", "gen_test_vectors.py")):
        import tools.gen_test_vectors as gen
        folder = "vectors"
    else:
        import gen_test_vectors as gen
        folder = "test_vectors"

    impl.shrincs.fxmss_node = functools.cache(impl.shrincs.fxmss_node)
    here = os.getcwd()
    results = []
    with tempfile.TemporaryDirectory() as out:
        os.chdir(out)
        try:
            gen.generate_test_vectors()
        finally:
            os.chdir(here)
        for name in ("keygen.csv.fp", "signatures_valid.csv.fp"):
            with open(os.path.join(out, folder, name)) as ours:
                with open(os.path.join(draft, folder, name)) as published:
                    results.append(ours.read() == published.read())
    return results


def leaf_count(shape, depth):
    return 2**depth if shape else depth + 1


def shrincs_key(shape, depth):
    """The signing key of op_shrincs_bip.c, as the reference serializes it."""
    sk_seed, sk_prf, pk_seed, sl_root = fields(SPHINCS40_KEY)
    root = REF.fxmss_node(sk_seed, 0, REF.FXMSS_HEIGHT, pk_seed, bool(shape), depth)
    return SPHINCS40_KEY + bytes([shape, depth]) + root


def check_full_key(job):
    (_, shape, depth), run, ours = job
    seed = hashlib.sha512(run.to_bytes(32, "big")).digest()[:48]
    result = REF.shrincs_keygen(seed, bytes([shape, depth]))
    REF.fxmss_node.cache_clear()
    return ours == result[0]


def check_nodes(job):
    """One tree: the root, then every node below it, layer by layer from the top."""
    (_, shape, depth), run, ours = job
    sk_seed, _, pk_seed = fields(hashlib.sha512(run.to_bytes(32, "big")).digest()[:48])
    expected = b""
    for layer in range(depth + 1):
        width = 2**layer if shape else min(layer, 1) + 1
        for index in range(width):
            expected += REF.fxmss_node(
                sk_seed, index, REF.FXMSS_HEIGHT - layer, pk_seed, bool(shape), depth
            )
    REF.fxmss_node.cache_clear()
    return ours == expected


def check_signatures(job):
    """All the signatures of one tree, or the stateless ones: one worker's cache serves
    them."""
    (name, shape, depth), outputs = job
    seckey = shrincs_key(shape, depth)
    pubkey = REF.shrincs_pubkey_from_seckey(seckey)
    results = []
    for run, ours in enumerate(outputs):
        counter = None if name == "sl" else 101 * run % leaf_count(shape, depth)
        message = run.to_bytes(32, "big")
        other = (run + 1).to_bytes(32, "big")
        results.append(
            ours == REF.shrincs_sign(message, b"", seckey, counter, None)
            and REF.shrincs_verify(message, ours, b"", pubkey)
            and not REF.shrincs_verify(other, ours, b"", pubkey)
        )
    return results


def write_reference(bench, path, runs):
    """The host build's CSV rows, for every sbip operation and the sphincs40 controls."""
    ops = [f"sbip_{op}_{tree[0]}" for op in ("keygen", "tree", "sign", "signk", "verify")
           for tree in TREES]
    ops += ["sbip_verify_first", "sbip_verify_last", "sbip_sign_sl", "sbip_verify_sl",
            "sphincs40_keygen", "sphincs40_sign", "sphincs40_verify"]
    with open(path, "w") as f:
        for op in ops:
            subprocess.run(
                [bench, "--board", "host", "--build", "reference", "--op", op, "-n", str(runs)],
                check=True, stdout=f,
            )


def bench_outputs(bench, op, runs):
    """Every output of the op from the host build, in run order."""
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(
            [bench, "--board", "host", "--build", "check", "--op", op, "-n", str(runs),
             "--save", out, "--save-all"],
            check=True, stdout=subprocess.DEVNULL,
        )
        outputs = []
        for run in range(runs):
            with open(os.path.join(out, f"{op}_run{run}.bin"), "rb") as f:
                outputs.append(f.read())
        return outputs


def main():
    parser = argparse.ArgumentParser(description="Check SHRINCS against the draft's code")
    parser.add_argument("--draft", required=True, help="checkout of SHRINCS/shrincs-bip")
    parser.add_argument("--bench", required=True, help="host build of pq_bench")
    parser.add_argument("-n", type=int, default=10, help="keys and messages per check")
    parser.add_argument("--signatures", type=int, default=100,
                        help="stateful signatures per tree")
    parser.add_argument("--write-reference", metavar="FILE",
                        help="also save the host build's rows here (100 runs per operation)")
    args = parser.parse_args()

    failed = False

    def report(name, results, note=""):
        nonlocal failed
        failed |= not all(results)
        print(f"{name}: {sum(results)} of {len(results)} equal the reference{note}", flush=True)

    vectors = vector_fingerprints(args.draft)
    failed |= not all(vectors)
    print(f"draft's test vector files: {sum(vectors)} of 2 fingerprints reproduced", flush=True)

    with multiprocessing.Pool(initializer=load_reference, initargs=(args.draft,)) as pool:
        for name, op, check in (
            ("stateless key generation", "sphincs40_keygen", check_stateless_key),
            ("stateless signing", "sphincs40_sign", check_stateless_signature),
        ):
            outputs = bench_outputs(args.bench, op, args.n)
            results = pool.map(check, enumerate(outputs), chunksize=1)
            report(name, results, f" ({len(outputs[0])} bytes)")
        for tree in TREES:
            # Every leaf takes the reference about 2 ms, so fewer keys for the large trees
            runs = max(1, args.n * 256 // max(256, leaf_count(*tree[1:])))
            outputs = bench_outputs(args.bench, f"sbip_keygen_{tree[0]}", runs)
            jobs = [(tree, run, out) for run, out in enumerate(outputs)]
            report(f"{tree[0]} key generation", pool.map(check_full_key, jobs, chunksize=1))
            if leaf_count(*tree[1:]) <= 256:
                outputs = bench_outputs(args.bench, f"sbip_tree_{tree[0]}", runs)
                jobs = [(tree, run, out) for run, out in enumerate(outputs)]
                report(f"{tree[0]} whole trees", pool.map(check_nodes, jobs, chunksize=1))
        groups = [(f"{tree[0]} signing, {how}", tree, f"sbip_{op}_{tree[0]}", args.signatures)
                  for tree in TREES for op, how in (("signk", "nodes kept"), ("sign", "rebuilt"))]
        groups.append(("whole stateless signatures", ("sl", 0, 255), "sbip_sign_sl", args.n))
        jobs = [(tree, bench_outputs(args.bench, op, runs)) for _, tree, op, runs in groups]
        for group, results in zip(groups, pool.imap(check_signatures, jobs, chunksize=1)):
            report(group[0], results)
    if args.write_reference:
        write_reference(args.bench, args.write_reference, 100)
    print("FAILED" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
