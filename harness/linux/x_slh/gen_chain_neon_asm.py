#!/usr/bin/env python3
"""
Speed exploration: generate xs_chain4_neon.S, four WOTS+ chains at once in NEON
(AArch32, for the Pi Zero 2 W's Cortex-A53), as assembly. It replaces the compiler's
code from xs_chain_neon.c (gen_chain_neon.py), which spills about 550 loads and stores
per step, with the same interface and the same specialization (gen_chain_arm.py's
classify(): per-lane tables of xs_chainpre4, rounds 5 to 63 only, fixed schedule terms
from the table).

What the A53 does with this code (measured on the Pi Zero 2 W, see the knowledge note
pi-zero-2w-neon-sha256-lanes.md): one NEON data-processing instruction on Q registers
per cycle, which pairs with an integer instruction but not with a NEON load or store; a
Q-register load takes the NEON side for two cycles, a store or a one-lane load for one.
So the code keeps loads few:

- q8 to q15 hold the state, rotating roles as in gen_chain_arm.py.
- q0 and q1 serve Sigma1(e), then Sigma0(a) and Maj; q4 holds K[t] plus W[t] for the
  next round and, once the round has added it, Ch.
- The schedule uses q2 for loaded words, q5 and q7 as temporaries, and q6 and q3 as a
  ring that keeps W[t] in a register until sigma1 of word t + 2 has read it.
- Round constants are the same in all lanes except where a fixed message word is folded
  in (rounds 17 and 19), so they come from integer immediates through vdup instead of
  loads.
- Message words W[t] go to a 1 KiB frame (W[t] at sp + 16 t); loads and stores take their
  address from an integer addition into one of eight rotating registers.

The step is generated in program order and then reordered by a list scheduler with that
model of the A53 (two instructions per cycle, NEON results ready LAT_Q cycles later,
loads LAT_LD cycles later). Reordering respects every register and memory dependency, so
it changes timing only.

    python3 gen_chain_neon_asm.py > xs_chain4_neon.S
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_chain_arm import CONST, K, VAR, classify  # noqa: E402

FIRST = 5
LAT_Q = int(os.environ.get("XS_LAT_Q", "3"))
LAT_LD = int(os.environ.get("XS_LAT_LD", "4"))
LAT_I = 1

# struct xs_chainpre4 (x_slh_impl.h): st5[8][4] at 0 (roles a to h), s0[4][4] at 128,
# P[64][4] at 192, C[64][4] at 1216
OFF_ST5, OFF_S0, OFF_P, OFF_C = 0, 128, 192, 1216

STATE = [f"q{8 + i}" for i in range(8)]
E0, E1 = "q0", "q1"
KW = "q4"
X, T1, T2 = "q2", "q5", "q7"
RING = ["q6", "q3"]
POOL = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r12"]


class Op:
    """One instruction: registers (and memory names) it defines and uses; occ is the
    number of cycles it holds the NEON side (0 for integer instructions); mem marks a
    load or store."""
    __slots__ = ("text", "defs", "uses", "occ", "mem", "lat")

    def __init__(self, text, defs, uses, occ, lat, mem=False):
        self.text, self.defs, self.uses = text, set(defs), set(uses)
        self.occ, self.lat, self.mem = occ, lat, mem


class Gen:
    def __init__(self):
        self.ops = []
        self.pool_i = 0

    def q(self, text, d, *u):
        self.ops.append(Op(text, [d], u, 1, LAT_Q))

    def i(self, text, d, *u):
        self.ops.append(Op(text, [d], u, 0, LAT_I))

    def reg(self):
        r = POOL[self.pool_i % len(POOL)]
        self.pool_i += 1
        return r

    def addr(self, base, off):
        r = self.reg()
        self.i(f"add\t{r},{base},#{off}", r, base)
        return r

    def load_q(self, dst, base, off, mem, note):
        r = self.addr(base, off)
        self.ops.append(Op(f"vld1.32\t{{{dst}}},[{r},:128]\t@ {note}", [dst], [r, mem], 2,
                           LAT_LD, True))

    def load_w(self, dst, s):
        self.load_q(dst, "sp", 16 * s, f"W{s}", f"W[{s}]")

    def store_w(self, src, s):
        r = self.addr("sp", 16 * s)
        self.ops.append(Op(f"vst1.32\t{{{src}}},[{r},:128]\t@ W[{s}]", [f"W{s}"], [r, src],
                           1, 1, True))

    def const(self, dst, v):
        r = self.reg()
        self.i(f"movw\t{r},#{v & 0xffff}", r)
        self.i(f"movt\t{r},#{v >> 16}", r, r)
        self.q(f"vdup.32\t{dst},{r}\t@ 0x{v:08x}", dst, r)

    def ror(self, dst, src, n):
        self.q(f"vshr.u32\t{dst},{src},#{n}", dst, src)
        self.q(f"vsli.32\t{dst},{src},#{32 - n}", dst, dst, src)

    def sigma(self, acc, tmp, x, r1, r2, sh):
        """acc = ror(x, r1) ^ ror(x, r2) ^ (x >> sh), with tmp as scratch"""
        self.ror(acc, x, r1)
        self.ror(tmp, x, r2)
        self.q(f"veor\t{acc},{acc},{tmp}", acc, acc, tmp)
        self.q(f"vshr.u32\t{tmp},{x},#{sh}", tmp, x)
        self.q(f"veor\t{acc},{acc},{tmp}", acc, acc, tmp)

    def big_sigma(self, acc, tmp, x, r1, r2, r3):
        self.ror(acc, x, r1)
        self.ror(tmp, x, r2)
        self.q(f"veor\t{acc},{acc},{tmp}", acc, acc, tmp)
        self.ror(tmp, x, r3)
        self.q(f"veor\t{acc},{acc},{tmp}", acc, acc, tmp)


def build_step(kind, var_terms, has_c, used_later):
    g = Gen()
    # x, then the changing words 5 to 9
    g.ops.append(Op("vld1.32\t{q0,q1},[r1]", ["q0", "q1"], ["r1", "X"], 4, LAT_LD, True))
    r = g.addr("r1", 32)
    g.ops.append(Op(f"vld1.32\t{{q2,q3}},[{r}]", ["q2", "q3"], [r, "X"], 4, LAT_LD, True))
    g.q("vdup.32\tq4,r2", "q4", "r2")
    g.q("vshr.u32\tq5,q0,#16", "q5", "q0")
    g.q("vsli.32\tq5,q4,#16", "q5", "q5", "q4")
    g.store_w("q5", 5)
    g.q("vshr.u32\tq6,q1,#16", "q6", "q1")
    g.q("vsli.32\tq6,q0,#16", "q6", "q6", "q0")
    g.store_w("q6", 6)
    g.q("vshr.u32\tq7,q2,#16", "q7", "q2")
    g.q("vsli.32\tq7,q1,#16", "q7", "q7", "q1")
    g.store_w("q7", 7)
    g.q("vshr.u32\tq4,q3,#16", "q4", "q3")
    g.q("vsli.32\tq4,q2,#16", "q4", "q4", "q2")
    g.store_w("q4", 8)
    g.q("vshl.i32\tq0,q3,#16", "q0", "q3")
    g.q("vorr.i32\tq0,#0x8000", "q0", "q0")
    g.store_w("q0", 9)
    # the state after round 4: role k of round 5 goes to STATE[(k - 5) % 8]
    for k in range(8):
        g.load_q(STATE[(k - FIRST) % 8], "r0", OFF_ST5 + 16 * k, "T", f"st5[{k}]")

    def prep(t):
        """K[t] plus W[t] into KW, computing W[t] first if it changes"""
        if t >= 16 and kind[t] == CONST:
            g.load_q(KW, "r0", OFF_P + 16 * t, "T", f"P[{t}], per lane")
            return
        if t < 16:
            g.const(KW, (K[t] + (816 if t == 15 else 0)) & 0xffffffff)
            if kind[t] == VAR:
                g.load_w(X, t)
                g.q(f"vadd.i32\t{KW},{KW},{X}", KW, KW, X)
            return
        ops = dict()
        for op, s in var_terms[t]:
            ops.setdefault(op, []).append(s)
        R = RING[t % 2]
        parts = []
        if "s1" in ops:
            # W[t - 2] is still in R
            assert ops["s1"][0] == t - 2
            g.sigma(T1, T2, R, 17, 19, 10)
            parts.append(T1)
        if "s0" in ops:
            g.load_w(X, ops["s0"][0])
            g.sigma(T2, R, X, 7, 18, 3)
            parts.append(T2)
        loads = [("w", s) for s in ops.get("w", [])]
        if has_c[t]:
            loads.append(("c", t))
        cur = None
        if len(parts) == 2:
            g.q(f"vadd.i32\t{R},{T1},{T2}", R, T1, T2)
            cur = R
        elif parts:
            cur = parts[0]
        for what, s in loads:
            dst = R if cur is None else X  # R is free unless a part was summed into it
            if what == "w":
                g.load_w(dst, s)
            else:
                g.load_q(dst, "r0", OFF_C + 16 * s, "T", f"C[{s}]")
            if cur is not None:
                g.q(f"vadd.i32\t{R},{cur},{X}", R, cur, X)
            cur = R
        if cur != R:
            g.q(f"vorr\t{R},{cur},{cur}", R, cur)
        if t in used_later:
            g.store_w(R, t)
        g.const(KW, K[t])
        g.q(f"vadd.i32\t{KW},{KW},{R}", KW, KW, R)

    for t in range(FIRST, 64):
        prep(t)
        a, b, c, d, e, f, gg, h = [STATE[(k - t) % 8] for k in range(8)]
        g.q(f"vadd.i32\t{h},{h},{KW}\t@ round {t}", h, h, KW)
        g.big_sigma(E0, E1, e, 6, 11, 25)
        g.q(f"vorr\t{KW},{gg},{gg}", KW, gg)
        g.q(f"vbit\t{KW},{f},{e}\t@ Ch(e,f,g)", KW, KW, f, e)
        g.q(f"vadd.i32\t{h},{h},{KW}", h, h, KW)
        g.q(f"vadd.i32\t{h},{h},{E0}", h, h, E0)
        g.q(f"vadd.i32\t{d},{d},{h}\t@ new e", d, d, h)
        g.big_sigma(E1, E0, a, 2, 13, 22)
        g.q(f"veor\t{E0},{a},{b}", E0, a, b)
        g.q(f"vbsl\t{E0},{c},{b}\t@ Maj(a,b,c)", E0, E0, c, b)
        g.q(f"vadd.i32\t{E1},{E1},{E0}", E1, E1, E0)
        g.q(f"vadd.i32\t{h},{h},{E1}\t@ new a", h, h, E1)
    # after round 63, roles a to d are q8 to q11; add the midstate and store x
    r = g.addr("r0", OFF_S0)
    g.ops.append(Op(f"vld1.32\t{{q0,q1}},[{r},:128]", ["q0", "q1"], [r, "T"], 4, LAT_LD, True))
    r = g.addr("r0", OFF_S0 + 32)
    g.ops.append(Op(f"vld1.32\t{{q2,q3}},[{r},:128]", ["q2", "q3"], [r, "T"], 4, LAT_LD, True))
    for m in range(4):
        g.q(f"vadd.i32\tq{m},q{m},{STATE[m]}", f"q{m}", f"q{m}", STATE[m])
    g.ops.append(Op("vst1.32\t{q0,q1},[r1]", ["X"], ["r1", "q0", "q1"], 2, 1, True))
    r = g.addr("r1", 32)
    g.ops.append(Op(f"vst1.32\t{{q2,q3}},[{r}]", ["X"], [r, "q2", "q3"], 2, 1, True))
    return g.ops


def schedule(ops):
    """List scheduling under the model in the module docstring; returns the new order and
    the modeled cycle count."""
    n = len(ops)
    preds = [[] for _ in range(n)]  # (pred, latency)
    last_def = dict()
    readers = dict()  # resource -> readers since its last definition
    for k, op in enumerate(ops):
        for u in op.uses:
            if u in last_def:
                preds[k].append((last_def[u], ops[last_def[u]].lat))
        for d in op.defs:
            for rd in readers.get(d, []):
                if rd != k:
                    preds[k].append((rd, 1))  # WAR: in a later cycle than the reader
            if d in last_def:
                preds[k].append((last_def[d], 1))  # WAW
        for u in op.uses:
            readers.setdefault(u, []).append(k)
        for d in op.defs:
            last_def[d] = k
            readers[d] = []
    succs = [[] for _ in range(n)]
    for k in range(n):
        for p, lat in preds[k]:
            succs[p].append((k, lat))
    prio = [0] * n
    for k in range(n - 1, -1, -1):
        best = ops[k].lat + ops[k].occ
        for s, lat in succs[k]:
            best = max(best, lat + prio[s])
        prio[k] = best
    npred = [len(p) for p in preds]
    earliest = [0] * n
    ready = set(k for k in range(n) if npred[k] == 0)
    done = []
    cycle = 0
    neon_free = 0
    while len(done) < n:
        issued = []
        mem_used = False
        cands = sorted((k for k in ready if earliest[k] <= cycle), key=lambda k: (-prio[k], k))
        for k in cands:
            if len(issued) == 2:
                break
            op = ops[k]
            if op.occ and cycle < neon_free:
                continue
            if op.mem and mem_used:
                continue
            issued.append(k)
            if op.occ:
                neon_free = cycle + op.occ
            mem_used |= op.mem
        for k in issued:
            ready.discard(k)
            done.append(k)
            for s, lat in succs[k]:
                earliest[s] = max(earliest[s], cycle + lat)
                npred[s] -= 1
                if npred[s] == 0:
                    ready.add(s)
        cycle += 1
    return [ops[k] for k in done], max(cycle, neon_free)


def main():
    kind, var_terms, has_c, used_later = classify()
    ops = build_step(kind, var_terms, has_c, used_later)
    sched, cycles = schedule(ops)
    nq = sum(1 for o in ops if o.occ and not o.mem)
    nm = sum(1 for o in ops if o.mem)
    ni = sum(1 for o in ops if not o.occ)
    out = []
    emit = out.append
    emit("@ Generated by gen_chain_neon_asm.py; do not edit. See that file for what this does.")
    emit(f"@ Per step: {nq} NEON data-processing, {nm} load and store, {ni} integer")
    emit(f"@ instructions; {cycles} cycles in the scheduler's model (XS_LAT_Q={LAT_Q},")
    emit(f"@ XS_LAT_LD={LAT_LD}).")
    emit("@")
    emit("@ void xs_chain4_neon(const xs_chainpre4 *p, uint32x4_t x[4], uint32_t j,")
    emit("@                     uint32_t steps)")
    emit("\t.syntax unified")
    emit("\t.arch\tarmv7-a")
    emit("\t.fpu\tneon")
    emit("\t.arm")
    emit("\t.text")
    emit("\t.global\txs_chain4_neon")
    emit("\t.type\txs_chain4_neon,%function")
    emit("\t.align\t5")
    emit("xs_chain4_neon:")
    emit("\tcmp\tr3,#0")
    emit("\tbxeq\tlr")
    emit("\tpush\t{r4-r11,lr}")
    emit("\tvpush\t{d8-d15}")
    emit("\tmov\tr11,sp")
    emit("\tsub\tsp,sp,#1024")
    emit("\tbic\tsp,sp,#15")
    emit(".Lstep:")
    for o in sched:
        emit("\t" + o.text)
    emit("\tadd\tr2,r2,#1")
    emit("\tsubs\tr3,r3,#1")
    emit("\tbne\t.Lstep")
    emit("\tmov\tsp,r11")
    emit("\tvpop\t{d8-d15}")
    emit("\tpop\t{r4-r11,pc}")
    emit("\t.size\txs_chain4_neon,.-xs_chain4_neon")
    emit("\t.section\t.note.GNU-stack,\"\",%progbits")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write(f"{len(ops)} instructions per step ({nq} NEON data, {nm} memory, "
                     f"{ni} integer); model: {cycles} cycles\n")


if __name__ == "__main__":
    main()
