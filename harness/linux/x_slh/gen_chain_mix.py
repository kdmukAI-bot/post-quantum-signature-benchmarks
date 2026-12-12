#!/usr/bin/env python3
"""
Speed exploration: generate xs_chain_mix.S, five WOTS+ chains at once on one Cortex-A53
core (AArch32, Pi Zero 2 W): four as the NEON lanes of gen_chain_neon_asm.py's step and a
fifth as gen_chain_arm.py's integer step, merged into one instruction stream. The A53
issues one NEON data-processing instruction per cycle and pairs it with an integer
instruction (pi-zero-2w-neon-sha256-lanes.md), so in the four-lane step the integer side
is nearly idle; the fifth chain fills it.

    void xs_chain_mix(xs_mixbuf *m, const xs_chainpre *pi, uint32_t xi[4], uint32_t j,
                      uint32_t steps)

m holds the four lanes' tables and chain values and the lanes' message words (struct
xs_mixbuf in x_slh_impl.h, offsets below); pi and xi are the integer chain's table and
value. All five chains take the same steps, from hash address j in the integer chain and
j + m->jd[l] in lane l (FORS leaves; zero for chains).

Registers: the integer step uses r0 to r12 as in gen_chain_arm.py, with its table copied
to the stack (sp-relative instead of lr); lr points 1,024 bytes into m, so every NEON load
and store reaches its target with vldr or vstr (offsets within 1,020). The NEON lanes take
their round constant (the same in all lanes, except rounds 17 and 19) from the integer
register into which the integer step has just loaded it, through vdup, and j likewise.
Both streams start from round 5 folded (xs_chainpre's R): two additions of W[5].

The two streams are generated round by round in one program order and then reordered by
gen_chain_neon_asm.py's list scheduler, which keeps every register and memory dependency,
so the merge changes timing only.

    python3 gen_chain_mix.py > xs_chain_mix.S
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_chain_arm as arm  # noqa: E402
from gen_chain_arm import CONST, K, VAR, classify  # noqa: E402
from gen_chain_neon_asm import LAT_LD, LAT_Q, Op, schedule  # noqa: E402

FIRST = 5
LAT_I, LAT_LDI, LAT_STI = 1, 3, 3

# Stack frame: integer message words at 0, then x pointer, j, steps (arm.FRAME = 64), the
# saved stack pointer, and the integer table copy (struct xs_chainpre, 152 words)
F_SAVED_SP = 76
F_ITBL = 80
F_SIZE = 704

# struct xs_mixbuf, relative to lr = m + 1024
M_W = -1024  # W[t] at M_W + 16 t
M_X, M_ST5, M_S0, M_P17, M_P19, M_K5, M_C, M_JD = 0, 64, 192, 256, 272, 288, 352, 928

STATE = [f"q{8 + i}" for i in range(8)]
E0, E1 = "q0", "q1"
KW = "q4"
X, T1, T2 = "q2", "q5", "q7"
RING = ["q6", "q3"]

REG_RE = re.compile(r"\b(r1[0-2]|r[0-9]|sp|lr)\b")


def dregs(q):
    n = int(q[1:])
    return f"d{2 * n}", f"d{2 * n + 1}"


def reglist(s):
    out = []
    for part in s.strip("{}").split(","):
        if "-" in part:
            lo, hi = (int(x.strip()[1:]) for x in part.split("-"))
            out += [f"r{i}" for i in range(lo, hi + 1)]
        else:
            out.append(part.strip())
    return out


def parse_int(line):
    """Op for one line of gen_chain_arm.py's step, with its K[t] tag if it loads one"""
    code, _, note = line.partition("@")
    code = code.strip()
    mn, _, args = code.partition("\t")
    args = args.replace(" ", "")
    ktag = None
    if mn == "ldr":
        m = re.fullmatch(r"(r\d+|lr),\[(\w+)(?:,#(-?\d+))?\]", args)
        rd, rn, off = m.group(1), m.group(2), int(m.group(3) or 0)
        p0 = F_ITBL + arm.OFF_P
        if rn == "sp" and p0 <= off < p0 + 256:
            ktag = (off - p0) // 4
        return Op(line, [rd], [rn, f"S{off}"], 0, LAT_LDI, True), ktag
    if mn == "str":
        m = re.fullmatch(r"(r\d+),\[(\w+)(?:,#(-?\d+))?\]", args)
        rs, rn, off = m.group(1), m.group(2), int(m.group(3) or 0)
        return Op(line, [f"S{off}"], [rs, rn], 0, LAT_STI, True), None
    if mn in ("ldmia", "stmia"):
        rn, lst = args.split(",", 1)
        regs = reglist(lst)
        mem = "XI" if rn == "r12" else "ITBL"
        if mn == "ldmia":
            return Op(line, regs, [rn, mem], 0, LAT_LDI + 1, True), None
        return Op(line, [mem], [rn] + regs, 0, LAT_STI, True), None
    regs = REG_RE.findall(args)
    return Op(line, [regs[0]], regs[1:], 0, LAT_I), None


class NeonGen:
    def __init__(self, ops):
        self.ops = ops

    def q(self, text, d, *u):
        self.ops.append(Op(text, [d], u, 1, LAT_Q))

    def load(self, dst, off, mem, note):
        lo, hi = dregs(dst)
        self.ops.append(Op(f"vldr\t{lo},[lr,#{off}]\t@ {note}", [dst], ["lr", mem], 1,
                           LAT_LD, True))
        self.ops.append(Op(f"vldr\t{hi},[lr,#{off + 8}]", [dst], ["lr", mem], 1, LAT_LD,
                           True))

    def store(self, src, off, mem, note):
        lo, hi = dregs(src)
        self.ops.append(Op(f"vstr\t{lo},[lr,#{off}]\t@ {note}", [mem], ["lr", src], 1, 1,
                           True))
        self.ops.append(Op(f"vstr\t{hi},[lr,#{off + 8}]", [mem], ["lr", src], 1, 1, True))

    def load_w(self, dst, s):
        self.load(dst, M_W + 16 * s, f"W{s}", f"W[{s}]")

    def store_w(self, src, s):
        self.store(src, M_W + 16 * s, f"W{s}", f"W[{s}]")

    def ror(self, dst, src, n):
        self.q(f"vshr.u32\t{dst},{src},#{n}", dst, src)
        self.q(f"vsli.32\t{dst},{src},#{32 - n}", dst, dst, src)

    def sigma(self, acc, tmp, x, r1, r2, sh):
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


def build(kind, var_terms, has_c, used_later):
    # the integer step, split at its round markers
    arm.TB, arm.TOFF, arm.MARK = "sp", F_ITBL, True
    lines = []
    arm.step_body(lines.append, kind, var_terms, has_c, used_later, loop_loads=False)
    segs = {"pro": []}
    cur = "pro"
    for line in lines:
        if line.startswith("@@R "):
            cur = int(line[4:])
            segs[cur] = []
        elif line.startswith("@@END"):
            cur = "end"
            segs[cur] = []
        elif line.strip() and not line.lstrip().startswith("@"):
            segs[cur].append(line.strip())

    ops = []
    n = NeonGen(ops)
    kreg = dict()  # round -> integer register holding its K, once loaded

    def add_int(seg):
        for line in segs[seg]:
            op, tag = parse_int(line)
            ops.append(op)
            if tag is not None:
                kreg[tag] = op.defs.copy().pop()

    # step start: the integer step's x, j, words 5 to 9, and round 5
    add_int("pro")
    for i in range(4):
        n.load(f"q{i}", M_X + 16 * i, "XN", f"x[{i}]")
    n.q("vdup.32\tq4,r1\t@ j", "q4", "r1")
    n.load("q5", M_JD, "MT", "jd")
    n.q("vadd.i32\tq4,q4,q5\t@ the lanes' hash addresses, j + jd", "q4", "q4", "q5")
    n.q("vshr.u32\tq5,q0,#16", "q5", "q0")
    n.q("vsli.32\tq5,q4,#16", "q5", "q5", "q4")
    n.store_w("q5", 5)
    n.q("vshr.u32\tq6,q1,#16", "q6", "q1")
    n.q("vsli.32\tq6,q0,#16", "q6", "q6", "q0")
    n.store_w("q6", 6)
    n.q("vshr.u32\tq7,q2,#16", "q7", "q2")
    n.q("vsli.32\tq7,q1,#16", "q7", "q7", "q1")
    n.store_w("q7", 7)
    n.q("vshr.u32\tq4,q3,#16", "q4", "q3")
    n.q("vsli.32\tq4,q2,#16", "q4", "q4", "q2")
    n.store_w("q4", 8)
    n.q("vshl.i32\tq0,q3,#16", "q0", "q3")
    n.q("vorr.i32\tq0,#0x8000", "q0", "q0")
    n.store_w("q0", 9)
    for k in range(8):
        n.load(STATE[(k - FIRST) % 8], M_ST5 + 16 * k, "MT", f"R role {k}")

    def sched(t):
        """W[t] into RING[t % 2] (changing words from 16 on)"""
        if t < 16 or kind[t] != VAR:
            return
        ops_ = dict()
        for op, s in var_terms[t]:
            ops_.setdefault(op, []).append(s)
        R = RING[t % 2]
        parts = []
        if "s1" in ops_:
            assert ops_["s1"][0] == t - 2
            n.sigma(T1, T2, R, 17, 19, 10)
            parts.append(T1)
        if "s0" in ops_:
            n.load_w(X, ops_["s0"][0])
            n.sigma(T2, R, X, 7, 18, 3)
            parts.append(T2)
        loads = [("w", s) for s in ops_.get("w", [])]
        if has_c[t]:
            loads.append(("c", t))
        cur = None
        if len(parts) == 2:
            n.q(f"vadd.i32\t{R},{T1},{T2}", R, T1, T2)
            cur = R
        elif parts:
            cur = parts[0]
        for what, s in loads:
            dst = R if cur is None else X
            if what == "w":
                n.load_w(dst, s)
            else:
                n.load(dst, M_C + 16 * s, "MT", f"C[{s}]")
            if cur is not None:
                n.q(f"vadd.i32\t{R},{cur},{X}", R, cur, X)
            cur = R
        if cur != R:
            n.q(f"vorr\t{R},{cur},{cur}", R, cur)
        if t in used_later:
            n.store_w(R, t)

    def kw(t):
        """K[t] plus W[t] into KW"""
        if t <= 8:
            n.load(KW, M_K5 + 16 * (t - 5), "MT", f"K[{t}], all lanes")
        elif t in (17, 19):
            n.load(KW, M_P17 if t == 17 else M_P19, "MT", f"P[{t}], per lane")
            return
        else:
            r = kreg[t]
            n.q(f"vdup.32\t{KW},{r}\t@ K[{t}] from the integer step", KW, r)
        if kind[t] != VAR:
            return
        if t < 16:
            n.load_w(X, t)
            n.q(f"vadd.i32\t{KW},{KW},{X}", KW, KW, X)
        else:
            R = RING[t % 2]
            n.q(f"vadd.i32\t{KW},{KW},{R}", KW, KW, R)

    def neon_round(t):
        a, b, c, d, e, f, gg, h = [STATE[(k - t) % 8] for k in range(8)]
        n.q(f"vadd.i32\t{h},{h},{KW}\t@ round {t}", h, h, KW)
        n.big_sigma(E0, E1, e, 6, 11, 25)
        n.q(f"vorr\t{KW},{gg},{gg}", KW, gg)
        n.q(f"vbit\t{KW},{f},{e}\t@ Ch(e,f,g)", KW, KW, f, e)
        n.q(f"vadd.i32\t{h},{h},{KW}", h, h, KW)
        n.q(f"vadd.i32\t{h},{h},{E0}", h, h, E0)
        n.q(f"vadd.i32\t{d},{d},{h}\t@ new e", d, d, h)
        n.big_sigma(E1, E0, a, 2, 13, 22)
        n.q(f"veor\t{E0},{a},{b}", E0, a, b)
        n.q(f"vbsl\t{E0},{c},{b}\t@ Maj(a,b,c)", E0, E0, c, b)
        n.q(f"vadd.i32\t{E1},{E1},{E0}", E1, E1, E0)
        n.q(f"vadd.i32\t{h},{h},{E1}\t@ new a", h, h, E1)

    # round 5: m's st5 holds xs_chainpre's R (round 5's fixed parts folded into roles h
    # and d), so the round is two additions of W[5], still in q5
    assert FIRST == 5
    n.q(f"vadd.i32\t{STATE[2]},{STATE[2]},q5\t@ round 5: new a", STATE[2], STATE[2], "q5")
    n.q(f"vadd.i32\t{STATE[6]},{STATE[6]},q5\t@ round 5: new e", STATE[6], STATE[6], "q5")
    for t in range(FIRST + 1, 64):
        sched(t)
        # the integer round, with the lanes' K[t] taken right after it loads it
        done_kw = False
        for line in segs[t]:
            op, tag = parse_int(line)
            ops.append(op)
            if tag is not None:
                kreg[tag] = op.defs.copy().pop()
                if tag == t and not done_kw:
                    kw(t)
                    done_kw = True
        if not done_kw:
            kw(t)
        neon_round(t)
    add_int("end")
    for i in range(4):
        n.load(f"q{i}", M_S0 + 16 * i, "MT", f"s0[{i}]")
    for m in range(4):
        n.q(f"vadd.i32\tq{m},q{m},{STATE[m]}", f"q{m}", f"q{m}", STATE[m])
        n.store(f"q{m}", M_X + 16 * m, "XN", f"x[{m}]")
    return ops


def main():
    kind, var_terms, has_c, used_later = classify()
    ops = build(kind, var_terms, has_c, used_later)
    sched, cycles = schedule(ops)
    nq = sum(1 for o in ops if o.occ and not o.mem)
    nm = sum(1 for o in ops if o.occ and o.mem)
    ni = sum(1 for o in ops if not o.occ)
    out = []
    emit = out.append
    emit("@ Generated by gen_chain_mix.py; do not edit. See that file for what this does.")
    emit(f"@ Per step: {nq} NEON data-processing, {nm} NEON load and store, {ni} integer")
    emit(f"@ instructions; {cycles} cycles in the scheduler's model.")
    emit("@")
    emit("@ void xs_chain_mix(xs_mixbuf *m, const xs_chainpre *pi, uint32_t xi[4],")
    emit("@                   uint32_t j, uint32_t steps)")
    emit("\t.syntax unified")
    emit("\t.arch\tarmv7-a")
    emit("\t.fpu\tneon")
    emit("\t.arm")
    emit("\t.text")
    emit("\t.global\txs_chain_mix")
    emit("\t.type\txs_chain_mix,%function")
    emit("\t.align\t5")
    emit("xs_chain_mix:")
    emit("\tpush\t{r4-r11,lr}")
    emit("\tvpush\t{d8-d15}")
    emit("\tldr\tr12,[sp,#100]\t\t@ steps, the fifth argument")
    emit("\tcmp\tr12,#0")
    emit("\tbeq\t.Lmix_ret")
    emit("\tmov\tr11,sp")
    emit(f"\tsub\tsp,sp,#{F_SIZE}")
    emit("\tbic\tsp,sp,#7")
    emit(f"\tstr\tr11,[sp,#{F_SAVED_SP}]")
    emit(f"\tstr\tr2,[sp,#{arm.FRAME}]\t\t@ xi")
    emit(f"\tstr\tr3,[sp,#{arm.FRAME + 4}]\t\t@ j")
    emit(f"\tstr\tr12,[sp,#{arm.FRAME + 8}]\t\t@ steps")
    emit("\tadd\tlr,r0,#1024")
    emit("\t@ copy the integer chain's table (152 words) to the frame")
    emit(f"\tadd\tr0,sp,#{F_ITBL}")
    emit("\tmov\tr2,#19")
    emit(".Lmix_copy:")
    emit("\tldmia\tr1!,{r3-r10}")
    emit("\tstmia\tr0!,{r3-r10}")
    emit("\tsubs\tr2,r2,#1")
    emit("\tbne\t.Lmix_copy")
    emit(".Lmix_step:")
    for o in sched:
        emit("\t" + o.text.strip())
    emit(f"\tldr\tr1,[sp,#{arm.FRAME + 4}]")
    emit(f"\tldr\tr2,[sp,#{arm.FRAME + 8}]")
    emit("\tadd\tr1,r1,#1")
    emit("\tsubs\tr2,r2,#1")
    emit(f"\tstr\tr1,[sp,#{arm.FRAME + 4}]")
    emit(f"\tstr\tr2,[sp,#{arm.FRAME + 8}]")
    emit("\tbne\t.Lmix_step")
    emit(f"\tldr\tr0,[sp,#{F_SAVED_SP}]")
    emit("\tmov\tsp,r0")
    emit(".Lmix_ret:")
    emit("\tvpop\t{d8-d15}")
    emit("\tpop\t{r4-r11,pc}")
    emit("\t.size\txs_chain_mix,.-xs_chain_mix")
    emit("\t.section\t.note.GNU-stack,\"\",%progbits")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write(f"{len(ops)} instructions per step ({nq} NEON data, {nm} NEON memory, "
                     f"{ni} integer); model: {cycles} cycles\n")


if __name__ == "__main__":
    main()
