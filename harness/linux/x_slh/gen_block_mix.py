#!/usr/bin/env python3
"""
Speed exploration: generate xs_block_mix.S, five SHA-256 compressions at once on one
Cortex-A53 core (AArch32, Pi Zero 2 W): four as NEON lanes and a fifth in integer code,
merged into one scheduled instruction stream, as gen_chain_mix.py does for chain steps.
This one takes any blocks (no fixed message words): x_slh/slh_fast.c uses it for the
hashes outside the chains (WOTS+ PRF, tree nodes, and WOTS+ public-key compression).

    void xs_block_mix(xs_blkbuf *m, uint32_t si[8], const uint32_t wi[16])

m holds the four lanes' chaining values and message words (struct xs_blkbuf in
x_slh_impl.h: w[64][4], the caller filling w[0..15], then st[8][4]); si and wi are the
fifth compression's. All are native 32-bit words of SHA-256's big-endian words, and the
chaining values are updated in place (feed-forward included).

The integer code is OpenSSL's sha256-armv4.pl round (Maj added one round late, the
message window on the stack), fully unrolled; the round constants are copied to the
stack, and the NEON lanes take each one from the integer register it has just been
loaded into (vdup). lr points 1,008 bytes into m, so every NEON load and store reaches
its target with vldr or vstr. The NEON round and message schedule are
gen_chain_mix.py's, with all sixteen message words changing.

    python3 gen_block_mix.py > xs_block_mix.S
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_chain_arm import K  # noqa: E402
from gen_chain_mix import NeonGen  # noqa: E402
from gen_chain_neon_asm import LAT_LD, LAT_Q, Op, schedule  # noqa: E402

LAT_I, LAT_LDI, LAT_STI = 1, 3, 3

# Stack frame: message window X[16] at 0, the si pointer, the saved stack pointer, then
# the round constants
F_SI, F_SAVED_SP, F_K = 64, 68, 80
F_SIZE = F_K + 256

# struct xs_blkbuf, relative to lr = m + 1008
LR_OFF = 1008
M_W = -LR_OFF       # w[t] at M_W + 16 t
M_ST = 1024 - LR_OFF  # st[k] at M_ST + 16 k

STATE = [f"q{8 + i}" for i in range(8)]
E0, E1 = "q0", "q1"
KW = "q4"
X, T1, T2 = "q2", "q5", "q7"
RING = ["q6", "q3"]

V = [f"r{4 + i}" for i in range(8)]  # a to h at round 0
T0, TX, T4 = "r0", "r2", "r1"  # OpenSSL's t0, t1, and t4

REG_RE = re.compile(r"\b(r1[0-2]|r[0-9]|sp|lr)\b")


class BlockNeon(NeonGen):
    def load_w(self, dst, s):
        self.load(dst, M_W + 16 * s, f"W{s}", f"W[{s}]")

    def store_w(self, src, s):
        self.store(src, M_W + 16 * s, f"W{s}", f"W[{s}]")


def iop(text):
    """Op for one integer instruction, with the round of the K it loads, if any"""
    code = text.partition("@")[0].strip()
    mn, _, args = code.partition("\t")
    args = args.replace(" ", "")
    if mn == "ldr":
        m = re.fullmatch(r"(r\d+),\[sp,#(\d+)\]", args)
        rd, off = m.group(1), int(m.group(2))
        ktag = (off - F_K) // 4 if off >= F_K else None
        return Op(text, [rd], ["sp", f"S{off}"], 0, LAT_LDI, True), ktag
    if mn == "str":
        m = re.fullmatch(r"(r\d+),\[sp,#(\d+)\]", args)
        rs, off = m.group(1), int(m.group(2))
        return Op(text, [f"S{off}"], [rs, "sp"], 0, LAT_STI, True), None
    regs = REG_RE.findall(args)
    return Op(text, [regs[0]], regs[1:], 0, LAT_I), None


def build():
    ops = []
    n = BlockNeon(ops)
    kreg = dict()

    def emit_i(text):
        op, tag = iop(text)
        ops.append(op)
        return tag

    # NEON: the lanes' chaining values
    for k in range(8):
        n.load(STATE[k], M_ST + 16 * k, f"ST{k}", f"st[{k}]")
    # integer: b^c for round 0's Maj, X[0]; Maj from the past is zero before round 0
    t2, t3 = "r12", "r3"
    emit_i(f"eor\t{t3},{V[1]},{V[2]}\t@ b^c")
    emit_i(f"ldr\t{TX},[sp,#0]\t@ X[0]")

    def sched(t):
        """W[t] into RING[t % 2] (from 16 on)"""
        R = RING[t % 2]
        n.sigma(T1, T2, R, 17, 19, 10)
        n.load_w(X, t - 15)
        n.sigma(T2, R, X, 7, 18, 3)
        n.q(f"vadd.i32\t{R},{T1},{T2}", R, T1, T2)
        for s in (t - 7, t - 16):
            n.load_w(X, s)
            n.q(f"vadd.i32\t{R},{R},{X}", R, R, X)
        if t + 7 <= 63:
            n.store_w(R, t)

    def kw(t, r):
        """K[t] plus W[t] into KW, K[t] taken from integer register r"""
        n.q(f"vdup.32\t{KW},{r}\t@ K[{t}] from the integer code", KW, r)
        if t < 16:
            dst = RING[t % 2] if t >= 14 else X
            n.load_w(dst, t)
            n.q(f"vadd.i32\t{KW},{KW},{dst}", KW, KW, dst)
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

    for t in range(64):
        a, b, c, d, e, f, g, h = [V[(k - t) % 8] for k in range(8)]
        if t >= 16:
            sched(t)
        # integer round t (OpenSSL's BODY_16_XX and BODY_00_15); TX holds X[t] on entry
        # for t < 16, else X[t-15] with T4 holding X[t-2]
        if t >= 16:
            emit_i(f"mov\t{T0},{TX},ror#7")
            emit_i(f"add\t{a},{a},{t2}\t@ h+=Maj(a,b,c) from the past")
            emit_i(f"mov\t{t2},{T4},ror#17")
            emit_i(f"eor\t{T0},{T0},{TX},ror#18")
            emit_i(f"eor\t{t2},{t2},{T4},ror#19")
            emit_i(f"eor\t{T0},{T0},{TX},lsr#3\t@ sigma0(X[t-15])")
            emit_i(f"ldr\t{TX},[sp,#{4 * (t % 16)}]\t@ X[t-16]")
            emit_i(f"eor\t{t2},{t2},{T4},lsr#10\t@ sigma1(X[t-2])")
            emit_i(f"ldr\t{T4},[sp,#{4 * ((t + 9) % 16)}]\t@ X[t-7]")
            emit_i(f"add\t{t2},{t2},{T0}")
            emit_i(f"eor\t{T0},{e},{e},ror#5")
            emit_i(f"add\t{TX},{TX},{t2}")
            emit_i(f"eor\t{T0},{T0},{e},ror#19\t@ Sigma1(e)")
            emit_i(f"add\t{TX},{TX},{T4}\t@ X[{t}]")
        else:
            emit_i(f"eor\t{T0},{e},{e},ror#5")
            if t > 0:
                emit_i(f"add\t{a},{a},{t2}\t@ h+=Maj(a,b,c) from the past")
            emit_i(f"eor\t{T0},{T0},{e},ror#19\t@ Sigma1(e)")
        tag = emit_i(f"ldr\t{t2},[sp,#{F_K + 4 * t}]\t@ K[{t}]")
        assert tag == t
        kw(t, t2)
        emit_i(f"add\t{h},{h},{TX}\t@ h+=X[{t}]")
        if 16 <= t <= 61:
            emit_i(f"str\t{TX},[sp,#{4 * (t % 16)}]")
        emit_i(f"eor\t{TX},{f},{g}")
        emit_i(f"add\t{h},{h},{T0},ror#6\t@ h+=Sigma1(e)")
        emit_i(f"and\t{TX},{TX},{e}")
        emit_i(f"add\t{h},{h},{t2}\t@ h+=K[{t}]")
        emit_i(f"eor\t{TX},{TX},{g}\t@ Ch(e,f,g)")
        emit_i(f"eor\t{T0},{a},{a},ror#11")
        emit_i(f"add\t{h},{h},{TX}\t@ h+=Ch(e,f,g)")
        if t < 15:
            emit_i(f"ldr\t{TX},[sp,#{4 * (t + 1)}]\t@ X[{t + 1}]")
        elif t < 63:
            emit_i(f"ldr\t{TX},[sp,#{4 * ((t + 2) % 16)}]\t@ X[{t - 14}]")
            emit_i(f"ldr\t{T4},[sp,#{4 * ((t + 15) % 16)}]\t@ X[{t - 1}]")
        emit_i(f"eor\t{t2},{a},{b}\t@ a^b, b^c in the next round")
        emit_i(f"eor\t{T0},{T0},{a},ror#20\t@ Sigma0(a)")
        emit_i(f"and\t{t3},{t3},{t2}\t@ (b^c)&=(a^b)")
        emit_i(f"add\t{d},{d},{h}\t@ d+=h")
        emit_i(f"eor\t{t3},{t3},{b}\t@ Maj(a,b,c)")
        emit_i(f"add\t{h},{h},{T0},ror#2\t@ h+=Sigma0(a)")
        t2, t3 = t3, t2
        neon_round(t)
    assert t2 == "r12"
    emit_i(f"add\t{V[0]},{V[0]},{t2}\t@ h+=Maj(a,b,c) from the past")
    # NEON feed-forward
    tmp = ["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"]
    for k in range(8):
        n.load(tmp[k], M_ST + 16 * k, f"ST{k}", f"st[{k}]")
        n.q(f"vadd.i32\t{STATE[k]},{STATE[k]},{tmp[k]}", STATE[k], STATE[k], tmp[k])
        n.store(STATE[k], M_ST + 16 * k, f"ST{k}", f"st[{k}]")
    return ops


def main():
    ops = build()
    sched, cycles = schedule(ops)
    nq = sum(1 for o in ops if o.occ and not o.mem)
    nm = sum(1 for o in ops if o.occ and o.mem)
    ni = sum(1 for o in ops if not o.occ)
    out = []
    emit = out.append
    emit("@ Generated by gen_block_mix.py; do not edit. See that file for what this does.")
    emit(f"@ Per call: {nq} NEON data-processing, {nm} NEON load and store, {ni} integer")
    emit(f"@ instructions in the scheduled part; {cycles} cycles in the scheduler's model.")
    emit("@")
    emit("@ void xs_block_mix(xs_blkbuf *m, uint32_t si[8], const uint32_t wi[16])")
    emit("\t.syntax unified")
    emit("\t.arch\tarmv7-a")
    emit("\t.fpu\tneon")
    emit("\t.arm")
    emit("\t.text")
    emit("\t.align\t5")
    emit(".Lblk_K:")
    for i in range(0, 64, 4):
        emit("\t.word\t" + ",".join(f"0x{k:08x}" for k in K[i:i + 4]))
    emit("\t.global\txs_block_mix")
    emit("\t.type\txs_block_mix,%function")
    emit("xs_block_mix:")
    emit("\tpush\t{r4-r11,lr}")
    emit("\tvpush\t{d8-d15}")
    emit("\tmov\tr11,sp")
    emit(f"\tsub\tsp,sp,#{F_SIZE}")
    emit("\tbic\tsp,sp,#7")
    emit(f"\tstr\tr11,[sp,#{F_SAVED_SP}]")
    emit(f"\tstr\tr1,[sp,#{F_SI}]\t\t@ si")
    emit(f"\tadd\tlr,r0,#{LR_OFF}")
    emit("\t@ the fifth block to the message window, the round constants to the frame")
    emit("\tldmia\tr2!,{r3-r10}")
    emit("\tstmia\tsp,{r3-r10}")
    emit("\tldmia\tr2,{r3-r10}")
    emit("\tadd\tr0,sp,#32")
    emit("\tstmia\tr0,{r3-r10}")
    emit("\tadr\tr2,.Lblk_K")
    emit(f"\tadd\tr0,sp,#{F_K}")
    emit("\tmov\tr12,#8")
    emit(".Lblk_copy:")
    emit("\tldmia\tr2!,{r3-r10}")
    emit("\tstmia\tr0!,{r3-r10}")
    emit("\tsubs\tr12,r12,#1")
    emit("\tbne\t.Lblk_copy")
    emit("\tldmia\tr1,{r4-r11}\t\t@ the fifth chaining value")
    for o in sched:
        emit("\t" + o.text.strip())
    emit(f"\tldr\tr0,[sp,#{F_SI}]")
    emit("\tldmia\tr0,{r1,r2,r3,r12}")
    emit("\tadd\tr4,r4,r1")
    emit("\tadd\tr5,r5,r2")
    emit("\tadd\tr6,r6,r3")
    emit("\tadd\tr7,r7,r12")
    emit("\tstmia\tr0!,{r4-r7}")
    emit("\tldmia\tr0,{r1,r2,r3,r12}")
    emit("\tadd\tr8,r8,r1")
    emit("\tadd\tr9,r9,r2")
    emit("\tadd\tr10,r10,r3")
    emit("\tadd\tr11,r11,r12")
    emit("\tstmia\tr0,{r8-r11}")
    emit(f"\tldr\tr0,[sp,#{F_SAVED_SP}]")
    emit("\tmov\tsp,r0")
    emit("\tvpop\t{d8-d15}")
    emit("\tpop\t{r4-r11,pc}")
    emit("\t.size\txs_block_mix,.-xs_block_mix")
    emit("\t.section\t.note.GNU-stack,\"\",%progbits")
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write(f"{len(ops)} instructions per call ({nq} NEON data, {nm} NEON memory, "
                     f"{ni} integer); model: {cycles} cycles\n")


if __name__ == "__main__":
    main()
