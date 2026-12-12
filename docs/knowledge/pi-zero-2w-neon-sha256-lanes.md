# Multi-buffer SHA-256 on the Pi Zero 2 W: NEON lanes and an integer lane

SLH-DSA and SPHINCS+ signing (and SHRINCS's stateless path) spends most of its time on
one-block SHA-256 hashes that do not depend on each other: the WOTS+ chains of different
key pairs, the PRF calls, and the tree nodes of one level. On the Pi Zero 2 W's Cortex-A53
(AArch32, 32-bit SeedSigner OS) these can run several at a time in NEON registers. How
much that gains depends almost entirely on how the A53 issues NEON instructions. This note
gives the measured issue rates and the rules that follow from them. The code is in
`harness/linux/x_slh/` (`gen_chain_mix.py`, `gen_block_mix.py`, `gen_chain_neon_asm.py`,
and `slh_fast.c`); `pi-zero-2w-a53-builds-and-sha256-paths.md` covers the board, the
toolchain, and the single-block SHA-256 paths.

Figures are at 1 GHz (`force_turbo`), so a nanosecond is a cycle.

## What the A53 issues per cycle

Measured with `x_slh/gen_neon_issue_probe.py` (loops of sixteen independent instructions,
best of five; the loop's own two instructions add about 0.06 per instruction):

| Instruction mix | Cycles per instruction |
|---|---|
| Integer data processing, shifted operands (`x_pair_probe.c`) | 0.56 |
| NEON 128-bit (Q) data processing: shifts, shift-inserts, EOR, ADD, VBIT, VBSL, VORR | 1.06 |
| NEON 64-bit (D) data processing | 0.56 to 0.63 |
| NEON Q data processing alternating with integer data processing or integer `ldr` | 0.56 to 0.63 |
| `vld1` of one Q register (aligned or not) | 2.06 |
| `vld1` of two Q registers | about 5 |
| `vldr` of one D register, `vld1` of one D register, `vld1` to all lanes | 1.0 to 1.06 |
| `vst1` of one Q register | 1.06 |
| NEON Q data processing alternating with any NEON load or store | 1.06 to 1.56 |
| `vdup.32` of a Q register from a core register | 0.63 |

So the A53 issues two instructions per cycle, but at most one 128-bit NEON data-processing
instruction, and a NEON load or store takes the NEON side's cycle just the same (a Q load
takes two). A 64-bit NEON instruction processes half as many lanes in half the time, so
D-form code gains nothing over Q-form code in throughput. What pairs with a NEON
instruction is an integer instruction, loads included.

## Rules

- **Four NEON lanes are worth only about 1.3 integer chains.** A SHA-256 round is mostly
  shifts, shift-inserts, and EORs; NEON has no rotate, so each rotation costs two
  instructions where ARM code folds it into a shifted operand. Hand-scheduled four-lane
  code ran a WOTS+ chain step in 677 ns per lane against 883 ns for the specialized
  integer step on one lane.
- **Give the idle integer slot its own chain.** In the four-lane code the integer side
  does little but address arithmetic. Merging a fifth chain, run by the integer step, into
  the same instruction stream costs almost nothing: 555 ns per chain-step for five chains
  (`gen_chain_mix.py`), against 677 for four. The same merge for general blocks
  (`gen_block_mix.py`) gives 646 ns per block against 978 for OpenSSL's block function.
  The integer chain needs every core register, so the NEON side keeps its tables at fixed
  offsets from one base register (`lr`) and takes its round constants from the integer
  side: `vdup` from the register into which the integer code has just loaded the constant.
- **Compiler intrinsics do not get there.** GCC's four-lane intrinsics spilled about 550
  loads and stores per chain step, and the whole signature came out slower than with the
  integer step on one lane (1.65 s against 1.34 s). Letting GCC interleave an integer
  compression with a two-lane D-form one in C overlapped them by about 7%
  (`x_mix_probe.c`: 1,262 ns and 2,378 ns alone, 3,394 ns together). OpenSSL's NEON block
  function, which computes the message schedule in NEON beside integer rounds, saves only
  2.5% per block.
- **Schedule with the issue model, and count NEON memory instructions as NEON work.** The
  generators use a list scheduler with this model: two instructions per cycle; one NEON
  data-processing instruction per cycle; a NEON load or store holds the NEON side for a
  cycle per D register; at most one memory instruction per cycle; NEON results ready after
  3 cycles and NEON loads after 4. The model matched the board within 2% for both merged
  kernels (2,818 cycles modeled against 2,773 measured for five chain steps; 3,178 against
  3,230 for five blocks). Keep constants out of memory (`vdup` from core registers), keep
  message words in registers as long as the round needs them, and load with `vldr` pairs
  from a base register placed so all offsets stay within ±1,020 bytes.
- **Set up each lane's per-chain table in straight-line code, and only what that lane
  reads.** A chain step specialized for its fixed message words needs a table per chain. A
  first, general table setup cost about 2,000 cycles per chain and lost most of the gain;
  written out by hand it costs 250 to 300. Filling the NEON lanes' parts directly, without
  the integer step's full table, saved another 1.5% of the whole signature.
- **Call each large kernel in runs.** The merged chain and block kernels are 17.6 and 20.0
  KB of straight-line code. Alternating them for every chain index (PRF, then chain) made
  the whole signature 5% slower than running a group's 175 PRFs first (35 calls) and then
  its 35 chain calls. The likely cause is instruction-cache misses (not confirmed with
  the CPU's event counters).
- **Size the work in multiples of the lane count.** With five chains per call, a unit of
  2^u leaves hands 2^u mod 5 of them to the one-chain code. With four threads, one unit
  per thread (128 leaves of an XMSS tree) instead of four per thread made signing 1.6%
  faster.
- **The four cores scale almost perfectly.** The signer splits trees into units that
  threads share; CPU time at four threads was within 1.5% of the one-thread time and wall
  time 1/3.9 of it.
- **qemu-arm checks correctness, not speed.** It ran every kernel here with the same
  results as the board, so every build can be checked there (whole signatures against the
  unmodified build's bytes) before it goes to the board, but its timings say nothing about
  the A53.

## Results for SPHINCS+ 2^40 signing (SHRINCS stateless)

| Pi Zero 2 W, one thread, top tree's leaves kept | Mean per signature |
|---|---|
| Integer chain step specialized for its fixed words | 1.31 s |
| Four NEON lanes, hand-scheduled | 1.11 s |
| Four NEON lanes plus one integer chain, FORS leaves included | 0.93 s |
| The same for the other one-block hashes and the WOTS+ public keys | 0.85 s |

With four threads the last build signs in 0.218 s. Each figure is the mean of 20
signatures (30 at four threads), with every signature byte for byte equal to the
unmodified slhdsa-c build's and verified by its `slh_verify()`.
