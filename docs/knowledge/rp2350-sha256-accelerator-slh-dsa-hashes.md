# Driving the RP2350 SHA-256 accelerator directly for SLH-DSA hashes

`rp2350-sha256-accelerator-no-resume.md` explains why the accelerator cannot load a state
and how a general compression function rebuilds the PK.seed state on it. This note covers
the faster alternative: writing SLH-DSA's short hashes (F, H, PRF, the WOTS+ chain step,
and T_l, with n = 16) straight to the engine, and what limits the result. The code is
`harness/pico/sha256_compress_xrp.c` and `harness/pico/x_rp_eng.h`; figures are CPU cycles
on core 0 at 150 MHz with the code in SRAM.

## The per-hash floor is about 290 cycles

SLH-DSA's F, H, T_l, and PRF with SHA-256 all hash PK.seed || toByte(0, 48) || ADRSc ||
data. Because the engine always starts from the initial value, each short hash (F, H, PRF,
a chain step) costs two blocks:

| Part | Cycles |
|---|---|
| START and the PK.seed block (4 words, 12 zeros) | 71 |
| Engine digests the PK.seed block (WDATA_RDY low) | 63 |
| Second block: 16 writes | 67 |
| Engine digests the second block (SUM_VLD low) | 63 |
| Read the 4 sums that make the 16-byte result | 26 |

A WOTS+ chain step measured 292 cycles. The writes cost about 4.2 cycles each (the APB
bridge), so about 140 cycles of every hash is bus writes and 126 is the engine's own time.
Neither can overlap the other within one hash, and the engine holds one hash at a time,
so this is a floor for one core: a SPHINCS+ 2^40 signature with the top tree's leaves
kept (SHRINCS's stateless path) needs about 1.42 million compressions from the PK.seed
state, so about 2.74 s. Whole signatures came to 302 cycles per hash in the hypertree and
348 in the FORS trees, where slhdsa-c's per-node loop and its calls through function
pointers sit between the hashes.

## Rules

- **Turn byte swapping off and keep values as numbers.** With CSR.BSWAP clear, the words
  written are the message words themselves and SUM0 to SUM3 read back as the result's
  words, so a chain step passes its value from one hash to the next in registers. ADRSc is
  22 bytes, so every data word straddles two message words: build them with 16-bit
  shifts (the formulas are in `x_rp_eng.h`). Big-endian loads of unaligned bytes compile
  to one load and one REV on the Cortex-M33.
- **Write START and the PK.seed block first, then do the bookkeeping.** Loading the ADRS
  and the data and building the second block's words fits in the 63 cycles the engine
  spends on the PK.seed block. The compiler may move ordinary loads ahead of volatile
  stores; a compiler memory barrier (`__compiler_memory_barrier()`) right after the
  PK.seed block keeps them after it. Ordering F, H, and PRF this way took 2.2% off a whole
  signature.
- **Invalidate any state-tracking backend after direct use.** A backend that remembers the
  engine's last result to continue from it (`sha256_rphw.h`'s continuation path) must be
  told that result is gone, or its next continuation hashes from the wrong state. It also
  has to set its own CSR (BSWAP) with each START rather than assume the last one.
- **DMA does not help a chain.** Each step's data depends on the previous result, so the
  CPU waits either way; one 32-word DMA transfer per step measured 299 cycles against 292
  for CPU writes.
- **Only one core can use the engine.** The other core computes in software: about 2,000
  cycles per compression with OpenSSL's ARMv4 SHA-256 assembly built as Thumb-2 and run
  from SRAM, about 2,800 with portable C. That is a seventh of core 0's rate, which bounds
  what a second core adds (about 11% for SPHINCS+ 2^40 signing, splitting the work by
  whole hypertree leaves, all of which are known once H_msg has run). A C compression
  specialized for the chain step (constant schedule words and the first rounds
  precomputed) came out slower than the general assembly, at about 2,460 cycles.

## Clock

In Pico SDK 2.3.1, `PICO_USE_FASTEST_SUPPORTED_CLOCK` raises only the RP2040's default
(to 200 MHz); the RP2350's `SYS_CLK_HZ` default stays 150 MHz either way
(`src/rp2350/hardware_regs/include/hardware/platform_defs.h`). A higher RP2350 clock is an
overclock that the SDK does not set up as a supported option.
