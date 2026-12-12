# ESP32-S3 SHA unit: writing the next block while it hashes, and vector accesses

Companion to `esp32-sha-unit-register-costs.md`, which measures what each register access
costs. This note covers two questions that decide how close hash-based signature code can
get to the unit's limit on the ESP32-S3: can the next block be written while the unit is
busy, and do the 128-bit vector instructions of the ESP32-S3's processor extension (PIE)
move register data faster?

Figures are CPU cycles at 240 MHz, ESP-IDF v5.5.5, code in internal RAM (IRAM), measured
with the cycle counter. The probe is `harness/esp-idf/main/x_s3_probe.c` (build option
`PQB_X_PROBE=1`, console job set `xprobe`); the code that uses the results is
`harness/esp-idf/main/sha256_compress_hwchain.c` (`PQB_SLH_COMPRESS=hwchain`).

## The unit takes its block when it starts

After SHA_CONTINUE_REG (or SHA_START_REG) is written, M_MEM can be rewritten while
SHA_BUSY_REG is still set without changing the block being hashed. In 1,000 trials each,
rewriting all 16 M_MEM words, or only words 5 to 9, while the unit was busy gave the
result of the old block every time, and M_MEM then held the new words.

H_MEM cannot be used the same way: the unit reads the input state from it and writes the
result back to it, so the next block's state can only be written after the result has been
read.

Rules that follow:

1. **Two independent hashes can share the unit in turn.** While block A hashes, write the
   words of block B that differ from A's; when A is done, read A's result, write B's input
   state, and start B. The block writes then cost no time of their own, as long as they
   fit in the hashing time (starting and polling the unit took 150 cycles together, so
   roughly 6 word writes plus the code that computes them).
2. **What remains per compression is the state traffic.** Reading the 4 result words that
   a 16-byte hash needs, writing the 8 input-state words, and starting and polling the
   unit add up to about 333 cycles. The one reordering tried, writing state words 4 to 7
   before reading words 0 to 3, was slower than writing all 8 after.
3. **Blocks with many changed words still wait.** Blocks that change 10 words (SLH-DSA H
   nodes over two 16-byte inputs) cost about 400 cycles each in such a pipeline, because
   the writes outlast the hashing.

Measured on slhdsa-c's WOTS+ chains for n = 16 (16 compressions per chain), per chain:

| Path | Cycles | Per compression |
|---|---|---|
| slhdsa-c through the register-level compression (only changed M_MEM words written) | 12,289 | 768 |
| One chain at a time, changed words only, no copies through memory | 7,421 | 464 |
| Two chains in turn, each block written while the other hashes | 5,881 | 368 |
| The same, result read with one vector load | 5,650 | 353 |
| The same, cache checks comparing words instead of calling memcmp | 5,569 | 348 |

The last row is within 5% of the 333-cycle state-traffic floor. At this level, work
outside the unit shows: each call checks that a value computed ahead for it still matches
its inputs, and replacing that check's two 16-byte memcmp calls with word compares saved
81 cycles per chain and 90 per FORS leaf.

## Vector loads and stores work on the SHA registers, but only loads are faster

EE.VLD.128.IP and EE.VST.128.IP work on H_MEM and M_MEM: every 4-word group of both (H_MEM
words 0 to 3 and 4 to 7, M_MEM words 0 to 3 through 12 to 15) read back what was written,
and 1,000 compressions with every block and state written and read through vector
instructions matched plain C. The bus splits a vector store into word writes, though:

| Access | Cycles |
|---|---|
| 8 state words, 32-bit stores | 120.2 |
| 8 state words, 2 vector stores | 120.1 |
| 4 result words, 32-bit loads | 78.1 |
| 4 result words, 1 vector load (into RAM) | 63.1 |
| 8 result words, 32-bit loads | 147.1 |
| Whole chain step, 32-bit accesses | 414 |
| Whole chain step, vector accesses with the block words staged in RAM | 471 |

So use a vector load for results (15 cycles saved per compression) and plain 32-bit stores
for everything written: staging block words in RAM to store them as vectors costs more
than it saves. The code here keeps every RAM buffer it passes to these instructions
16-byte aligned; unaligned addresses were not tested.

## The second core adds about a tenth

The SHA unit serves one core at a time (sharing it needs a lock per compression, see the
register-costs note), so a second core helps only in plain C, at about 3,700 cycles per
compression even when specialized: a WOTS+ chain whose first 5 rounds are computed once
(block words 0 to 4 stay the same along a chain), with no byte swapping between steps,
took 59,350 cycles against 5,569 on the unit, so the second core adds roughly 10% to the
first core's throughput. Loading the round constants from a table in internal RAM instead
of from the IRAM literal pools the compiler generates made no difference (59,325 against
59,348 cycles).

The useful share is small and must be balanced against the first core's pace: for a WOTS+
public key of 35 chains, 3 chains on the second core kept up with 32 paired chains on the
first; with slhdsa-c's own (unspecialized) chain the second core managed only 2. Work the
first core needs at a known point (the last leaves of a FORS subtree, the last chains of a
key) suits this split best; a progress counter lets the first core wait for only the value
it needs, but once the second core falls behind, the first runs at the second's pace. In
SPHINCS+ 2^40 signing, giving the second core the last 1,536 leaves of each FORS tree's
largest subtree saved 29 ms; 1,664 leaves cost 1 ms instead.
