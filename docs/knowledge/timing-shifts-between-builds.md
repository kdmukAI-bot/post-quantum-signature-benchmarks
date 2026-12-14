# Signing times move by up to 0.5% when a build gains other code

Two builds that run the same signing code can time it differently on every board in this
project. The shift is a property of each binary, not run-to-run noise, so it has to be
allowed for whenever figures from different builds sit side by side.

## What was measured

Round 7 added optimized key generation and stateful-tree code to the fastest SPHINCS+
2^40 builds (`scripts/r7_build_all.sh`). The new options (`PQB_SBIP_SL_SPEED`,
`PQB_SSF_FAST`, and on the Pi boards `SBIP=1`) change only the SHRINCS draft's operations
and the stateful tree's leaves; `sphincs40_sign` runs the same code as before. Its means
nonetheless moved against the earlier builds' captures:

| Board, setup | Earlier build | Round 7 build | Change |
|---|---|---|---|
| Pi Zero 2 W, one thread | 853.95 ms | 856.50 ms | +0.30% |
| Pi Zero 2 W, four threads | 218.61 ms | 219.75 ms | +0.52% |
| Pi Zero W, with the GPU | 295.95 ms | 296.92 ms | +0.32% |
| Waveshare ESP32-S3 Touch LCD 2, one core | 2249.13 ms | 2249.11 ms | 0.00% |
| Waveshare ESP32-S3 Touch LCD 2, two cores | 2086.76 ms | 2075.60 ms | -0.53% |
| RP2350, one core | 2933.86 ms | 2924.55 ms | -0.32% |
| RP2350, two cores | 2606.05 ms | 2612.21 ms | +0.24% |

Every signature was byte for byte the same in both builds. (The Pi Zero W's ARM-only
build is left out: its two captures ran on different kernels.)

Rebuilding the ESP32-S3 and RP2350 round 7 builds after an edit that added only a few
calls outside the timed code gave the same outputs and the same means: signing within
0.003%, key generation and the stateful operations within 0.05%. So a binary times
consistently from one run, and one flash, to the next; what moves the time is what else
went into the binary.

The cause was not investigated. A likely one (a hypothesis) is where the hot code lands:
its alignment, and which cache lines or flash-cache pages it shares with other code. Code
placement matters on these boards for larger reasons too (see
`rp2350-ecc-code-placement.md`).

## Rule

- Treat a difference of under about 0.6% between two builds with different code as
  layout, not as a speedup, unless the same comparison holds after an unrelated rebuild.
- To measure an optimization, compare builds that differ in that optimization alone, and
  expect up to half a percent of shift either way on top of its real effect.
- When a report takes one operation from one build and another from a second build, say
  how far apart the builds time the same operation (the report's methods page does this).
