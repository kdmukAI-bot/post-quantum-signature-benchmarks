# Running SHA-256 on the VideoCore IV QPUs: launch, memory, and cache rules

Rules for user programs that run hash code on the VideoCore IV's 12 QPUs through the
firmware mailbox (`/dev/vcio`), as measured on the Pi Zero 2 W (V3D at 300 MHz,
`gpu_mem=64`, firmware `start_x.elf`) and on the Pi Zero W (V3D at 300 MHz, `gpu_mem=32`,
firmware `start.elf`, kernel built with `/dev/vcio`). The QPU side behaves the same on
both boards; the ARM side differs (four A53 cores with NEON against one ARM1176). See
`pi-zero-w-videocore-qpu-access.md` for the kernel option the Pi Zero W needs, its bus
alias, and the instruction set's limits. The code these rules come from is in
`harness/linux/x_gpu/` (`qpu_asm.py`, `gen_sha.py`, `xs_gpu.c`).

## Launches

- **The execute call (tag 0x30011) can report success before the programs finish.** Of
  the launches after a process's first, most return in about 0.09 ms with the QPUs still
  running. Never take the call's return as completion. Have each QPU program store a
  marker as its last act (a row holding the marker's own bus address, written by the VDW
  after the program's last output store has completed), zero the markers before the
  launch, and poll them from the ARM.
- **Keep every launch well under one second.** The Raspberry Pi kernel's firmware driver
  waits one second (`HZ`) for each mailbox reply, so a launch the firmware is still
  running then is abandoned by the kernel. Pass the execute call a timeout below that and
  split larger work into several launches.
- **Every QPU must get at least one unit of work.** A loop that decrements a counter and
  branches while it is nonzero runs once before the first test; started with a count of
  zero it wraps to 2^32 and walks far outside its buffers. Give each of the 12 programs
  at least one group, or launch fewer programs.
- **With the execute call's noflush argument 0, rewritten inputs are seen:** uniforms and
  TMU inputs that the ARM rewrote at the same addresses between launches reached the
  programs every time. Nothing shows that the caches are cleared after a launch.
- Because the call usually returns early, the next launch can be started as soon as the
  markers show the previous one done, and the ARM can copy out the previous launch's
  outputs while the QPUs run the next.
- **On a single core, sleep before polling, and predict from the fastest rate seen.** On
  the Pi Zero W every poll of the markers takes the one core from the thread doing the
  real work. Sleep most of a launch's expected time first (85% worked), then poll. Take
  the expected time from the fastest rate seen so far for that launch shape (steps per
  group), not from the last launch: a completion noticed late makes the last rate slow,
  the next sleep overshoots, and the delays feed on themselves (one or two SPHINCS+
  signatures in ten took 40% longer in every GPU phase). With the fastest rate the
  outliers went away, and signing took 0.299 s against 0.317 s without the sleep.
- **Split a batch that the ARM consumes in order, and publish each piece.** The ARM
  builds SPHINCS+ FORS trees one at a time. With all ten trees' leaves in one launch pair
  it waited for the whole batch (about 30 ms); with one tree per launch pair and a count
  of trees ready, it waited about 3 ms in all. Half-tree pieces did no better, since each
  launch costs about 0.4 ms on the Pi Zero W.
- **When a launch fails, hand the remaining work back to the ARM's batched path.** A
  fallback that recomputes each GPU item where the ARM would have collected it is correct
  but runs the ARM's one-at-a-time code: for SPHINCS+ signing on the Pi Zero 2 W it took
  1.24 s at one thread against 0.85 s without the GPU. Letting the ARM's batch loop see
  the failure and take every remaining leaf brings it back to the ARM-only time. Test the
  fallback by forcing a failure at each launch and checking that the output is unchanged.

## Memory

- Allocate in the bus alias the ARM uses, which the device tree's `soc/dma-ranges` gives:
  `MEM_FLAG_DIRECT | MEM_FLAG_ZERO` (alias 0xC) on the Pi Zero 2 W,
  `MEM_FLAG_COHERENT | MEM_FLAG_ZERO` (alias 0x8, through the VideoCore L2) on the Pi Zero
  W. The physical address is the bus address with the top two bits cleared. The block
  lies in the firmware's memory above the ARM's RAM, so `/dev/mem` maps it uncached (the
  page is not in System RAM). No cache maintenance is needed on either side, but every
  ARM access is a separate bus transaction.
- Costs of that mapping on the Pi Zero 2 W's A53: about 11 ns per word for sequential
  writes, about 120 ns per word for scalar reads, and about 70 ns per word with 16-byte
  NEON loads (`vld1q_u32`). On the Pi Zero W's ARM1176: about 40 ns per word written,
  67 ns per scalar read, and 55 ns per word with eight-register `ldm`. Reading back the
  ends of 71,680 WOTS+ chains (1.1 MB) takes about 18 ms on the Pi Zero 2 W with NEON
  loads and about 15 ms on the Pi Zero W with `ldm`. Keep outputs small and read them in
  bulk with wide loads.
- The `vcio` driver passes requests through and tracks nothing per process (in the
  rpi-5.15 source its release handler only drops a module reference). GPU memory a
  process allocated stays allocated, with its contents, until it is freed or the board
  reboots. Zero buffers and free them in an `atexit` handler; a process killed by a
  signal still leaks them.

## QPU code

- **Fit the hot loop in 4 KB.** Measured on loop bodies of 128 to 4,096 instructions: up
  to 4 KB (512 instructions) runs at 4.0 cycles per instruction, the issue rate; 5 to 16
  KB at about 6; 32 KB at 10.6; the same with 1, 4, or 12 QPUs running. A fully unrolled
  SHA-256 compression is about 17 KB and runs at 6.6 cycles per instruction.
- **More instructions that fit beat fewer that do not.** Rounds as eight passes of one
  8-round body, with the message schedule computed in every pass (the last two passes'
  words are never read) and a 24-word schedule window moved down eight places by moves
  after each pass, execute about 19 percent more instructions than a 16-round loop body
  but at about 4.1 cycles each: 1.3 times the throughput, about 5.8 million compressions
  per second on 12 QPUs for long chains.
- **`ror` and the shifts use the low five bits of their amount.** `ror` by the small
  immediate -7 rotates by 25, and shifts by -16 shift by 16, which reaches the amounts 16
  to 31 that a small immediate (-16 to 15) cannot name. The reference guide does not say
  so; the hardware does it.
- **A small immediate takes register file B's read port.** A rotate or shift by an
  immediate needs its source in file A or an accumulator, and an add of two registers
  needs one in each file. Place each schedule word in the file its readers need; a window
  that moves by register position must keep the sigma inputs' positions in file A.
- **Two moves fit one instruction when one reads A and one reads B and they write
  different files.** Reads happen before writes, so a pair may read the register the
  other overwrites (a swap).
- The midstate and round constants can come from the uniform stream instead of registers
  (rewrite the uniforms address each step), which frees registers for a larger schedule
  window; the ARM then writes the midstate into the uniform block before each launch.
- **Derive per-lane inputs on the QPU when they follow a pattern.** ARM writes to the
  uncached block are slow, the Pi Zero W's especially. SPHINCS+ FORS leaves differ only
  in their tree index, so each lane computes its index from a uniform, its lane number
  (`elem_num`), and its group's position; the ARM writes a few uniforms per QPU instead of
  an address row per leaf.

## Heat

- Four A53 threads and all 12 QPUs together heated the Pi Zero 2 W from 74 C to 80 C in
  15 seconds and set the firmware's "ARM frequency capping has occurred" flag
  (`vcgencmd get_throttled` 0x20000). The flag stays set until reboot, so a script that
  refuses to run whenever `get_throttled` is nonzero refuses from then on. Wait for the
  SoC to cool between runs and check bits 0 to 3 (current state) separately from bits 16
  to 19 (since boot).
- The Pi Zero W, its one core and all 12 QPUs signing for 30 seconds, warmed from 46 C to
  57 C and did not throttle.

## Secrets

- Values a QPU program handles pass through GPU memory, the TMU and L2 caches, the QPU
  registers, and the VPM. Assume the registers and the VPM keep the last values until the
  next program overwrites them, and that nothing clears the caches after a launch.
  Overwrite secret inputs in place with public outputs where the computation allows it,
  zero the rest, and free nothing unzeroed.
- The VideoCore firmware already controls the whole chip (it boots the ARM), so moving
  work to the QPUs adds no party that could see the values; any process with root,
  `/dev/mem`, or `/dev/vcio` access could read GPU memory, as it could read the signer's
  own memory.
