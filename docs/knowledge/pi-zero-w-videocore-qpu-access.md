# Reaching the Pi Zero W's GPU (VideoCore IV QPUs) from SeedSigner OS

The BCM2835's 3D block (V3D) has 12 QPUs, each a 16-lane SIMD processor with 32-bit
integer add, bitwise operations, shifts, and rotate: enough for SHA-256 in 16 lanes at
once. On the firmware graphics stack (no vc4 KMS) the VideoCore firmware owns V3D, and a
user program reaches the QPUs only through the firmware's mailbox property interface:
allocate and lock GPU memory (tags 0x3000c and 0x3000d; unlock and free are 0x3000e and
0x3000f), enable the QPUs (0x30012), then run code with the firmware's execute call
(0x30011, which takes a timeout) or, once enabled, through V3D's user-program registers.
Launch, cache, and kernel-shape rules common to both Pi Zero boards are in
`videocore-iv-qpu-sha256-runtime.md`.

## `/dev/vcio` needs a kernel option SeedSigner OS's Pi Zero kernel leaves out

- `/dev/vcio` (the Raspberry Pi kernel's `vcio` misc driver) is the only user-space door
  to the property interface. When the driver is there, `ls /sys/class/misc` lists `vcio`.
- seedsigner-os builds the armv6 kernel (Pi Zero, Pi Zero W) with
  `CONFIG_BRCM_CHAR_DRIVERS` and `CONFIG_BCM_VCIO` commented out in
  `opt/pi0/board/kernel.config`, and without loadable modules, so the driver cannot be
  added at run time. The Pi Zero 2 W's, Pi 2's, and Pi 4's configs set both, and
  `CONFIG_BCM2835_DEVGPIOMEM` too. The Pi Zero's three lines were commented out in a
  2023 pass that trimmed its kernel for image size and boot speed (seedsigner-os
  3e07138).
- Turning both on is enough: the device tree already has the `soc/firmware/vcio` node,
  the full `start.elf` answers every QPU call, and no `config.txt` change is needed.
  `CONFIG_BRCM_CHAR_DRIVERS` also builds the other drivers in `drivers/char/broadcom/`
  whose options are on: `/dev/vc-mem` (its option defaults on in that menu),
  `/dev/gpiomem`, and the SMI device (both already set in the Pi Zero config, dormant
  until the menu is on). The Pi Zero 2 W's kernel has the same set.
- The rest is in place already: no vc4 KMS driver runs (no `/dev/dri`; the device tree's
  `v3d` and `gpu` nodes are disabled), so the firmware owns V3D, which is what the
  mailbox route needs. `/dev/vcsm-cma`, the VideoCore shared-memory driver over the
  kernel's CMA pool, returns a buffer's bus address from its allocation ioctl, so QPU
  buffers could also come from CMA instead of `gpu_mem` (not tried).

## Allocate GPU memory in the ARM's own bus alias

- **On the BCM2835 the ARM sees SDRAM through the VideoCore L2 cache.** The SoC node's
  `dma-ranges` (`/proc/device-tree/soc/dma-ranges`) map bus address 0x80000000 to
  physical 0. The Pi Zero 2 W's BCM2837 maps 0xC0000000 there: its ARM bypasses that L2.
- So on the Pi Zero W allocate with `MEM_FLAG_COHERENT` (2 << 2). The lock returns a bus
  address in the 0x8 alias (0x9e... with `gpu_mem=32`); the physical address is the bus
  address with the top two bits cleared. The QPUs' TMU loads and VDW stores then go
  through the same L2 as the ARM's accesses. `MEM_FLAG_DIRECT`, right on the Pi Zero 2 W,
  would put the QPUs behind the L2 that the ARM reads and writes through.
- A simple gate test does not show the difference: a program storing through the 0xC
  alias was read back correctly after its launch (the execute call with noflush 0
  probably flushes the L2 as it starts). The cases it could break are the ones a gate
  test skips, such as polling done rows while a launch runs. Choose the alias from
  `dma-ranges`, not from a test.
- `/dev/mem` maps the block uncached (it is outside System RAM), so the ARM's L1 cache
  needs no maintenance either.
- Check the mapped range against the firmware's memory (property tag 0x00010006, base and
  size), not against "below 1 GB": on the BCM2835 the peripherals start at 0x20000000,
  right above SDRAM. With `gpu_mem=32` the firmware's memory is 0x1e000000 plus 32 MB,
  and the largest block it would allocate was about 10.75 MB with the SeedSigner app
  running; a SPHINCS+ 2^40 signer with the WOTS+ chains and FORS leaves on the QPUs needs
  about 3.8 MB.

## No `vcgencmd` on the image: ask the firmware directly

- Through `/dev/vcio`: temperature 0x00030006 (id 0, millidegrees), clock rate 0x00030002
  and measured rate 0x00030047 (ids 3 ARM, 4 core, 5 V3D), firmware memory 0x00010006.
  V3D runs at 300 MHz, as on the Pi Zero 2 W; its measured rate reads 0 while the block
  is idle.
- This kernel has no `/sys/class/thermal`. The throttling flags are in
  `/sys/devices/platform/soc/soc:firmware/get_throttled`.
- The largest allocatable block can be found by allocating and at once freeing (no lock)
  in a bisection; allocation fails cleanly with handle 0.

## The ARM1176 side

- `dsb` is ARMv7. The ARMv6 data synchronization barrier is
  `mcr p15, 0, <reg>, c7, c10, 4` (the register's value is ignored; pass 0).
- No NEON. For bulk reads from the uncached block, eight-register `ldm`/`stm` pairs are
  the widest loads.
- Costs measured through the coherent alias: about 40 ns per word written, about 67 ns per
  word read one at a time, about 55 ns per word with eight-register `ldm`. That beats the
  Pi Zero 2 W's A53 on reads (about 120 ns scalar, 70 ns with NEON through the uncached
  alias there) and loses on writes (about 11 ns there).
- A launch plus a small check costs about 0.4 ms (0.13 ms on the Pi Zero 2 W).
- The QPUs run as fast as on the Pi Zero 2 W: about 5.8 million SHA-256 compressions per
  second over 12 QPUs. With one ARM core and the ARM work of SPHINCS+ signing several
  times slower, the core, not the QPUs, sets the pace: hand the QPUs every batch that
  fits them (the WOTS+ chains and the FORS leaves) and keep the helper thread's own CPU
  time small (see the runtime doc on polling).

## Don't go around the kernel through `/dev/mem`

- **Mailbox registers.** The kernel's `bcm2835-mbox` driver drains every reply in its
  interrupt handler and passes it to the firmware driver, whose callback treats any reply
  as the answer to its own pending request (rpi-5.15.y: `bcm2835_mbox_irq()`,
  `response_callback()`). A request written straight to the mailbox has its reply taken
  by the kernel, and if the kernel has a request in flight at that moment (CPU clock,
  throttling, power domains), it reads its buffer before the firmware has written it.
- **V3D registers** (ARM physical address 0x20C00000). Nothing a user program can reach
  powers or clocks V3D except the firmware's enable call. Enable the QPUs through the
  mailbox before touching any V3D register: a read from a powered-down block can stall the
  bus and hang the board.
- **OpenGL ES** is no substitute for the mailbox route: VideoCore IV's shaders are GLSL ES
  1.00, which has no integer bitwise operators.

## SHA-256 on a QPU: what the instruction set gives

From Broadcom's "VideoCore IV 3D Architecture Reference Guide" (VideoCoreIV-AG100-R):

- The add ALU has add, sub, shl, shr, asr, ror, and, or, xor, and not. The mul ALU has
  only float multiply, a 24-bit multiply, and 8-bit-per-byte vector operations (min, max,
  saturating add and subtract, multiply), so for SHA-256 it can do little but moves. The
  add ALU sets the pace: 23 operations per round and 13 per schedule word, 2,104 per
  compression of 16 lanes before moves, loads, and stores.
- An instruction reads at most one location from register file A and one from file B. A
  small immediate (-16 to 15) takes the B read, and so does a uniform read when it comes
  through B. A rotate by 16 to 31 has to use a negative small immediate; this works
  because `ror` (and the shifts) use the low five bits of the amount, which the guide does
  not say but the VideoCore IV does (-7 rotates by 25).
- A value written to register file A or B cannot be read by the next instruction (there
  is no forwarding); accumulators r0 to r3 can be.
- Each QPU issues one instruction every 4 cycles (16 lanes on 4 physical lanes). The
  uniform stream's base pointer can be rewritten (write address 40) to replay constants
  such as SHA-256's K table; two instructions that read no uniforms must follow.
- The guide gives no size for the instruction cache that each group of four QPUs shares.
  Measured: loop bodies up to 4 KB run at the full issue rate, 5 to 16 KB at about 1.5
  times the cycles, and 32 KB at about 2.7 times, so a fully unrolled compression (about
  17 KB) is slow; see `videocore-iv-qpu-sha256-runtime.md` for a loop shape that fits.
