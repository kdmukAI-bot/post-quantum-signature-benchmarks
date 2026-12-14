# Implementing and timing the SHRINCS draft's stateful path

Notes on `harness/common/shrincs_bip/shrincs_sf.c`, which implements the stateful path of
the [SHRINCS draft](https://github.com/SHRINCS/shrincs-bip) at commit e03720b. Its outputs
also match commit 6717352.

## Most hashes are one compression

Every chain step, tree node, and grinding attempt hashes the public seed padded to 64
bytes, then a 22-byte address and a short input. The first block is the same for the whole
key, so its SHA-256 state is computed once, and each hash is a single compression from it.
One leaf costs 521 compressions: 32 chains of one secret and 15 steps, then nine blocks to
compress the chain ends.

The address is 22 bytes long, so a 16-byte input starts in the middle of a 32-bit word.
The code builds the block in words and changes only those that differ from one hash to the
next.

A chain step's block has the same layout as an SLH-DSA-SHA2 chain step with n = 16: the
same first block, a 22-byte address, and a 16-byte input. The chain number sits in the
address's byte 17 and the step in byte 21, where SLH-DSA's compressed address keeps its
chain and hash addresses. What differs is the rest of the address (a height, a 64-bit
index, the type, and for the secret's PRF the tree's shape and depth in bytes 10 and 11),
32 chains a key instead of 35, and the nine-block compression of the chain ends. Chain code
written for SLH-DSA's fixed block words can serve these chains once it takes those other
words as inputs.

## Node indexes do not fit the usual shifts

An FXMSS tree can be 255 levels deep. For XMSS, the sibling at a level is often written as
`(index >> level) ^ 1`, but in C a shift by the width of the type or more is undefined. A
deep UXMSS leaf then signs with wrong nodes, while shallow leaves, and every BXMSS tree of
ordinary depth, still work. Shift by one per level inside the loop instead.

Rule: test the last state counter of a UXMSS tree of depth 255, not only the first few.

## What signing costs depends on what is kept

- **Every node kept:** 16 x (2 x leaves - 2) bytes of memory. Signing is the grinding, one
  one-time signature, and copying nodes, about 1 ms or less on these boards' fastest
  builds (slightly more on the RP2350). The tree's size has almost no effect.
- **Nothing kept:** nearly every leaf is computed again for each signature, so signing
  takes about as long as building the tree.

A benchmark figure for stateful signing has to say which of the two it is.

## Grinding makes the time vary by message

The signer tries counters until 32 base-16 digits of a hash sum to 240. The expected
number of attempts is exact:

16^32 / (number of 32-digit base-16 strings whose digits sum to 240) = 65.68

A hundred messages still miss that average by 20% or so (52 to 73 attempts for the five
trees timed), which moves the mean signing time by several percent when the tree is in
memory. Fit time against attempts and read the line at 65.68, as
`docs/knowledge/shrincs-l-grinding-time-method.md` does for the earlier SHRINCS design.

## Checking it

`scripts/check_shrincs_draft.py` runs the draft's own Python code beside the host build
and compares keys, whole trees, and signatures byte for byte. Signing is deterministic
here, so any difference is an error. The boards are then compared with the host
(`scripts/check_sbip.py`), because the draft's code is too slow to repeat for every board.
