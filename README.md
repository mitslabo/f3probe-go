# f3probe-go

A low-memory Go reimplementation of `f3probe` from
[F3 (Fight Flash Fraud)](https://github.com/AltraMayor/f3) by
Michel Machado / Digirati Internet LTDA. This is a derivative port
of the probe algorithm in F3 9.0 `libprobe.c`, the device model in
`libdevs.c`, and formatting/classification helpers in
`libutils.c`. Licensed under the GNU General Public License v3;
see `LICENSE`.

## Why

Upstream `f3probe` in conservative (non-destructive) mode
preallocates the worst-case saved-block backup in RAM. For the
62,474,158,080-byte KIOXIA TransMemory that motivated this port,
that is ~2.01 GiB; on nanopi-r5c (1.9 GiB RAM) the upstream run
peaked at ~1.72 GB RSS, swapped, and took 9m22s wall. Upstream
`--min-memory` only drops a ~15 MB bitmap and does not help.

`f3probe-go` caps memory at ~100 MB by design (see below), with a
preflight estimate and a `--max-memory-mb` budget (default 100)
that aborts before any writes if the estimate exceeds it.

## Design: 16-byte header patching, headers kept in RAM

Upstream fills each probed block with a salted pattern derived
from its offset, so conservative mode must back up whole blocks.
Here, for each probed block we:

1. read the original block,
2. save only its first **16 bytes** in RAM (first time only;
   cache-overwhelm rewrites are deduplicated),
3. patch those 16 bytes with a probe header and write the full
   block back, remaining bytes untouched.

Header format (16 bytes, little-endian):

- `uint64` block byte offset (no salt, so the salt is not leaked
  to a drive that knows its own offsets — upstream's reasoning),
- `uint64` salted check: `splitmix64(offset ^ salt)` with a
  per-run random salt. No fixed magic.

Validation mirrors upstream's classification:

- offset matches, check exact → **good**
- offset matches, check Hamming distance ≤ 7 bits → **changed**
- offset differs, check valid (exact or ≤ 7 bits) for the found
  offset → **overwritten**
- otherwise → **bad**

Rationale: fake-flash mapping (limbo / wraparound / chain) is
block-granular, so a 16-byte header detects it exactly where a
full-block pattern would. Full blocks are still transferred, so
cache-overwhelm behaviour is preserved. The rest of each block is
never modified, which also makes restore exact.

Restore reads each saved range back in fixed 1 MiB chunks, puts
the saved 16 bytes back into each block, and writes the full
blocks. After a completed probe, restore is limited to the usable
size (like upstream) so aliasing on fake drives cannot clobber low
blocks. Failures are collected per block and reported without
aborting the rest of the restore.

SIGINT/SIGTERM abort the probe and attempt restore from the
in-memory headers before exiting (exit 130; a second signal forces
immediate exit).

**Crash-safety tradeoff:** the backup lives only in RAM. A crash
or power loss mid-probe cannot restore the patched headers. This
is the same limitation as upstream conservative mode. (An earlier
backup-file design was explicitly rejected by the user in favour
of the ~100 MB in-memory cap.)

## Memory model

Unique written blocks are bounded by upstream 9.0
`probe_device_max_blocks()`: the cache-size probe is capped at
1 GiB (`2^30 >> (block_order-1)` blocks), plus 1 reference block,
plus `128·((n<<10)/10 + 64)` for bisect/find_a_bad_block where
`n = ceiling_log2(num_blocks)`.

For the 62,474,158,080-byte device at 512 B blocks:

- worst-case unique written blocks: **4,556,289**
- headers: 4,556,289 × 16 B = **69.5 MiB** (72 MiB after 4 MiB
  arena-chunk rounding)
- fixed IO buffers: 4 MiB allowance (actual buffers ~2 MiB)
- interval index: 1 MiB allowance (thousands of intervals at most)
- Go runtime allowance: 16 MiB
- **preflight total estimate: 93 MiB** (budget default 100 MiB)

The bound barely grows with device size: a 4 TiB device estimates
the same 93 MiB (bisect term is logarithmic; the 1 GiB cache cap
dominates). At 4 KiB blocks the header term drops to ~8 MiB.

Implementation details:

- Saved headers live in a chunked arena (4 MiB chunks allocated on
  demand), never one huge preallocation.
- The saved-block index is a sorted list of coalesced intervals
  (position range + arena offset), not a whole-device bitmap and
  not a per-block position slice. Observed: ~2,029 intervals for a
  good 62 GB device, ~3,510 for the limbo-geometry case.
- All transfers use fixed 1 MiB buffers, batched sequentially for
  both probe writes and restore.
- The CLI sets `debug.SetMemoryLimit` from `--max-memory-mb` and a
  low GC percent; the header arena is the only large live
  allocation.

Measured peak RSS (child process, `VmHWM` from
`/proc/self/status`, conservative probe + restore of a simulated
good 62,474,158,080-byte device, sparse backing): **71.1 MiB**
(72,756 KiB), with 4,196,310 headers saved/restored.

## Probe algorithm fidelity

Ported faithfully from upstream F3 9.0 `libprobe.c` (the version
installed on nanopi-r5c; see the real-device section for why not
current master):

- `find_cache_size` with `MIN/MAX_CACHE_SIZE_BYTE = 1 MiB/1 GiB`,
  basis write + `assess_reset_effect`, doubling write targets
  moving left from the end, never crossing the drive midpoint,
  64-sample `probabilistic_test` after each write;
- `find_wrap` (reference block + power-of-two offset probing);
- `bisect` with the write/reset timing statistics, and
  `find_a_bad_block` with `N_BLOCK_SAMPLES = 64`;
- geometry/results reporting: usable size, announced size,
  module/wrap, approximate cache size, physical block size, fake
  type (`good`/`bad`/`limbo`/`wraparound`/`chain`), exit code
  `0` for good, `100 + fake_type` otherwise.

Block-device access mirrors upstream `create_block_device`:
`O_RDWR|O_DIRECT`, size via `BLKGETSIZE64`, logical block size via
`BLKSSZGET`, partitions refused. Upstream fsyncs +
`posix_fadvise(DONTNEED)` after every write call; this port
batches syncs to phase boundaries (always before classification
read-back), which preserves detection semantics with far fewer
flushes. Added safety: mounted devices (including mounted
partitions and swap) are refused. Regular file images are also
accepted (upstream proper targets block devices).

Reset: `assess_reset_effect`/`high_level_reset` call the device
reset like upstream 9.0; with the default `--reset-type none`
that is a no-op, `--reset-type usb` issues a best-effort
`USBDEVFS_RESET`. Manual unplug/replug reset is not implemented.
The `need-reset` field is the value determined by
`assess_reset_effect`, as in f3probe 9.0.

## Differences from upstream

- 16-byte header instead of full-block pattern (above). Bit-level
  damage detection covers only the header, not every word of the
  block.
- Conservative backup is 16 B/block in a chunked arena instead of
  worst-case whole blocks preallocated; no `--min-memory` needed
  (flag accepted as a no-op for compatibility).
- Conservative probe writes are read-modify-write (to preserve
  the rest of the block). `--destructive` mode matches upstream
  semantics: full-block pattern written directly, write-only,
  no backup and no restore; reads are classification reads only.
- SIGINT/SIGTERM attempt restore; upstream has no handler.
- Mounted-device refusal; regular-file images accepted.
- Fake-device simulation (tests / `--debug-*`): cache is
  file-backed (sparse) instead of RAM, and unwritten non-strict
  cache slots read as zeros instead of uninitialized memory.
- Header encoding is explicitly little-endian (upstream pattern is
  endian-dependent). Fine on x86_64 and little-endian aarch64.

## Usage

```
f3probe-go [--destructive] [--time-ops] [--block-order N]
           [--max-memory-mb N] [--verbose] <device>
```

Conservative mode is the default. Example:

```
./f3probe-go --time-ops /dev/usb2
```

Debug fake device (mirrors upstream `--debug-*`; backing file is
created exclusively and unlinked unless `--debug-keep-file`):

```
./f3probe-go --debug-real-size=2147483648 --debug-fake-size=17179869184 \
             --debug-wrap=31 /tmp/fake.img
```

## Build

```
./build.sh        # bin/f3probe-go + bin/f3probe-go-linux-arm64 (static)
```

`build.sh` uses `$GO`, else `~/workspace/tools/go/bin/go`, else
`go` on `PATH`. Go ≥ 1.23 language level; no third-party
dependencies. On nanopi-r5c, build natively with the system Go
(see test results for the version used).

## Test results

All on the build VM (x86_64), Go 1.27.5, `gofmt` clean,
`go vet ./...` clean, `go test ./...` passing (~107 s):

- **Upstream fake-device cases (11/11 pass):** smallest good,
  good 1 GB/4 KiB blocks, bad, limbo real geometry, wraparound,
  chain, extreme limbo (1 MiB+512 real / 1 TiB announced), limbo
  with strict and non-strict 256 MB cache, devil drives I/II
  (0 real / 1 TiB announced, 1 GiB cache). Usable size, announced
  size, wrap, block order asserted equal to upstream expectations;
  reported cache ≥ case cache (upper bound), as upstream asserts.
- **Conservative restore byte-identical:** 256 MiB image (zeros,
  random, 0xFF runs), 263,140 headers restored, SHA-256 and full
  byte comparison identical afterwards. A recording wrapper
  verified none of the 527,452 block writes modified bytes beyond
  the 16-byte header.
- **Interrupted restore:** probe aborted mid-run, all saved
  headers restored, image byte-identical.
- **Header validation:** good/changed (≤7-bit)/overwritten/bad
  classification unit-tested.
- **Memory estimate:** 62,474,158,080 B device → 4,556,289 blocks,
  93 MiB total estimate; 4 TiB device → same 93 MiB.
- **Peak RSS:** 71.1 MiB on the simulated good 62 GB device
  (method above), within the ~100 MB target.

### Real-device test (nanopi-r5c, 2026-12-26)

Target: `/dev/usb2` → `sda`, KIOXIA TransMemory,
62,474,158,080 bytes, unmounted, verified before every run.
Built on nanopi-r5c with system Go 1.24.4 (apt `golang-go`
2:1.24~2, installed by the user via sudo). Sampled SHA-256
(first/middle/last 16 MiB) recorded before the runs and matched
after every completed restore below.

Stage timings:

- Upstream conservative (earlier): real thing, usable 58.18 GB =
  announced, module 64 GB, cache 0, need-reset=no, wall 9m22s,
  RSS ~1.72 GB.
- Go run 1 (O_DIRECT, fsync per write): peak RSS 71,468 KiB.
  Sampling random read-modify-write cost ~1.5 s/block; stopped by
  SIGINT, 4,195,191 headers restored, sampled hashes matched.
- Go run 2 (O_DIRECT, batched sync): peak RSS ~71 MB, sampling
  still ~1.5 s/block; stopped by SIGINT, 4,194,642 headers
  restored, sampled hashes matched.
- Partial backup for upstream destructive: LD_PRELOAD shim
  (`shim/f3shim.c`) saving the original full block before first
  write to each block; proven byte-identical on a file image
  first (1,013 blocks). Backup: 4,192,319 blocks,
  2,180,005,880 bytes on nanopi eMMC.
- Upstream `--destructive --time-ops` under shim: real thing,
  wall 935 s, probe 15'35", write 4,192,321 blocks. Restore from
  partial backup: 413 s, sampled hashes matched.
- Upstream `--destructive --time-ops` without shim (clean
  benchmark): real thing, **wall 272 s, probe 4'31"**, read
  4,816 blocks/242.3 ms, write 4,192,321 blocks/4'30".
  Restore from partial backup: 415 s, sampled hashes matched.
- Go run 3 (buffered IO + fsync/fadvise at phase boundaries):
  peak RSS 71,148 KiB, cache phase completed, then stalled in
  sampling: main thread in kernel `folio_wait_bit_common`
  (writeback wait), zero IO progress for >15 minutes, D state,
  unresponsive to SIGINT/SIGTERM/SIGKILL as of 18:25 JST. The
  buffered variant was reverted to O_DIRECT + batched sync.
  It eventually exited (exit 130, wall 3,189 s, peak RSS
  71,224 KiB) without restore; restore from the partial backup
  then took 409 s and sampled hashes matched.
- Go run 4 (O_DIRECT + batched sync, the current code): peak
  RSS 71,368 KiB, cache phase ~4 min, but sampling again
  ~1.67 s/block. A direct measurement showed 20 random
  O_DIRECT reads on the stick taking 14.7 s (~0.73 s/read) in
  its current state — the read-modify-write header design
  needs a random read per sampled block, which upstream
  destructive avoids. Stopped by SIGINT at 872 s wall;
  4,194,465 headers restored, sampled hashes matched.

- Go `--destructive` (2026-12-26 evening): destructive mode was
  first changed from header read-modify-write to upstream
  semantics (full-block pattern, write-only, no backup/restore;
  `TestDestructiveWriteOnly`: 3,127 blocks read vs 264,312
  written on a 256MiB image; gofmt/vet/full `go test ./...`
  pass on nanopi, Go 1.24.4). Real-device run 19:44:15 JST:
  cache phase wrote ~2.147 GB, then sampling random O_DIRECT
  single-block writes crawled at ~6 writes/10 s
  (~1.67 s/write). Stopped by SIGINT at 1,595 s wall, peak RSS
  4,412 KiB, ~4,194,628 blocks written, 1,673 read syscalls,
  no verdict. Partial-backup restore was started, then
  stopped after ~2 min per user instruction (restore not
  needed); device left unrestored.
- Upstream `--destructive --time-ops` rerun immediately after
  (20:13:20 JST, no shim): **wall 270 s, probe 4'30", read
  4,816 blocks/241.7 ms, write 4,192,321 blocks/4'28", peak
  RSS 2,872 KiB, real thing** — essentially the 272 s
  benchmark again. So the stick's state is not the cause: the
  Go version's O_DIRECT single-block random sampling writes
  (~1.67 s each) are absorbed by upstream's write path but not
  by ours. No restore afterwards, per user instruction.

Root cause found (2026-12-26 evening): the IO path was never
the difference. Upstream 9.0 and this port both use
`O_RDWR|O_DIRECT`, 512 B blocks, 1 MiB sequential chunks, and
upstream even fsyncs after every write call. The difference was
the algorithm version: this port originally followed current
master's `sampling_probe` (8..1024 samples, ~2,224 random
single-block writes on a good drive at ~1.67 s each ≈ 62 min),
while installed f3probe 9.0 uses `bisect` + 64-sample
`find_a_bad_block`, needing only 64 sampling writes + 1
wrap-reference write on a good drive (upstream write count
4,192,321 = 4,192,256 sequential cache-probe blocks + 65 random).
The probe algorithm was therefore re-ported from F3 9.0
`libprobe.c`, and review fixes applied (restore never writes a
chunk it could not read; mounted partitions/swap refused;
`probabilistic_test` reads sorted; sync time counted in
`--time-ops`). gofmt/vet clean, `go test ./...` pass on nanopi
(471.8 s, all 11 fake cases + byte-identical restore).

Retry results (2026-12-26, same device, no partial-backup
restore):

- Go `--destructive --time-ops`: **wall 272 s, probe 4'31",
  read 4,816 blocks/241.9 ms, write 4,192,321 blocks/4'27",
  peak RSS ~3.8 MB observed, real thing** — identical IO counts
  to upstream and the same wall time as the 272 s benchmark
  (upstream rerun: 270 s).
- Go conservative `--time-ops`: **wall 567 s, probe 4'45",
  read 4,197,137 blocks/17.60 s, write 4,192,321 blocks/4'27",
  peak RSS 71,116 KiB observed, real thing, 4,192,319 headers
  restored, sampled hashes matched before/after.** Wall time
  includes the header restore (~282 s); upstream conservative
  took 562 s wall at ~1.72 GB RSS.

Both speed (destructive-class) and memory (~71 MB conservative
vs 100 MiB cap) targets are now met on the real device.

## Known limitations

- Crash/power loss mid-probe cannot restore headers (RAM-only
  backup; same as upstream).
- Bit-level damage detection limited to the 16-byte header.
- `--reset-type usb` does not affect probing (upstream parity);
  manual reset not implemented; USB reset does not track device
  node renaming.
- `need-reset=unknown` when a cache is detected.
- Conservative read-modify-write makes its `--time-ops` numbers
  not directly comparable to upstream destructive, and probing
  does roughly twice the read traffic (conservative upstream also
  reads before writing). Destructive `--time-ops` is comparable.
- Devices smaller than ~2 MiB / with block order > 20 are refused
  by the algorithm's assumptions (upstream asserts similar).
