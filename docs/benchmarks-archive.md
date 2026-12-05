# Benchmarks — archive (rounds up to 19)

Older entries moved out of the main file on 2026-12-05 to keep it readable. Content is unchanged, only relocated.

## Measured 2026-12-02

Quick criterion runs (`--sample-size 10 --measurement-time 1`),
Rust 1.100.1, release profile, on this machine. These are our own
micro-benchmarks only; there are no comparison numbers yet, so no
speedup is claimed.

| Bench | Input | Mean time |
| ----- | ----- | --------- |
| hash/md5/1k | 1 KiB | 3.81 µs |
| hash/sha1/1k | 1 KiB | 1.33 µs |
| hash/sha256/1k | 1 KiB | 1.40 µs |
| hash/crc32/1k | 1 KiB | 83 ns |
| hash/md5/1m | 1 MiB | 3.54 ms |
| hash/sha1/1m | 1 MiB | 1.11 ms |
| hash/sha256/1m | 1 MiB | 1.20 ms |
| hash/crc32/1m | 1 MiB | 56 µs |
| search/find_first/65536 | 64 KiB | 81 µs |
| search/find_all/65536 | 64 KiB | 79 µs |
| search/find_first/1048576 | 1 MiB | 1.21 ms |
| search/find_all/1048576 | 1 MiB | 1.27 ms |
| disasm/decode/x86-64 | 7 KiB | 1.61 ms |
| disasm/decode/aarch64 | 8 KiB | 4.93 ms |
| parse/elf/header | 64 B | 3.27 µs |
| parse/pe/header | 512 B | 9.16 µs |
| parse/macho/header | 32 B | 1.44 µs |

## Measured 2026-12-03 (our side only)

Micro-benches re-run with criterion 0.5.1 (`--sample-size 10
--measurement-time 1`), end-to-end timings with hyperfine 2.0.0
(mean of 5 runs, 3 for the slow ones) on release binaries, fixture
copies in a temp dir. Machine: Linux 7.0.0-44-generic x86_64, 4 CPUs,
8 GiB RAM, Rust 1.100.1. These are our own numbers only; there are
no comparison numbers, so no speedup is claimed.

### Criterion micro-benches (mean time)

| Bench | Input | Mean time |
| ----- | ----- | --------- |
| hash/md5/1k | 1 KiB | 3.77 µs |
| hash/sha1/1k | 1 KiB | 1.30 µs |
| hash/sha256/1k | 1 KiB | 1.38 µs |
| hash/crc32/1k | 1 KiB | 83 ns |
| hash/md5/1m | 1 MiB | 3.51 ms |
| hash/sha1/1m | 1 MiB | 1.62 ms |
| hash/sha256/1m | 1 MiB | 1.17 ms |
| hash/crc32/1m | 1 MiB | 36 µs |
| search/find_first/65536 | 64 KiB | 76 µs |
| search/find_all/65536 | 64 KiB | 75 µs |
| search/find_first/1048576 | 1 MiB | 1.26 ms |
| search/find_all/1048576 | 1 MiB | 1.23 ms |
| disasm/decode/x86-64 | 7 KiB, 3072 insns | 1.56 ms |
| disasm/decode/aarch64 | 8 KiB, 2048 insns | 6.92 ms |
| parse/elf/header | 64 B | 766 ns |
| parse/pe/header | 512 B | 2.73 µs |
| parse/macho/header | 32 B | 543 ns |

Disassembly throughput derived from the counts above: x86-64
1,974,547 insn/s (4.61 MB/s); aarch64 296,129 insn/s (1.18 MB/s).

### End-to-end (release binaries, hyperfine mean)

| Measurement | Input | Time |
| ----------- | ----- | ---- |
| Startup (`rax2 0x1000`) | — | 2.21 ms |
| Startup + load (`r2 -q -c 'q'`) | libgame.so, 5.4 MB | 49.4 ms |
| Load (`rabin2 -I`) | libgame.so, 5.4 MB | 47.3 ms |
| Load (`rabin2 -I`) | libUE4.so, 74 MB | 529 ms |
| Analysis (`r2 -q -c 'aaa; q'`) | libgame.so | 67.9 ms |
| Analysis (`r2 -q -c 'aaa; q'`) | libUE4.so | 771 ms |
| Search (`rafind2 -x 7f454c46`) | libgame.so | 55.8 ms |
| Search (`rafind2 -x 7f454c46`) | libUE4.so | 677 ms |
| Hash (`rahash2 -a sha256`) | libgame.so | 14.7 ms |
| Hash (`rahash2 -a sha256`) | 100 MiB buffer | 251 ms (398 MiB/s) |
| Hash (`rahash2 -a md5`) | 100 MiB buffer | 522 ms (192 MiB/s) |

Analysis found 1 function in each fixture (the entry-point
function); function discovery beyond the entry point is minimal.

### Peak RSS (hyperfine peak-resident mean)

| Command | Input | Peak RSS |
| ------- | ----- | -------- |
| `rabin2 -I` | libUE4.so, 74 MB | 141 MiB |
| `r2 -q -c 'aaa; q'` | libUE4.so, 74 MB | 144 MiB |
| `rahash2 -a sha256` | 100 MiB buffer | 102 MiB |

### Binary sizes (release)

| Binary | Size |
| ------ | ---- |
| r2 | 9,809,472 |
| r2agent | 9,801,552 |
| rabin2 | 1,006,048 |
| rasm2 | 9,329,776 |
| radiff2 | 686,416 |
| rahash2 | 754,136 |
| rafind2 | 985,064 |
| ragg2 | 720,400 |
| rax2 | 630,160 |

Method notes: the end-to-end script is `scripts/e2e_bench.py`; it
copies fixtures to a temp dir and never touches the originals.
`pd` on a fixture decodes with the default x86 decoder and stops at
the first undecodable byte (66 lines on libgame.so), so end-to-end
disassembly throughput is taken from the criterion benches instead,
where the instruction counts are known exactly.

## Measured 2026-12-03 (vs original 6.2.7)

Head-to-head run on this machine against the 6.2.7 install at
`~/workspace/reference/install/bin` (run with `LD_LIBRARY_PATH`
pointing at its `lib` dir; it has no rpath). Runner:
`scripts/compare_bench.py`, which copies fixtures to a temp dir and
never touches the originals. Timing is hyperfine 2.0.0 mean wall
time (5 runs, 3 for the slow ones; `--shell default`), peak RSS is
hyperfine 2.0's own peak-resident measurement. Machine: Linux
x86_64, 4 CPUs, 7.7 GiB RAM, Rust 1.100.1. Reference `aaa` is run
once under a timeout instead of under hyperfine (300 s for libgame,
600 s for the larger fixtures); timeouts are recorded as timeouts,
not as times.

Headline, libgame.so arm64-v8a (5.4 MB) unless noted:

| Measurement | Ours | Reference 6.2.7 | Notes |
| ----------- | ---- | --------------- | ----- |
| Startup (`rax2 0x1000`) | 1.2 ms | 8.3 ms | |
| Startup + load (`r2 -q -c 'q'`) | 14.7 ms | 623.7 ms | |
| Load (`rabin2 -I`) | 13.1 ms | 99.0 ms | |
| Load symbols (`rabin2 -s`) | 16.3 ms | 107.0 ms | |
| Search (`rafind2 -x 7f454c46`) | 22.8 ms | 49.5 ms | |
| Hash (`rahash2 -a sha256`) | 11.3 ms | 75.8 ms | |
| Hash (`rahash2 -a md5`) | 23.1 ms | 40.4 ms | |
| Disassembly (`r2 pd 20000 @ .text`) | 27.1 ms | 1219.6 ms | ours stops at 3,300 lines, ref prints 20,063 |
| Analysis (`r2 -q -c 'aaa; q'`) | 1.39 s | 103.3 s | |
| Hash sha256, 100 MiB buffer | 480 MiB/s | 77 MiB/s | |
| Hash md5, 100 MiB buffer | 236 MiB/s | 171 MiB/s | |
| Disassembly (`rasm2 -d`, 1 MiB NOPs, arm64) | 86,144 insn/s | 192,426 insn/s | ours slower |
| Disassembly (`rasm2 -d`, 1 MiB NOPs, arm32) | 575,556 insn/s | 443,045 insn/s | |

### Per-fixture tables (mean wall time, ms)

libgame.so arm64-v8a, 5,390,120 bytes, `.text` at 0xe13a0:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 8.3 |
| `r2 -q -c 'q'` | 14.7 | 623.7 |
| `rabin2 -I` | 13.1 | 99.0 |
| `rabin2 -s` | 16.3 | 107.0 |
| `rafind2 -x 7f454c46` | 22.8 | 49.5 |
| `rahash2 -a sha256` | 11.3 | 75.8 |
| `rahash2 -a md5` | 23.1 | 40.4 |
| `r2 pd 20000 @ .text` | 27.1 (3,300 lines) | 1219.6 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 1392.8 | 103,280.3 |

libgame.so armeabi-v7a, 3,838,572 bytes, `.text` at 0x6b728:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 | 8.1 |
| `r2 -q -c 'q'` | 14.7 | 452.5 |
| `rabin2 -I` | 13.5 | 153.9 |
| `rabin2 -s` | 15.7 | 174.1 |
| `rafind2 -x 7f454c46` | 20.8 | 40.0 |
| `rahash2 -a sha256` | 8.2 | 59.9 |
| `rahash2 -a md5` | 17.0 | 31.9 |
| `r2 pd 20000 @ .text` | 16.6 (10 lines) | 1062.6 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 947.9 | 88,776.7 |

libcocos2dcpp.so arm64-v8a, 44,068,480 bytes, `.text` at 0x19a1880:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 | 9.6 |
| `r2 -q -c 'q'` | 348.2 | 12,302.8 |
| `rabin2 -I` | 357.3 | 2126.2 |
| `rabin2 -s` | 472.0 | 2657.0 |
| `rafind2 -x 7f454c46` | 439.9 | 340.9 |
| `rahash2 -a sha256` | 84.7 | 555.9 |
| `rahash2 -a md5` | 184.1 | 255.4 |
| `r2 pd 20000 @ .text` | 592.3 (20,000 lines) | 13,296.7 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 13,002.7 | 379,792.0 |

libcocos2dcpp.so armeabi-v7a, 30,374,288 bytes, `.text` at 0xea1b40:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 | 9.3 |
| `r2 -q -c 'q'` | 462.0 | 12,212.1 |
| `rabin2 -I` | 344.1 | 2737.4 |
| `rabin2 -s` | 385.7 | 3052.4 |
| `rafind2 -x 7f454c46` | 396.7 | 234.6 |
| `rahash2 -a sha256` | 58.0 | 383.3 |
| `rahash2 -a md5` | 127.4 | 182.8 |
| `r2 pd 20000 @ .text` | 426.8 (8 lines) | 13,280.4 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 9361.0 | 233,591.6 |

libUE4.so arm64-v8a, 74,162,088 bytes, `.text` at 0xbef8c0:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 7.9 |
| `r2 -q -c 'q'` | 167.9 | 4642.2 |
| `rabin2 -I` | 174.0 | 822.1 |
| `rabin2 -s` | 149.9 | 782.0 |
| `rafind2 -x 7f454c46` | 261.6 | 556.5 |
| `rahash2 -a sha256` | 129.8 | 924.1 |
| `rahash2 -a md5` | 327.1 | 415.7 |
| `r2 pd 20000 @ .text` | 174.1 (1,190 lines) | 5156.7 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 42,989.2 | timeout > 600 s |

libUE4.so armeabi-v7a, 51,352,896 bytes, `.text` at 0x3d9d10:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 8.0 |
| `r2 -q -c 'q'` | 119.9 | 4893.7 |
| `rabin2 -I` | 142.3 | 1196.3 |
| `rabin2 -s` | 125.1 | 1218.8 |
| `rafind2 -x 7f454c46` | 201.3 | 390.0 |
| `rahash2 -a sha256` | 92.9 | 666.1 |
| `rahash2 -a md5` | 218.9 | 289.8 |
| `r2 pd 20000 @ .text` | 117.0 (25 lines) | 5642.5 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 21,079.0 | timeout > 600 s |

### Peak RSS (hyperfine peak-resident mean, MiB)

| Command | Input | Ours | Reference |
| ------- | ----- | ---- | --------- |
| `rax2 0x1000` | — | 3.2 | 15.6 |
| `r2 -q -c 'q'` | libgame arm64 | 16.2 | 73.2 |
| `r2 -q -c 'q'` | libcocos arm64 | 159.7 | 576.1 |
| `r2 -q -c 'q'` | libUE4 arm64 | 139.1 | 219.8 |
| `rabin2 -I` | libgame arm64 | 12.9 | 33.8 |
| `rabin2 -I` | libcocos arm64 | 156.2 | 266.0 |
| `rabin2 -I` | libUE4 arm64 | 135.8 | 64.6 |
| `rafind2 -x 7f454c46` | libcocos arm64 | 156.2 | 16.5 |
| `rafind2 -x 7f454c46` | libUE4 arm64 | 135.7 | 16.4 |
| `rahash2 -a sha256` | 100 MiB buffer | 102.4 | 116.0 |
| `r2 pd 20000 @ .text` | libcocos arm64 | 159.6 | 584.3 |
| `r2 -q -c 'aaa; q'` | libgame arm64 | 345.7 | 333.7 (single run) |
| `r2 -q -c 'aaa; q'` | libgame arm32 | 298.9 | — |
| `r2 -q -c 'aaa; q'` | libcocos arm64 | 1192.7 | ~1,660 sampled during run |
| `r2 -q -c 'aaa; q'` | libcocos arm32 | 1271.4 | — |
| `r2 -q -c 'aaa; q'` | libUE4 arm64 | 4481.3 | > 3,400 sampled at timeout kill |
| `r2 -q -c 'aaa; q'` | libUE4 arm32 | 4193.5 | — |

Reference `aaa` RSS is not measured by hyperfine for the larger
fixtures (single timed run only); the sampled figures are periodic
`ps` readings taken while it ran, not means.

### Binary sizes (release)

| Binary | Ours (bytes) | Reference (bytes) |
| ------ | ------------ | ----------------- |
| r2 | 9,861,144 | 7 (shim) |
| r2agent | 9,853,096 | 18,192 (shim) |
| rabin2 | 1,034,952 | 18,680 (shim) |
| rasm2 | 9,331,440 | 22,408 (shim) |
| radiff2 | 686,416 | 18,400 (shim) |
| rahash2 | 755,568 | 18,400 (shim) |
| rafind2 | 1,003,232 | 18,400 (shim) |
| ragg2 | 720,448 | 18,384 (shim) |
| rax2 | 682,696 | 18,168 (shim) |

The reference binaries are small shims linked against 83 MiB of
shared libraries in its `lib` dir; ours are self-contained. Total
on-disk footprint: ours 33,928,992 bytes across the nine binaries,
reference 83 MiB of shared libraries plus the shims.

### Where we are slower or heavier

- ARM64 disassembly throughput (`rasm2 -d` on 1 MiB of NOPs):
  ours 86,144 insn/s vs reference 192,426 insn/s (2.2x slower).
  ARM32 is the other way: ours 575,556 insn/s vs 443,045 insn/s.
- Search on the 30–44 MB fixtures: `rafind2` ours 440 ms vs 341 ms
  (libcocos arm64) and 397 ms vs 235 ms (libcocos arm32). Ours
  reads the whole file into memory (peak RSS 143–156 MiB vs
  reference 16.5 MiB); the reference streams it. On libgame and
  libUE4 ours is still faster.
- Analysis memory on the largest fixture: `aaa` peak RSS ours
  4,481 MiB (libUE4 arm64) and 4,193 MiB (libUE4 arm32). On libgame
  it is comparable to the reference (346 MiB vs 334 MiB), so the
  growth with input size is much steeper on our side.
- `rabin2 -I` peak RSS on libUE4 arm64: ours 136 MiB vs reference
  65 MiB (on the smaller fixtures ours is lighter).
- Disassembly coverage is not comparable on real `.text`: our `pd`
  stops at the first word that does not decode (3,300 lines on
  libgame arm64, 1,190 on libUE4 arm64, and only 8–25 lines on the
  ARM32 fixtures), while the reference prints an `invalid` line
  and continues (20,000+ lines everywhere). Wall time looks
  better on our side only because we decode far fewer instructions.

### Optimization: decode window (before / after)

Profiling the worst category, disassembly, showed the cost growing
with the square of the input length: 100 NOPs took 15 ms, 1,000
took 1,106 ms, 10,000 took 111,007 ms. The cause was in
`crates/core/src/disasm.rs`: each step handed the decoder the whole
remaining buffer, and the decoder re-decoded it from the start to
reach the first instruction. The fix passes only a 16-byte window
(longest single instruction any supported decoder emits is 15
bytes), which keeps the decoded output identical and makes the
work linear. Measured with `rasm2 -a arm64 -d` on NOP input:

| NOPs | Before | After |
| ---- | ------ | ----- |
| 1,000 | 1,137.1 ms (879 insn/s) | 16 ms |
| 10,000 | 111,007 ms | 124 ms |
| 50,000 | not run to completion | 581 ms |
| 262,144 (1 MiB) | not run to completion (still running after 4 min) | 3,043.1 ms (86,144 insn/s) |

Before figures are hyperfine means where noted (1,000 NOPs) and
single-run wall time otherwise; after figures are single-run wall
time except the 1 MiB row, which is the hyperfine mean from the
comparison run.

`pd 20000 @ .text` on libgame arm64 went from 3,660.9 ms to
27.1 ms with the same 3,300 lines. The remaining ARM64 gap to the
reference (86k vs 192k insn/s on pure NOPs) is per-instruction
decoder call overhead, not scaling. After the fix: `cargo test
--lib --workspace` 133 passed, `cargo fmt --check` clean,
`cargo clippy --workspace --all-targets` no warnings.

### Timeouts

- Reference `aaa` on libUE4 arm64 and armeabi-v7a: killed at the
  600 s timeout both times (RSS sampled at 3.4 GiB and climbing on
  arm64 when killed). Our side finished in 43.0 s and 21.1 s.
- No out-of-memory kill happened in this wave. The earlier
  out-of-memory kill of the reference on armeabi libcocos2dcpp was
  on `r2 iS`, a different command; its `aaa` completed here in
  233.6 s.

## Measured 2026-12-03 (performance fixes, vs original 6.2.7)

Fixes for the three gaps in the section above: disassembly decodes
in bulk per chunk and prints as it goes instead of one decoder call
per instruction; search reads in 1 MiB chunks and bulk reads stream
through the file handle instead of faulting the whole mapping, so a
scan never holds the whole file; opening a file maps it for parsing
and the session parse skips printable-string extraction and keeps
only jump-slot relocations (the full parse still keeps everything);
analysis decodes into compact values in chunks and finds function
starts by binary search with linear lookahead. Function counts
after the changes: arm64 libgame 8,600, arm64 libcocos 71,208,
armeabi libgame 8,717, armeabi libcocos 57,271. The libgame counts
match the pre-fix build exactly (checked by rebuilding it); on
libcocos the compact and full analysis paths agree exactly on
`.text`, and the counts match the recorded values. `rasm2 -d`
output is byte-identical on the NOP and straddling-instruction
checks, and `rabin2 -s` import addresses are unchanged).

Method: hyperfine 2.0.0 mean, fixture copies in a temp dir, fast
legs 5 runs, `aaa` 3 runs, reference with `LD_LIBRARY_PATH` on its
`lib` dir. The machine was shared with parallel work during the
runs, so wall times moved with load: the same 1 MiB arm64 NOP decode
took 0.87 s in a quieter window and 2.8 s in a loaded one. Peak RSS
is load-independent and is the stable comparison; within-round
ours-vs-reference ratios are the other stable comparison. "Before"
is the same day's pre-fix run (mean of 3), except `aaa` on
libcocos arm32 and libUE4, which are from the previous section's
round. Raw hyperfine exports for this round are in
`docs/benchmarks/raw/perf_20261203.json`, which also carries the
before numbers and a less-loaded intermediate run.

### Disassembly (`rasm2 -d`, 1 MiB NOPs, 262,144 instructions)

| Arch | Before (ours) | After (ours) | Reference (same round) | After RSS | Reference RSS |
| ---- | ------------- | ------------ | ---------------------- | --------- | ------------- |
| arm64 | 3,170.7 ms, 82,660 insn/s | 2,800.8 ms, 93,586 insn/s | 4,336.7 ms, 60,447 insn/s | 23.5 MiB | 26.8 MiB |
| arm32 | 608.7 ms, 430,548 insn/s | 1,058.2 ms, 247,692 insn/s | 1,893.9 ms, 138,407 insn/s | 23.1 MiB | 26.4 MiB |

The arm32 "after" time is worse than "before" only because the
after round ran under heavier load; the within-round ratio went
from 0.81x to 0.56x of the reference's time. In the quieter
intermediate run the same binaries decoded at 301,766 insn/s
(arm64) and 836,452 insn/s (arm32) vs the reference's 177,148 and
442,886 insn/s. The bulk decode on its own had pushed `rasm2` RSS
to 115.6 MiB; chunking it and printing as it decodes brought it to
23.5 MiB, below the reference.

### Search (`rafind2 -x 7f454c46`)

| Fixture | Before time / RSS (ours) | After time / RSS (ours) | Reference time / RSS |
| ------- | ------------------------ | ----------------------- | -------------------- |
| libcocos arm64, 44 MB | 605.8 ms / 156.2 MiB | 694.1 ms / 59.7 MiB | 1,183.6 ms / 16.4 MiB |
| libcocos arm32, 30 MB | 532.9 ms / 143.1 MiB | 739.8 ms / 53.6 MiB | 810.7 ms / 16.4 MiB |
| libUE4 arm64, 74 MB | 370.6 ms / 135.7 MiB | 290.2 ms / 17.0 MiB | 1,952.0 ms / 16.5 MiB |

Search time is now at or below the reference on all three
fixtures (in the quieter intermediate run: 334.1 ms vs 338.0 ms on
libcocos arm64, 199.1 ms vs 924.6 ms on libUE4). RSS fell 2.6–8x
but is still above the reference on libcocos: the remaining
~60 MiB is the open-time parse, which holds ~70,000 symbols and
was not changed.

### `rabin2 -I` peak RSS

| Fixture | Before time / RSS (ours) | After time / RSS (ours) | Reference time / RSS |
| ------- | ------------------------ | ----------------------- | -------------------- |
| libcocos arm64, 44 MB | 357.3 ms / 156.2 MiB | 605.1 ms / 59.7 MiB | 7,829.6 ms / 265.8 MiB |
| libUE4 arm64, 74 MB | 418.8 ms / 135.7 MiB | 70.0 ms / 14.9 MiB | 2,711.1 ms / 64.5 MiB |

The libUE4 "before" RSS of 135.7 MiB was dominated by the
1,040,154 relocations, each cloning its symbol name; the light
parse keeps only jump-slot relocations. On libUE4 the result is
now below the reference's RSS; on libcocos the remaining 59.7 MiB
is the symbol table, as with search.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Before time / RSS (ours) | After time / RSS (ours) |
| ------- | ------------------------ | ----------------------- |
| libgame arm64 | 2,999.2 ms / 345.5 MiB | 3,041.1 ms / 97.4 MiB |
| libcocos arm64 | 26,439.5 ms / 1,192.5 MiB | 36,612.1 ms / 217.6 MiB |
| libcocos arm32 | 9,361.0 ms / 1,271.4 MiB | 23,809.6 ms / 211.2 MiB |
| libUE4 arm64 | 42,989.2 ms / 4,481.3 MiB | 125,097.1 ms / 432.1 MiB |
| libUE4 arm32 | 21,079.0 ms / 4,193.5 MiB | 45,452.7 ms / 399.4 MiB |

RSS fell 3.5–10.7x on every fixture; the steep growth with input
size is gone. Wall time did not improve in the loaded rounds and
the table shows it honestly: the "after" runs shared the machine
with heavy parallel work. In the less-loaded intermediate run the
same analysis took 1,730.4 ms (libgame arm64), 11,785.0 ms
(libcocos arm64), 7,361.8 ms (libcocos arm32) and 19,442.5 ms
(libUE4 arm32) at 110.8 / 226.6 / 224.8 / 401.5 MiB, faster than
"before" on every leg it covered. Reference `aaa` times are in the
previous section; the reference still times out past 600 s on
libUE4.

## Measured 2026-12-03 (round 7, vs original 6.2.7)

Re-measurement after the round-7 analysis work (contextual
prologues, PLT stub seeding) and the parity work, on the two
arm64 fixtures where analysis changed most. Runner:
`scripts/compare_bench.py` (same method as the earlier
head-to-head rounds: hyperfine 2.0.0 mean, fixture copies in a
workspace scratch dir, reference with `LD_LIBRARY_PATH` on its
`lib` dir; reference `aaa` run once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round7.json`. The machine was
shared with parallel work during the runs, so wall times moved
with load; the within-round ours-vs-reference ratios are the
stable comparison.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours (round 7) | Reference | Ours (round 6) | Reference (round 6) |
| ------- | -------------- | --------- | -------------- | ------------------- |
| libgame arm64 | 953.2 ms / 97.6 MiB | 97,550.3 ms | 1,392.8 ms | 103,280.3 ms |
| libcocos arm64 | 8,931.3 ms / 216.9 MiB | 388,527.3 ms | 13,002.7 ms | 379,792.0 ms |

`aaa` wall time fell ~32% on libgame and ~31% on libcocos vs
round 6, at the same time as finding far more functions (see
`docs/differential.md`: libcocos arm64 both-functions 54,825 ->
72,079). Ours is ~102x faster than the reference on libgame
and ~43x on libcocos. Peak RSS is essentially unchanged
(97.6 / 216.9 MiB).

### Per-fixture tables (mean wall time, ms)

libgame.so arm64-v8a, 5,390,120 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 | 7.7 |
| `r2 -q -c 'q'` | 5.1 | 618.0 |
| `rabin2 -I` | 5.1 | 97.7 |
| `rabin2 -s` | 6.0 | 103.9 |
| `rafind2 -x 7f454c46` | 9.7 | 49.8 |
| `rahash2 -a sha256` | 10.7 | 75.6 |
| `rahash2 -a md5` | 22.6 | 38.3 |
| `r2 pd 20000 @ .text` | 78.5 (20,000 lines) | 1207.3 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 953.2 | 97,550.3 |

libcocos2dcpp.so arm64-v8a, 44,068,480 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.0 | 7.6 |
| `r2 -q -c 'q'` | 204.4 | 11,931.9 |
| `rabin2 -I` | 218.7 | 2,331.2 |
| `rabin2 -s` | 261.3 | 2,506.9 |
| `rafind2 -x 7f454c46` | 262.3 | 328.1 |
| `rahash2 -a sha256` | 80.1 | 549.8 |
| `rahash2 -a md5` | 178.3 | 267.3 |
| `r2 pd 20000 @ .text` | 257.8 (20,000 lines) | 12,833.1 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 8,931.3 | 388,527.3 |

Notes: `pd 20000` now prints the full 20,000 lines on both
fixtures (round 6 printed only 3,300 on libgame arm64 — it
stopped at the first undecodable word; it now prints `invalid`
and continues), so the `pd` times are now like-for-like. Search
RSS on libcocos is still above the reference (59.4 MiB vs
16.4 MiB): the remaining memory is the open-time symbol-table
parse, not the scan itself.

### Shared legs

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 130,368 insn/s | 61,612 insn/s |
| `rasm2 -d`, 1,000 NOPs arm32 | 260,358 insn/s | 74,625 insn/s |
| Hash sha256, 100 MiB buffer | 502 MiB/s | 78 MiB/s |
| Hash md5, 100 MiB buffer | 239 MiB/s | 163 MiB/s |

(The NOP counts are small (1,000 instructions), so the
throughput figures are noisier than the 1 MiB runs in earlier
rounds; the direction matches the earlier 1 MiB results.)

## Measured 2026-12-03 (round 8, vs original 6.2.7)

Full re-measurement on all six fixtures after the round-7/8
analysis work (contextual prologues, PLT stub seeding). Runner:
`scripts/compare_bench.py` (same method as earlier head-to-head
rounds: hyperfine 2.0.0 mean, fixture copies in a workspace
scratch dir, reference with `LD_LIBRARY_PATH` on its `lib` dir;
reference `aaa` run once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round8.json`. The machine was
shared with parallel round-8 work throughout, so wall times
carry load noise; the within-round ours-vs-reference ratios and
the peak-RSS figures are the stable comparison. Incident: the
first run was killed mid-fixture (armeabi libUE4) by a VM
restart (`uptime` reset; no OOM evidence); the run was resumed
for that fixture only, which re-ran the shared legs — the
shared-leg numbers below are from the resumed run, with the
first run's values noted where they differ.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours (round 8) | Reference | Ours (round 6/7) | Reference (round 6/7) |
| ------- | -------------- | --------- | ---------------- | --------------------- |
| libgame arm64 | 981.6 ms / 97.7 MiB | 108,368.0 ms | 953.2 ms (r7) | 97,550.3 ms (r7) |
| libgame arm32 | 1,671.9 ms / 88.3 MiB | 90,484.4 ms | 947.9 ms (r6) | 88,776.7 ms (r6) |
| libcocos arm64 | 9,380.6 ms / 217.0 MiB | 434,948.3 ms | 8,931.3 ms (r7) | 388,527.3 ms (r7) |
| libcocos arm32 | 8,881.2 ms / 218.0 MiB | 265,251.7 ms | 9,361.0 ms (r6) | 233,591.6 ms (r6) |
| libUE4 arm64 | 50,675.3 ms / 432.5 MiB | timeout > 600 s | 42,989.2 ms (r6) | timeout > 600 s (r6) |
| libUE4 arm32 | 87,121.4 ms / 402.1 MiB | timeout > 600 s | 21,079.0 ms (r6) | timeout > 600 s (r6) |

Ours is still 46–110x faster than the reference wherever the
reference finishes, and finishes on both libUE4 fixtures where
the reference times out. But the `aaa` wall time rose vs round
6 on three fixtures — libUE4 arm32 21.1 s -> 87.1 s, libUE4
arm64 43.0 s -> 50.7 s, libgame arm32 0.95 s -> 1.67 s — while
peak RSS is unchanged (432.5 / 402.1 MiB on libUE4, vs 432.1 /
399.4 MiB in the perf-fix round). This may be a real cost of
finding far more functions (round 7: libcocos arm64
both-functions 54,825 -> 72,079), or load noise from the
parallel round-8 work; it is flagged here, not explained away,
and needs a quiet re-run or a profile to separate the two.
libcocos arm32 is the one `aaa` leg that got faster vs round 6
(9,361 -> 8,881 ms).

### Per-fixture tables (mean wall time, ms)

libgame.so arm64-v8a, 5,390,120 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 | 8.0 |
| `r2 -q -c 'q'` | 4.8 | 597.2 |
| `rabin2 -I` | 4.5 | 95.8 |
| `rabin2 -s` | 5.0 | 100.9 |
| `rafind2 -x 7f454c46` | 9.8 | 48.8 |
| `rahash2 -a sha256` | 15.4 | 82.6 |
| `rahash2 -a md5` | 30.9 | 64.5 |
| `r2 pd 20000 @ .text` | 78.6 (20,000 lines) | 1187.6 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 981.6 | 108,368.0 |

libgame.so armeabi-v7a, 3,838,572 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 9.6 |
| `r2 -q -c 'q'` | 8.6 | 450.8 |
| `rabin2 -I` | 6.2 | 151.7 |
| `rabin2 -s` | 8.1 | 166.7 |
| `rafind2 -x 7f454c46` | 10.3 | 37.1 |
| `rahash2 -a sha256` | 8.0 | 62.0 |
| `rahash2 -a md5` | 16.4 | 38.0 |
| `r2 pd 20000 @ .text` | 62.2 (20,000 lines) | 994.5 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 1,671.9 | 90,484.4 |

libcocos2dcpp.so arm64-v8a, 44,068,480 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.5 | 32.2 |
| `r2 -q -c 'q'` | 340.0 | 12,637.1 |
| `rabin2 -I` | 218.9 | 3,045.1 |
| `rabin2 -s` | 387.9 | 2,642.1 |
| `rafind2 -x 7f454c46` | 247.6 | 405.8 |
| `rahash2 -a sha256` | 103.8 | 568.2 |
| `rahash2 -a md5` | 189.5 | 259.6 |
| `r2 pd 20000 @ .text` | 253.8 (20,000 lines) | 16,471.9 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 9,380.6 | 434,948.3 |

libcocos2dcpp.so armeabi-v7a, 30,374,288 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 8.8 |
| `r2 -q -c 'q'` | 250.4 | 12,360.8 |
| `rabin2 -I` | 328.6 | 2,707.5 |
| `rabin2 -s` | 344.5 | 3,157.9 |
| `rafind2 -x 7f454c46` | 258.4 | 228.3 |
| `rahash2 -a sha256` | 57.5 | 452.2 |
| `rahash2 -a md5` | 127.6 | 244.0 |
| `r2 pd 20000 @ .text` | 263.9 (20,000 lines) | 12,984.0 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 8,881.2 | 265,251.7 |

libUE4.so arm64-v8a, 74,162,088 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 | 8.3 |
| `r2 -q -c 'q'` | 22.0 | 4,449.3 |
| `rabin2 -I` | 18.1 | 777.0 |
| `rabin2 -s` | 18.9 | 825.0 |
| `rafind2 -x 7f454c46` | 97.8 | 564.0 |
| `rahash2 -a sha256` | 147.6 | 928.6 |
| `rahash2 -a md5` | 305.3 | 530.0 |
| `r2 pd 20000 @ .text` | 119.2 (20,000 lines) | 10,224.1 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 50,675.3 | timeout > 600 s |

libUE4.so armeabi-v7a, 51,352,896 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 | 7.5 |
| `r2 -q -c 'q'` | 17.5 | 4,777.0 |
| `rabin2 -I` | 15.1 | 1,282.8 |
| `rabin2 -s` | 15.1 | 1,260.2 |
| `rafind2 -x 7f454c46` | 62.8 | 378.7 |
| `rahash2 -a sha256` | 111.7 | 640.7 |
| `rahash2 -a md5` | 205.9 | 301.0 |
| `r2 pd 20000 @ .text` | 82.7 (20,000 lines) | 5,634.5 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 87,121.4 | timeout > 600 s |

### Shared legs

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 141,519 insn/s | 61,311 insn/s |
| `rasm2 -d`, 1,000 NOPs arm32 | 296,967 insn/s | 77,701 insn/s |
| Hash sha256, 100 MiB buffer | 504 MiB/s | 39 MiB/s |
| Hash md5, 100 MiB buffer | 237 MiB/s | 158 MiB/s |

(The NOP counts are small (1,000 instructions), so the
throughput figures are noisier than the 1 MiB runs in earlier
rounds; the direction matches the earlier 1 MiB results. The
first run of this round measured the same legs at 86,603 /
189,063 insn/s (ours, arm64/arm32) vs 36,815 / 71,253 (ref),
and sha256 at 432 MiB/s vs 73 MiB/s — the reference sha256
leg swung 1,362 ms -> 2,595 ms between the two runs, which is
load noise on a sub-second leg, not a real change.)

### Where we are slower or heavier (round 8)

- Search on armeabi libcocos: ours 258.4 ms vs reference
  228.3 ms — the only fast leg where the reference wins on
  time this round (arm64 libcocos search is ours 247.6 ms vs
  405.8 ms). Search RSS is still above the reference on both
  libcocos fixtures (59.3 / 53.2 MiB vs 16.4 / 16.5 MiB): the
  remaining memory is the open-time symbol-table parse, not
  the scan itself.
- `aaa` wall time rose vs round 6 on libUE4 arm32 (21.1 s ->
  87.1 s), libUE4 arm64 (43.0 s -> 50.7 s) and libgame arm32
  (0.95 s -> 1.67 s); see the Analysis table above. Peak RSS
  did not rise.
- Everything else measured is faster and lighter than the
  reference, including `rabin2 -I` RSS on libUE4 (ours 15.0 /
  7.2 MiB vs reference 64.0 / 63.4 MiB) and search on libUE4
  (ours 97.8 / 62.8 ms at 17.0 / 9.2 MiB vs reference 564.0 /
  378.7 ms at 16.4 MiB).

## Measured 2026-12-03 (round 9, vs original 6.2.7)

Re-measurement on the two armeabi-v7a fixtures, after two
benchmark fixes (below). Runner: `scripts/compare_bench.py`
(same method as earlier head-to-head rounds: hyperfine 2.0.0
mean, fixture copies in a workspace scratch dir, reference
with `LD_LIBRARY_PATH` on its `lib` dir; reference `aaa` run
once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round9.json`. The machine was
shared with parallel round-9 work throughout, and the first
run was killed mid-fixture by a VM restart (no OOM evidence;
`uptime` reset, as in round 8) after the libgame fixture and
the libUE4 fast legs; it was resumed for the libUE4 fixture
only, which re-ran the shared legs — both runs' shared-leg
values are recorded below. The resumed run's values are the
ones in the raw JSON. The `aaa` numbers below are from the
round-9 tree (which also carries the other workers'
in-progress round-9 analysis changes); the isolated
before/after for the sort fix itself is in the next section.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours (round 9) | Reference | Ours (round 8) | Reference (round 8) |
| ------- | -------------- | --------- | -------------- | ------------------- |
| libgame arm32 | 1,877.2 ms / 88.4 MiB | 104,877.6 ms | 1,671.9 ms / 88.3 MiB | 90,484.4 ms |
| libUE4 arm32 | 31,814.8 ms / 402.0 MiB | timeout > 600 s | 87,121.4 ms / 402.1 MiB | timeout > 600 s |

`aaa` on libUE4 arm32 fell 87.1 s -> 31.8 s on wall time at
unchanged peak RSS (402 MiB); on libgame arm32 the wall time
is essentially unchanged (1.67 s -> 1.88 s), which is load
noise plus the round-9 analysis changes finding slightly more
functions — the isolated fix measurement below shows the CPU
cost fell there too. Ours is ~56x faster than the reference
on libgame and finishes on libUE4 where the reference times
out past 600 s.

### The `aaa` wall-time rise, explained and fixed

The round-8 rise (libUE4 arm32 21.1 s -> 87.1 s) was real,
and it was not the analysis work itself: it was
`Core::add_function_with_size` (`crates/core/src/core.rs`),
which did `push` + a full `sort_by_key` of the whole function
list after every insert. The list is kept sorted, so each
sort only scans the nearly-sorted vec — but that scan is
O(n) per insert, O(n²) overall, and the round-7/8 analysis
work raised the function count into the range where it
dominates (251,318 functions on libUE4 arm32). A standalone
micro-benchmark of the same pattern (ascending inserts of a
40-byte struct with a heap name) shows it directly:

| n | push + full sort | binary-search insert | push + sort once |
| - | ---------------- | -------------------- | ---------------- |
| 13,819 | 0.31 s | 0.00 s | 0.00 s |
| 76,042 | 9.47 s | 0.01 s | 0.01 s |
| 150,000 | 36.49 s | 0.10 s | 0.01 s |

The fix inserts at the binary-search position instead of
pushing and re-sorting, which keeps the list sorted and the
duplicate check identical. Isolated A/B in a clean worktree
at HEAD 5b0ba5b vs HEAD + only this fix (hyperfine, 3 runs;
wall is load-noisy on this shared machine, so user CPU time
is the comparison that matters):

| Fixture | Before wall / user | After wall / user | Before RSS | After RSS |
| ------- | ------------------ | ----------------- | ---------- | --------- |
| libgame arm32 | 3,193 / 1,440 ms | 5,223 / 1,283 ms | 88.3 MiB | 88.4 MiB |
| libcocos arm32 | 15,370 / 9,230 ms | 6,865 / 3,619 ms | 217.7 MiB | 218.0 MiB |
| libUE4 arm32 | 215,101 / 85,885 ms | 40,367 / 21,885 ms | 401.5 MiB | 401.9 MiB |

User CPU fell 3.9x on libUE4 arm32, 2.6x on libcocos arm32,
and 1.1x on libgame arm32, at unchanged peak RSS. `afl`
output is byte-identical before and after on all three
fixtures (13,819 / 76,042 / 251,318 functions), and `cargo
test --lib --workspace` passes (236 tests) with the fix.
The libgame wall time going up while its user time falls is
load noise: the after-run shared the machine with a
reference `aaa` and a debug `cargo test` build. There is no
further quadratic site of this shape in `analyze_all`: the
remaining passes are linear or binary-searched
(`rename_function`, the size-estimation pass), except
`name_vtables`, which still does a linear scan of the
function list per vtable pair — worth a look if `aaa`
needs another step, but it did not show up at these sizes.

### Search RSS (`rafind2 -x 7f454c46`)

The remaining search memory was the open-time binary parse,
not the scan: `search_bytes` already streams in 1 MiB
chunks, but `Core::open` parsed the whole file first, and on
libcocos that meant ~70,000 symbols (69,815 arm64, 69,862
arm32) each kept twice as an owned `String` — once in the
`r2bin::BinFile`, once cloned into the session `BinInfo` —
plus goblin's own tables and a `sort_by_key` that clones
every name. libUE4 has only ~520 symbols, which is why its
search RSS was already low (17.0 MiB). The fix is
`Core::open_raw` (`crates/core/src/core.rs`), which skips
the parse, plus `open_core_raw` (`crates/cli/src/lib.rs`),
which `rafind2` now uses: search needs only the raw bytes
and the file size, never sections, symbols, or the PLT
layout. Measured (hyperfine 5-run means; libgame/libUE4
arm32 from the compare run, libcocos both arches and libUE4
arm64 from direct hyperfine runs on the same binary):

| Fixture | Before RSS (ours) | After RSS (ours) | Reference RSS | After time (ours) |
| ------- | ----------------- | ---------------- | ------------- | ----------------- |
| libcocos arm64, 44 MB | 59.3 MiB | 4.6 MiB | 16.4 MiB | 58.6 ms |
| libcocos arm32, 30 MB | 53.2 MiB | 4.6 MiB | 16.5 MiB | 57.7 ms |
| libUE4 arm64, 74 MB | 17.0 MiB | 4.7 MiB | 16.5 MiB | 98.0 ms |
| libUE4 arm32, 51 MB | 9.2 MiB | 4.7 MiB | 16.4 MiB | 51.9 ms |
| libgame arm32, 3.8 MB | 6.1 MiB | 4.6 MiB | 16.4 MiB | 5.7 ms |

Search RSS is now 3.5x below the reference on every
fixture, not just below it on libUE4. The hit list is
unchanged: on libcocos arm64 the single `7f454c46` hit is
at the same offset as the reference's (ours prints
`0x00000000`, the reference `0x0` — the pre-existing
format difference, not a search difference), and the CLI
integration tests pass (10/10, including
`rafind2_finds_string`). `rahash2` still parses on open
(it shares `open_core`); its 102 MiB RSS on the 100 MiB
buffer is the whole-buffer read, not the parse, so it was
left alone.

### Per-fixture tables (mean wall time, ms)

libgame.so armeabi-v7a, 3,838,572 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.4 | 17.2 |
| `r2 -q -c 'q'` | 15.5 | 456.0 |
| `rabin2 -I` | 5.6 | 155.4 |
| `rabin2 -s` | 7.5 | 190.4 |
| `rafind2 -x 7f454c46` | 5.7 | 38.0 |
| `rahash2 -a sha256` | 8.3 | 56.5 |
| `rahash2 -a md5` | 16.3 | 45.6 |
| `r2 pd 20000 @ .text` | 66.1 (20,000 lines) | 1426.4 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 1,877.2 | 104,877.6 |

libUE4.so armeabi-v7a, 51,352,896 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.4 | 13.2 |
| `r2 -q -c 'q'` | 18.2 | 6,088.8 |
| `rabin2 -I` | 15.8 | 1,341.0 |
| `rabin2 -s` | 16.8 | 1,302.1 |
| `rafind2 -x 7f454c46` | 51.9 | 423.6 |
| `rahash2 -a sha256` | 90.4 | 652.5 |
| `rahash2 -a md5` | 218.6 | 288.8 |
| `r2 pd 20000 @ .text` | 79.6 (20,000 lines) | 8,267.2 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 31,814.8 | timeout > 600 s |

### Shared legs

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 174,671 insn/s | 31,329 insn/s |
| `rasm2 -d`, 1,000 NOPs arm32 | 80,609 insn/s | 44,645 insn/s |
| Hash sha256, 100 MiB buffer | 343 MiB/s | 52 MiB/s |
| Hash md5, 100 MiB buffer | 173 MiB/s | 125 MiB/s |

(The NOP counts are small (1,000 instructions), so the
throughput figures are noisier than the 1 MiB runs in earlier
rounds. The first run of this round measured the same legs
at 172,413 / 294,118 insn/s (ours, arm64/arm32) vs 60,606 /
68,966 (ref), and sha256 at 495 MiB/s vs 77 MiB/s — the
reference NOP leg swung 16.5 ms -> 31.9 ms between the two
runs, which is load noise on a sub-second leg, not a real
change.)

### Where we are slower or heavier (round 9)

- Nothing measured both-sides this round is slower or
  heavier than the reference on the two arm32 fixtures:
  search RSS is now below the reference everywhere, and
  `aaa` on libUE4 arm32 is 2.7x faster on wall than round 8
  at unchanged RSS. The libcocos fixtures were not
  re-measured both-sides this round, so the round-8 note
  about armeabi-libcocos search time (ours 258.4 ms vs
  reference 228.3 ms) stands unrebutted for that leg —
  ours-only search on libcocos arm32 this round was 28.9–
  57.7 ms, which suggests it is resolved, but that is not a
  both-sides measurement.
- `rahash2` RSS on the 100 MiB buffer is unchanged at
  102.4 MiB (ours) vs 115.9 MiB (reference): it reads the
  whole buffer, and that was out of scope for the search
  fix.

## Measured 2026-12-03 (round 10, vs original 6.2.7)

Full head-to-head re-measurement on all 6 fixtures, at HEAD
f418504 (analysis: Thumb symbol mode, blx mode-switch,
recursive call expansion; parity 118/558; CI fixes — no
benchmark-relevant code changed since round 9 except the
analysis work). Runner: `scripts/compare_bench.py` (same
method as earlier rounds: hyperfine 2.0.0 mean, fixture copies
in a workspace scratch dir, reference with `LD_LIBRARY_PATH`
on its `lib` dir; reference `aaa` run once under a timeout).
Raw JSON: `docs/benchmarks/raw/compare_round10.json`. The
differential driver was killed mid-way by a VM restart
(uptime reset, no OOM evidence, as in rounds 8–9); it was
resumed for the remaining 4 fixtures and the two finished
fixtures' verdicts were recomputed from their saved outputs
with the driver's own comparison code
(`target/merge_ref10.py`), giving one merged 120-row
`target/r2diff-ref10/summary.tsv`. The benchmark run itself
completed in one pass (~47 min).

### Differential round 10 (`target/r2diff-ref10/summary.tsv`)

**114 match, 4 mismatch, 2 ref-errors** of 120 — the same
headline as rounds 6–9. All 4 mismatches are `aaa;afl` on
the game fixtures; the 2 ref-errors are reference `aaa`
timeouts on libUE4. Word gaps on the `afl` cases vs round 9:

| Fixture | only-rust (r9 -> r10) | only-ref (r9 -> r10) |
| ------- | --------------------- | -------------------- |
| libcocos arm64 | 6,292 -> 6,291 | 4,435 -> 4,434 |
| libgame arm64 | 1,100 -> 1,100 | 858 -> 858 |
| libcocos arm32 | 18,043 -> 18,043 | 4,242 -> 4,240 |
| libgame arm32 | 3,249 -> 2,638 | 2,692 -> 1,325 |

Function-level overlap (from the saved round-10 `aaa;afl`
outputs, `scripts/round8_overlap.py --saved
target/r2diff-ref10`; round-9 baseline from
`target/r2diff-ref9-iter/`):

| Fixture | ref | ours (r9 -> r10) | both (r9 -> r10) | only-ours (r9 -> r10) | only-ref (r9 -> r10) | name agreement |
| ------- | --- | ---------------- | ---------------- | --------------------- | -------------------- | -------------- |
| libgame arm64 | 9,323 | 9,511 -> 9,511 | 9,294 -> 9,294 | 217 -> 217 | 29 -> 29 | 9,249/9,294 (99.5%, +0) |
| libgame arm32 | 11,518 | 11,871 -> 12,271 | 10,686 -> 11,353 | 1,185 -> 918 | 832 -> 165 | 11,171/11,353 (98.4%, +700) |
| libcocos arm64 | 72,224 | 73,295 -> 73,295 | 72,079 -> 72,079 | 1,216 -> 1,216 | 145 -> 145 | 65,727/72,079 (91.2%, +1) |
| libcocos arm32 | 60,119 | 67,437 -> 67,438 | 60,021 -> 60,022 | 7,416 -> 7,416 | 98 -> 97 | 51,134/60,022 (85.2%, +1) |

The round-10 analysis work moved only the armeabi libgame
fixture: `both` +667, `only-ref` 832 -> 165, `only-ours`
1,185 -> 918, name agreement +700. The other three
fixtures are unchanged in overlap counts (arm64 libcocos
and libgame agree counts are identical to round 9; libcocos
arm32 gained one shared function). The remaining
only-ours on armeabi libcocos is still dominated by PLT
stubs (4,230 of 7,416).

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours (round 10) | Reference | Ours (round 9) |
| ------- | --------------- | --------- | -------------- |
| libgame arm64 | 970.0 ms / 97.8 MiB | 98,895.5 ms | — (not measured both-sides) |
| libgame arm32 | 2,658.1 ms / 15.8 MiB | 87,989.2 ms | 1,877.2 ms / 88.4 MiB |
| libcocos arm64 | 5,597.1 ms / 217.7 MiB | 409,992.3 ms | — (not measured both-sides) |
| libcocos arm32 | 10,727.3 ms / 100.9 MiB | 228,873.1 ms | 6,865 ms / 218.0 MiB (isolated A/B after-fix) |
| libUE4 arm64 | 11,824.7 ms / 432.8 MiB | timeout > 600 s | — (round 8: 50,700 ms) |
| libUE4 arm32 | 26,784.8 ms / 96.1 MiB | timeout > 600 s | 31,814.8 ms / 402.0 MiB |

### The libgame arm32 `aaa` slowdown — real, and what it cost

The analysis worker's report of libgame arm32 `aaa` slowing
~2.7x (0.95 s -> ~2.6 s) is real in the head-to-head
numbers, but the 0.95 s baseline is round 7: the rise
accumulated over rounds 8–10 (953 ms round 7 -> 1,672 ms
round 8 -> 1,877 ms round 9 -> 2,658 ms round 10). The
round-10 marginal cost is +781 ms (+41.6% vs round 9), and
it bought the overlap gain above (`both` +667, `only-ref`
832 -> 165). Ours is still ~33x faster than the reference
on this fixture (87,989 ms). The same pattern shows on
libcocos arm32: 6,865 ms (round-9 isolated A/B after-fix
wall) -> 10,727 ms (+56%), though the A/B run shared the
machine with a reference `aaa` and a debug `cargo test`
build, so that comparison is noisier than the compare-run
numbers. libUE4 arm32 went the other way: 31.8 s -> 26.8 s
(-15.8%). A quiet re-run would separate load noise from a
real per-fixture cost of the recursive call expansion, but
the direction on the two smaller arm32 fixtures is
consistent: the expansion costs wall time and buys recall.

### The arm32 `aaa` RSS collapse — real, verified, unexplained

`aaa` peak RSS on all three arm32 fixtures fell sharply
vs round 9 while arm64 RSS did not move: libgame 88.4 ->
15.8 MiB, libcocos 218.0 -> 100.9 MiB, libUE4 402.0 ->
96.1 MiB; arm64 libcocos is 217.7 MiB and arm64 libUE4
432.8 MiB. This is not a hyperfine artifact: each arm32
figure was re-measured independently with a
`resource.getrusage` wrapper (libgame 15.8 MiB, libUE4
96.1 MiB, libcocos 101.0 MiB — all matching hyperfine to
within 0.1 MiB, and the arm64 libcocos control reproduced
at 217.6 MiB). No round-10 change obviously explains a
memory drop of this size — the analysis changes only
alter which functions are found, and the function counts
rose or stayed flat — so the cause is unidentified from
these measurements and needs a profile or a bisect, not an
assumption. Function counts are unaffected (the
`aaa;afl` outputs still list the same functions; e.g.
armeabi libgame `analyzed 12271 functions` in the
verification run).

### Per-fixture tables (mean wall time, ms; RSS in MiB)

libgame.so arm64-v8a, 5,390,120 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 / 3.3 | 10.5 / 15.6 |
| `r2 -q -c 'q'` | 5.2 / 7.9 | 679.9 / 73.3 |
| `rabin2 -I` | 3.9 / 4.3 | 98.0 / 33.7 |
| `rabin2 -s` | 4.9 / 4.2 | 104.8 / 33.9 |
| `rafind2 -x 7f454c46` | 7.5 / 4.7 | 48.2 / 16.4 |
| `rahash2 -a sha256` | 11.0 / 7.5 | 75.6 / 21.0 |
| `rahash2 -a md5` | 23.5 / 7.5 | 39.3 / 21.0 |
| `r2 pd 20000 @ .text` | 77.7 / 16.1 (20,000 lines) | 1,217.7 / 79.6 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 970.0 / 97.8 | 98,895.5 |

libgame.so armeabi-v7a, 3,838,572 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.2 | 7.9 / 15.7 |
| `r2 -q -c 'q'` | 6.8 / 7.9 | 444.9 / 51.6 |
| `rabin2 -I` | 5.7 / 4.4 | 154.0 / 39.0 |
| `rabin2 -s` | 7.6 / 4.4 | 165.9 / 39.2 |
| `rafind2 -x 7f454c46` | 5.5 / 4.7 | 37.4 / 16.5 |
| `rahash2 -a sha256` | 8.5 / 6.0 | 57.4 / 19.5 |
| `rahash2 -a md5` | 17.3 / 6.0 | 30.5 / 19.5 |
| `r2 pd 20000 @ .text` | 61.8 / 14.0 (20,000 lines) | 960.0 / 60.9 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 2,658.1 / 15.8 | 87,989.2 |

libcocos2dcpp.so arm64-v8a, 44,068,480 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 / 3.3 | 8.1 / 15.7 |
| `r2 -q -c 'q'` | 191.3 / 71.2 | 12,333.0 / 576.3 |
| `rabin2 -I` | 200.0 / 67.8 | 2,165.3 / 266.1 |
| `rabin2 -s` | 237.3 / 67.9 | 2,598.5 / 266.1 |
| `rafind2 -x 7f454c46` | 42.0 / 4.7 | 329.9 / 16.4 |
| `rahash2 -a sha256` | 96.6 / 44.4 | 554.1 / 57.9 |
| `rahash2 -a md5` | 178.6 / 44.5 | 252.8 / 57.9 |
| `r2 pd 20000 @ .text` | 235.2 / 71.1 (20,000 lines) | 13,478.0 / 584.2 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 5,597.1 / 217.7 | 409,992.3 |

libcocos2dcpp.so armeabi-v7a, 30,374,288 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.5 / 3.5 | 9.7 / 15.6 |
| `r2 -q -c 'q'` | 242.8 / 65.0 | 12,279.8 / 561.4 |
| `rabin2 -I` | 219.6 / 61.7 | 2,769.5 / 322.8 |
| `rabin2 -s` | 260.3 / 61.7 | 3,076.7 / 322.9 |
| `rafind2 -x 7f454c46` | 30.7 / 4.6 | 233.5 / 16.5 |
| `rahash2 -a sha256` | 58.5 / 31.3 | 392.2 / 44.9 |
| `rahash2 -a md5` | 125.9 / 31.3 | 178.7 / 44.9 |
| `r2 pd 20000 @ .text` | 246.6 / 65.1 (20,000 lines) | 12,534.6 / 568.8 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 10,727.3 / 100.9 | 228,873.1 |

libUE4.so arm64-v8a, 74,162,088 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.4 | 8.0 / 15.6 |
| `r2 -q -c 'q'` | 18.6 / 18.7 | 4,763.1 / 219.8 |
| `rabin2 -I` | 17.8 / 15.2 | 775.6 / 64.5 |
| `rabin2 -s` | 18.5 / 15.1 | 797.1 / 64.7 |
| `rafind2 -x 7f454c46` | 69.5 / 4.7 | 538.7 / 16.5 |
| `rahash2 -a sha256` | 144.0 / 73.1 | 953.1 / 86.7 |
| `rahash2 -a md5` | 297.2 / 73.0 | 420.2 / 86.7 |
| `r2 pd 20000 @ .text` | 120.7 / 27.2 (20,000 lines) | 5,143.6 / 227.5 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 11,824.7 / 432.8 | timeout > 600 s |

libUE4.so armeabi-v7a, 51,352,896 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.4 | 8.4 / 15.6 |
| `r2 -q -c 'q'` | 17.3 / 10.8 | 4,700.5 / 210.4 |
| `rabin2 -I` | 17.3 / 7.2 | 1,578.9 / 63.3 |
| `rabin2 -s` | 15.6 / 7.2 | 1,234.7 / 63.5 |
| `rafind2 -x 7f454c46` | 51.0 / 4.7 | 383.9 / 16.4 |
| `rahash2 -a sha256` | 107.3 / 51.2 | 637.0 / 64.9 |
| `rahash2 -a md5` | 206.0 / 51.3 | 309.7 / 64.9 |
| `r2 pd 20000 @ .text` | 84.8 / 17.4 (20,000 lines) | 5,215.2 / 219.1 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 26,784.8 / 96.1 | timeout > 600 s |

### Shared legs

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 167,192 insn/s (6.0 ms) | 56,886 insn/s (17.6 ms) |
| `rasm2 -d`, 1,000 NOPs arm32 | 293,678 insn/s (3.4 ms) | 72,027 insn/s (13.9 ms) |
| Hash sha256, 100 MiB buffer | 487.6 MiB/s (205.1 ms / 102.5 MiB) | 76.4 MiB/s (1,308.5 ms / 115.9 MiB) |
| Hash md5, 100 MiB buffer | 241.5 MiB/s (414.2 ms / 102.5 MiB) | 165.4 MiB/s (604.7 ms / 116.0 MiB) |

(Round 9 shared legs were 174,671 / 80,609 insn/s (ours,
arm64/arm32) vs 31,329 / 44,645 (ref), and sha256 at
343 MiB/s vs 52 MiB/s. The NOP counts are small (1,000
instructions), so these legs are load-noisy — the reference
arm64 NOP leg alone has swung 16.5 ms -> 31.9 ms -> 17.6 ms
across the last three runs — and the hash legs moved the
same direction on both sides this round (ours 343 -> 488
MiB/s and ref 52 -> 76 MiB/s on sha256), which looks like a
less-loaded machine rather than a code change: no hash or
disassembler code changed in round 10. Do not claim a
disassembly or hash speedup from this round.)

### Where we are slower or heavier (round 10)

- Nothing measured both-sides this round is slower or
  heavier than the reference on any fixture: search RSS is
  4.6–4.7 MiB vs 16.4–16.5 MiB reference on all 6 fixtures,
  and `aaa` finishes everywhere the reference finishes plus
  both libUE4 fixtures where it times out past 600 s.
- The only regressions vs round 9 are ours-vs-ours `aaa`
  wall time on the two smaller arm32 fixtures (libgame
  1,877 -> 2,658 ms, libcocos 6,865 -> 10,727 ms against
  the noisy round-9 A/B point), both bought with recall
  gains on libgame arm32; see "The libgame arm32 `aaa`
  slowdown" above.
- `rahash2` RSS on the 100 MiB buffer is unchanged at
  102.5 MiB (ours) vs 115.9–116.0 MiB (reference): it reads
  the whole buffer, still out of scope.

## Measured 2026-12-03 (round 11, vs original 6.2.7)

Full head-to-head re-measurement on all 6 fixtures, at HEAD
1f5ac03 plus the uncommitted round-11 work in the tree at
build time (analysis: `crates/core/src/core.rs`,
`crates/core/src/config.rs` (+306 lines); parity:
`crates/bin/src/parse.rs` (+1,444 lines), arch regs/disasm;
full tree state in `target/rss11/tree-state-round11.txt`,
which is git-ignored scratch). Runner:
`scripts/compare_bench.py` (same method as earlier rounds:
hyperfine 2.0.0 mean, fixture copies in a workspace scratch
dir, reference with `LD_LIBRARY_PATH` on its `lib` dir;
reference `aaa` run once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round11.json`.

Load warning — read the wall times as upper bounds, not as
measurements. A VM restart (uptime reset, no OOM evidence,
as in rounds 8–10) killed the differential round 11
mid-flight; the run launched into the quiet window right
after the restart, but the differential driver resumed at
15:50, the same minute the compare run started, and ran
its reference `aaa` legs concurrently for most of the hour,
and another worker ran `cargo test` + `cargo fmt` during
it. The load shows in the reference's own numbers, which
rose on every fixture vs round 10 with no reference code
change (libgame arm64 98.9 s -> 209.4 s, libgame arm32
88.0 s -> 147.5 s, libcocos arm64 410.0 s -> 518.3 s,
libcocos arm32 228.9 s -> 322.7 s). Peak RSS and the
within-round ours-vs-reference ratios are the stable
comparison; the quiet re-run below separates the load
from the rest. The differential finished during the run
(113 match, 7 mismatch/error of 120 per its driver log —
the analysis worker's headline, not this round's).

### Analysis (`r2 -q -c 'aaa; q'`, loaded run)

| Fixture | Ours (round 11) | Reference | Ours (round 10) |
| ------- | --------------- | --------- | --------------- |
| libgame arm64 | 2,256.8 ms / 97.9 MiB | 209,363.0 ms | 970.0 ms / 97.8 MiB |
| libgame arm32 | 4,204.3 ms / 15.9 MiB | 147,524.9 ms | 2,658.1 ms / 15.8 MiB |
| libcocos arm64 | 9,969.3 ms / 217.7 MiB | 518,303.3 ms | 5,597.1 ms / 217.7 MiB |
| libcocos arm32 | 15,898.4 ms / 101.1 MiB | 322,681.1 ms | 10,727.3 ms / 100.9 MiB |
| libUE4 arm64 | 26,400.4 ms / 433.0 MiB | timeout > 600 s | 11,824.7 ms / 432.8 MiB |
| libUE4 arm32 | 29,570.1 ms / 96.3 MiB | timeout > 600 s | 26,784.8 ms / 96.1 MiB |

Peak RSS is unchanged vs round 10 on all six fixtures
(within 0.2 MiB): no memory regression anywhere, and the
arm32 RSS collapse from the round-9 reachability change
holds (see `docs/decisions.md`, round 11).

### Quiet re-run of `aaa` (ours only, after the differential finished)

`target/rss11/aaa_quiet.py`: hyperfine 3 runs per leg,
run once the differential had finished (load ~0.6 and
falling, no `r2`/`diff_ref`/`cargo` processes); raw JSON
`docs/benchmarks/raw/aaa-quiet-round11.json`. The
standard deviations are tight (43–104 ms on the first
five legs, 308 ms on libUE4 arm32), which is what a quiet
machine looks like.

| Fixture | Quiet (round 11) | Loaded run | Round 10 | Quiet vs round 10 |
| ------- | ---------------- | ---------- | -------- | ----------------- |
| libgame arm64 | 1,466.5 ms / 98.0 MiB | 2,256.8 ms | 970.0 ms | +51% |
| libgame arm32 | 2,833.2 ms / 16.0 MiB | 4,204.3 ms | 2,658.1 ms | +6.6% |
| libcocos arm64 | 7,320.5 ms / 217.9 MiB | 9,969.3 ms | 5,597.1 ms | +31% |
| libcocos arm32 | 11,507.7 ms / 101.2 MiB | 15,898.4 ms | 10,727.3 ms | +7.3% |
| libUE4 arm64 | 18,380.2 ms / 433.2 MiB | 26,400.4 ms | 11,824.7 ms | +55% |
| libUE4 arm32 | 30,639.7 ms / 96.3 MiB | 29,570.1 ms | 26,784.8 ms | +14% |

The loaded run overstated `aaa` wall time by 27–35% on
five of the six legs (libUE4 arm32 is the exception:
29,570 ms loaded vs 30,640 ms quiet — its loaded leg ran
after the differential had finished). That quantifies the
load noise. The quiet numbers are still above round 10 —
+31–55% on arm64, +7–14% on arm32 — but the quiet run
measures the round-11 tree, not the round-10 tree, so
that remainder mixes the round-11 analysis work with any
residual load and does not isolate the round-10
recursive-expansion cost (+41.6% on libgame arm32) on its
own: there is still no quiet measurement of the round-10
tree, so that cost remains un-isolated. The arm32 legs
moved least (+7–14%), which is consistent with the
expansion cost being small on top of round 10, but that
is not a proof — a quiet A/B on the round-10 tree would
be needed to say it exactly.

### Per-fixture tables (mean wall time, ms; RSS in MiB; loaded run)

libgame.so arm64-v8a, 5,390,120 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.5 / 3.4 | 14.9 / 15.6 |
| `r2 -q -c 'q'` | 14.4 / 7.9 | 1273.1 / 73.1 |
| `rabin2 -I` | 4.5 / 4.4 | 129.2 / 33.6 |
| `rabin2 -s` | 10.2 / 4.4 | 136.2 / 33.8 |
| `rafind2 -x 7f454c46` | 12.3 / 4.7 | 71.5 / 16.4 |
| `rahash2 -a sha256` | 13.8 / 7.5 | 107.9 / 21.0 |
| `rahash2 -a md5` | 35.7 / 7.5 | 53.1 / 21.0 |
| `r2 pd 20000 @ .text` | 183.7 / 16.3 (20,000 lines) | 1660.6 / 79.5 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 2256.8 / 97.9 | 209,363.0 |

libgame.so armeabi-v7a, 3,838,572 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.4 / 3.4 | 9.8 / 15.6 |
| `r2 -q -c 'q'` | 12.3 / 8.1 | 635.7 / 51.5 |
| `rabin2 -I` | 5.6 / 4.5 | 206.4 / 39.0 |
| `rabin2 -s` | 16.3 / 4.4 | 218.5 / 39.2 |
| `rafind2 -x 7f454c46` | 6.2 / 4.7 | 59.6 / 16.5 |
| `rahash2 -a sha256` | 11.9 / 6.1 | 75.8 / 19.6 |
| `rahash2 -a md5` | 21.3 / 6.1 | 41.2 / 19.6 |
| `r2 pd 20000 @ .text` | 109.1 / 14.2 (20,000 lines) | 1386.4 / 59.5 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 4204.3 / 15.9 | 147,524.9 |

libcocos2dcpp.so arm64-v8a, 44,068,480 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.8 / 3.4 | 14.5 / 15.6 |
| `r2 -q -c 'q'` | 280.3 / 71.4 | 16,671.8 / 576.1 |
| `rabin2 -I` | 259.6 / 67.9 | 3017.3 / 266.0 |
| `rabin2 -s` | 306.2 / 68.0 | 3545.6 / 266.0 |
| `rafind2 -x 7f454c46` | 66.0 / 4.7 | 440.7 / 16.4 |
| `rahash2 -a sha256` | 111.4 / 44.4 | 817.4 / 57.9 |
| `rahash2 -a md5` | 243.8 / 44.4 | 343.0 / 57.9 |
| `r2 pd 20000 @ .text` | 358.3 / 71.4 (20,000 lines) | 18,085.7 / 584.2 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 9969.3 / 217.7 | 518,303.3 |

libcocos2dcpp.so armeabi-v7a, 30,374,288 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 2.2 / 3.4 | 10.3 / 15.6 |
| `r2 -q -c 'q'` | 360.4 / 65.2 | 16,909.8 / 561.4 |
| `rabin2 -I` | 303.1 / 61.8 | 3684.5 / 322.9 |
| `rabin2 -s` | 355.4 / 61.8 | 4180.6 / 322.9 |
| `rafind2 -x 7f454c46` | 48.7 / 4.7 | 331.4 / 16.4 |
| `rahash2 -a sha256` | 73.2 / 31.3 | 515.4 / 44.8 |
| `rahash2 -a md5` | 176.0 / 31.3 | 243.2 / 44.9 |
| `r2 pd 20000 @ .text` | 354.7 / 65.3 (20,000 lines) | 17,631.8 / 568.6 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 15,898.4 / 101.1 | 322,681.1 |

libUE4.so arm64-v8a, 74,162,088 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.5 | 11.3 / 15.6 |
| `r2 -q -c 'q'` | 32.2 / 18.8 | 6725.1 / 219.8 |
| `rabin2 -I` | 26.0 / 15.2 | 1144.3 / 64.5 |
| `rabin2 -s` | 24.9 / 15.2 | 1054.4 / 64.6 |
| `rafind2 -x 7f454c46` | 101.0 / 4.6 | 753.9 / 16.4 |
| `rahash2 -a sha256` | 183.6 / 73.0 | 1266.5 / 86.6 |
| `rahash2 -a md5` | 399.7 / 73.0 | 594.9 / 86.6 |
| `r2 pd 20000 @ .text` | 123.3 / 31.0 (20,000 lines) | 7145.4 / 227.4 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 26,400.4 / 433.0 | timeout > 600 s |

libUE4.so armeabi-v7a, 51,352,896 bytes:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.4 / 3.3 | 10.5 / 15.5 |
| `r2 -q -c 'q'` | 25.7 / 10.8 | 5590.3 / 210.4 |
| `rabin2 -I` | 22.4 / 7.3 | 1210.5 / 63.3 |
| `rabin2 -s` | 15.1 / 7.2 | 1200.7 / 63.5 |
| `rafind2 -x 7f454c46` | 52.7 / 4.7 | 398.6 / 16.4 |
| `rahash2 -a sha256` | 130.7 / 51.3 | 798.4 / 64.8 |
| `rahash2 -a md5` | 206.2 / 51.2 | 292.0 / 64.8 |
| `r2 pd 20000 @ .text` | 88.8 / 17.6 (20,000 lines) | 5543.8 / 219.0 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 29,570.1 / 96.3 | timeout > 600 s |

### Shared legs

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 52,373 insn/s (19.1 ms) | 34,676 insn/s (28.8 ms) |
| `rasm2 -d`, 1,000 NOPs arm32 | 308,809 insn/s (3.2 ms) | 45,079 insn/s (22.2 ms) |
| Hash sha256, 100 MiB buffer | 332.5 MiB/s (300.8 ms / 102.4 MiB) | 56.3 MiB/s (1,777.3 ms / 115.9 MiB) |
| Hash md5, 100 MiB buffer | 177.5 MiB/s (563.2 ms / 102.4 MiB) | 112.1 MiB/s (892.4 ms / 115.8 MiB) |

(The NOP counts are small (1,000 instructions), so these legs
are load-noisy — the reference arm64 NOP leg alone has swung
16.5 ms -> 31.9 ms -> 17.6 ms -> 28.8 ms across the last
four runs — and the direction matches the earlier 1 MiB
results. Do not claim a disassembly or hash speedup from
this round: no hash or disassembler code changed in
round 11.)

### Where we are slower or heavier (round 11)

- Nothing measured both-sides this round is slower or
  heavier than the reference on any fixture: search RSS is
  4.6–4.7 MiB vs 16.4–16.5 MiB reference on all 6 fixtures,
  and `aaa` finishes everywhere the reference finishes plus
  both libUE4 fixtures where it times out past 600 s.
  Within-round ours-vs-reference `aaa` ratios are flat vs
  round 10 on three fixtures (libgame arm64 1.08% vs 0.98%,
  libgame arm32 2.85% vs 3.02%, libcocos arm32 4.93% vs
  4.69%) and worse on one (libcocos arm64 1.92% vs 1.37%),
  but both sides were loaded, so the ratio is not clean
  either — the quiet re-run above is the better ours-side
  comparison.
- `rahash2` RSS on the 100 MiB buffer is unchanged at
  102.4 MiB (ours) vs 115.9 MiB (reference): it reads the
  whole buffer, still out of scope.

## Measured 2026-12-03 (round 12, quiet A/B vs round-10 tree)

`aaa` only, two-sided A/B: round-10 tree (commit 1f5ac03,
workspace-local worktree `target/worktree-round10`, release
`r2` built exit 0) vs current tree (HEAD 3d7fadf), run by
`python3 scripts/ab_round10.py --run` in the quiet window
after the differential finished (load 0.52 at start, 1.05 at
end; hyperfine 2.0.0, 3 runs, 1 warmup, alternating per
fixture so load drift cancels). Raw JSONs:
`docs/benchmarks/raw/ab-round10-aaa.json` (combined + delta),
`aaa-quiet-round10.json`, `aaa-quiet-round12.json`. A VM
restart killed the first differential run ~9 s in (uptime
reset, no OOM evidence); the differential was re-run to
completion first, then the A/B.

| Fixture | Round-10 tree | Current tree | Delta |
| ------- | ------------- | ------------ | ----- |
| libgame arm64 | 1,012.2 ms / 97.8 MiB | 1,623.1 ms / 98.1 MiB | +610.9 ms, +60.4% |
| libgame arm32 | 2,519.8 ms / 15.8 MiB | 2,786.3 ms / 16.2 MiB | +266.5 ms, +10.6% |
| libcocos arm64 | 5,785.6 ms / 217.6 MiB | 7,553.9 ms / 217.9 MiB | +1,768.3 ms, +30.6% |
| libcocos arm32 | 10,448.2 ms / 101.0 MiB | 11,218.6 ms / 101.3 MiB | +770.4 ms, +7.4% |
| libUE4 arm64 | 12,431.0 ms / 432.7 MiB | 19,822.6 ms / 433.1 MiB | +7,391.6 ms, +59.5% |
| libUE4 arm32 | 27,117.1 ms / 96.1 MiB | 29,901.1 ms / 96.3 MiB | +2,784.0 ms, +10.3% |

Stddevs are small vs the deltas (e.g. libgame arm64
1,012 ± 40 ms vs 1,623 ± 88 ms; libUE4 arm64 12,431 ± 256
ms vs 19,823 ± 230 ms), so the regression is real, not
noise — and it confirms the round-11 quiet re-run almost
exactly (+51% / +31% / +55% on arm64 there). RSS is
unchanged on every leg (within 0.5 MiB): CPU time, not
memory. Function counts are also flat between round 10 and
round 12 (symdiff 10,203 -> 10,202), so the same functions
cost more per instruction to decode.

Scope correction — read this carefully: this A/B does NOT
isolate the recursive-expansion cost. The round-10 tree
already contains recursive expansion, so the delta measures
everything AFTER round 10 (rounds 11+12: capstone 0.13 ->
0.14, the shadowed-start fix, parity work). The expansion
cost itself still needs a round-9 tree (fbcd253) vs
round-10 tree (1f5ac03) A/B — same script pattern, change
the worktree commit. Prime suspect for the post-round-10
arm64 slowdown is the capstone bump (delta concentrated on
AArch64, +31–60% vs +7–11% on arm32; counts flat; RSS
flat), but that is unproven — isolating it needs a
round-11-tree build with capstone pinned to 0.13 vs 0.14.
Both are round-13 items.

No new head-to-head vs the reference this round, and none
was needed: the current tree is still far faster than the
reference on `aaa` everywhere (libcocos arm64 7.5 s vs
~435 s ref; libUE4 20–30 s vs ref timeout > 600 s), so the
regression is against our own round-10 tree, not against
the reference. Nothing measured is slower or heavier than
the reference anywhere.

## Measured 2026-12-03 (round 13, vs original 6.2.7)

Full head-to-head vs the reference on the round-13 tree (HEAD
20f9cad + uncommitted round-13 sibling work + the `disasm_iter`
fix in `crates/arch/src/disasm.rs`; all 9 release binaries
rebuilt, 1m 46s at `-j2`). Command: `python3
scripts/compare_bench.py arm64-v8a/libgame.so
armeabi-v7a/libgame.so arm64-v8a/libcocos2dcpp.so
armeabi-v7a/libcocos2dcpp.so arm64-v8a/libUE4.so
armeabi-v7a/libUE4.so docs/benchmarks/raw/compare_round13.json`
(47m 50s, load 2.09 -> 1.26; first launch failed immediately —
`hyperfine` was not on PATH in that shell — relaunched with
`~/.cargo/bin` on PATH). Raw JSON:
`docs/benchmarks/raw/compare_round13.json`. Detail and the two
A/B isolations behind this round are in
`docs/round13/benchmarks.md`.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours | Reference 6.2.7 | Speedup |
| ------- | ---- | --------------- | ------- |
| libgame arm64 | 1,450.1 ms / 36.9 MiB | 98,614.6 ms | 68.0x |
| libgame arm32 | 2,809.0 ms / 16.2 MiB | 86,393.1 ms | 30.8x |
| libcocos arm64 | 7,306.9 ms / 158.3 MiB | 391,781.1 ms | 53.6x |
| libcocos arm32 | 11,068.3 ms / 101.4 MiB | 231,393.1 ms | 20.9x |
| libUE4 arm64 | 18,586.1 ms / 386.5 MiB | timeout > 600 s | > 32x |
| libUE4 arm32 | 29,564.1 ms / 96.5 MiB | timeout > 600 s | > 20x |

`aaa` RSS confirms the round-13 `disasm_iter` fix on the main
tree: libgame arm64 36.9 MiB (was 98.0 with `disasm_all`) and
libUE4 arm64 386.5 MiB (was 432.0). Ours `aaa` on libgame arm64
(1,450 ms) matches the round-10 tree's quiet value (1,440 ms);
libgame arm32 (2,809 ms) is above round 10's 2,658 ms — the
recursive-expansion cost (round-9 vs round-10 A/B: arm32 +34% to
+102%, arm64 a wash) plus the +6% capstone 0.14 arm32 cost, minus
the iter gain.

### What made `aaa` slower after round 10 — isolated this round

Two clean A/Bs (hyperfine 2.0.0, 3 runs, 1 warmup, alternating
per fixture):

- Round-9 (fbcd253) vs round-10 (1f5ac03), `scripts/ab_round9.py`:
  the round-10 analysis work costs nothing on AArch64 (`aaa` −1%
  libgame, −7.8% libcocos, −4.9% libUE4) and +101.7% (libgame
  1,756 → 3,542 ms), +33.8% (libcocos), +74.6% (libUE4) on ARM32.
  RSS unchanged. Correction: round 10's "+41.6% on libgame arm32"
  understated the cost — its round-9 baseline (1,877 ms) was
  load-inflated; the quiet value is 1,756 ms. Raw JSONs:
  `docs/benchmarks/raw/ab-round9-aaa.json`,
  `aaa-quiet-round9.json`, `aaa-quiet-round10-ab9.json`.
- Capstone 0.13 vs 0.14 on identical code (round-10 tree twice,
  `scripts/ab_capstone.py`; the 0.14 side is worktree
  `target/worktree-r10-cs014` with ONLY `Cargo.toml` "0.13" →
  "0.14" + lock update, no source diff): `aaa` arm64 +34.5%
  (libgame 1,114 → 1,498 ms), +20.6% (libcocos), +59.6% (libUE4);
  arm32 +5.6% to +6.9%. RSS flat. Pure decode (`rasm2 -d`, 1 MiB
  NOPs, 5 runs): arm64 +34.8% (238,186 → 176,676 insn/s), arm32
  −0.5%. The slowdown is inside capstone's bundled C library
  (5.0.0 → 5.0.6) — `disasm_all` is byte-identical between the
  bindings versions, detail is never enabled by our code, and the
  C AArch64 backend changed wholesale. The 0.13 sides reproduce
  the round-12 quiet values within ~1–11% and the 0.14 sides
  reproduce the current tree's round-12 values, so the round-12
  A/B is closed: the post-round-10 slowdown is the capstone bump,
  not the round-11/12 parity work. Raw JSONs:
  `docs/benchmarks/raw/ab-capstone-aaa.json`,
  `aaa-quiet-cs013.json`, `aaa-quiet-cs014.json`,
  `nop-capstone.json`.
- Fix applied (`crates/arch/src/disasm.rs` only):
  `disassemble_tolerant_short` now streams with `cs.disasm_iter`
  instead of chunked `disasm_all` (experiment in worktree
  `target/worktree-r10-cs014-iter`, `scripts/ab_iter.py`, raw JSON
  `docs/benchmarks/raw/ab-iter-aaa.json`). Time: −5.0% libgame
  arm64, −2.3% libUE4 arm64 — not a recovery of the decoder cost.
  Memory: `aaa` RSS libgame arm64 98.0 → 36.7 MiB, libUE4 arm64
  432.0 → 386.0 MiB; `aaa; afl` byte-identical. Gates: r2arch 51
  lib tests pass, fmt clean on the file, clippy clean on r2arch;
  main-tree binary `aaa; afl` byte-identical to the round-13
  differential's saved output. Pinning capstone back to 0.13
  would drop the round-11 parity items needing 0.14-only modules
  (sh, tricore, mos65xx) — a coordinator decision, not done here.
  The recursive-expansion fix lives in `crates/core` /
  `crates/anal` (barred for this worker) — handed over with
  numbers.

### Per-fixture tables (mean wall time, ms; RSS in MiB)

libgame arm64 (5,390,120 B): startup_rax2 1.5 / 3.4 vs 7.8 / 15.6;
startup_r2_noop 5.5 / 8.1 vs 618.6 / 73.2; load_rabin2_I 4.0 / 4.5
vs 104.2 / 33.7; load_rabin2_s 5.2 / 4.4 vs 112.1 / 33.9;
search_rafind2 7.3 / 4.8 vs 47.5 / 16.5; hash_sha256 11.3 / 7.5 vs
76.9 / 21.0; hash_md5 24.6 / 7.5 vs 46.2 / 21.0; disasm_pd_20000
131.4 / 16.5 vs 1,198.4 / 79.5 (lines 20,000 / 20,063).

libgame arm32 (3,838,572 B): startup_rax2 1.5 / 3.2 vs 10.0 / 15.5;
startup_r2_noop 8.1 / 8.2 vs 441.9 / 51.5; load_rabin2_I 6.5 / 4.5
vs 149.4 / 39.0; load_rabin2_s 11.0 / 4.5 vs 168.8 / 39.2;
search_rafind2 5.8 / 4.8 vs 35.7 / 16.5; hash_sha256 7.9 / 6.0 vs
62.9 / 19.5; hash_md5 18.9 / 6.1 vs 31.4 / 19.6; disasm_pd_20000
67.7 / 14.4 vs 990.7 / 59.5 (lines 20,000 / 20,266).

libcocos arm64 (44,068,480 B): startup_rax2 2.9 / 3.3 vs 7.3 / 15.6;
startup_r2_noop 190.1 / 71.6 vs 13,048.6 / 575.9; load_rabin2_I
213.9 / 68.0 vs 2,160.3 / 266.0; load_rabin2_s 252.2 / 68.0 vs
2,560.3 / 265.9; search_rafind2 42.9 / 4.8 vs 335.7 / 16.4;
hash_sha256 84.0 / 44.4 vs 537.4 / 57.9; hash_md5 181.0 / 44.4 vs
254.3 / 57.9; disasm_pd_20000 254.8 / 71.5 vs 13,639.3 / 584.2
(lines 20,000 / 22,892).

libcocos arm32 (30,374,288 B): startup_rax2 1.2 / 3.5 vs 8.4 / 15.6;
startup_r2_noop 231.7 / 65.3 vs 11,854.1 / 561.5; load_rabin2_I
286.6 / 61.8 vs 2,624.0 / 322.9; load_rabin2_s 259.8 / 61.8 vs
3,122.1 / 322.9; search_rafind2 31.3 / 4.8 vs 231.4 / 16.4;
hash_sha256 59.6 / 31.3 vs 383.2 / 44.9; hash_md5 126.1 / 31.3 vs
183.6 / 44.9; disasm_pd_20000 260.1 / 65.4 vs 12,611.2 / 568.7
(lines 20,000 / 21,935).

libUE4 arm64 (74,162,088 B): startup_rax2 1.2 / 3.3 vs 10.0 / 15.7;
startup_r2_noop 33.0 / 19.1 vs 4,440.2 / 219.8; load_rabin2_I 16.5 /
15.3 vs 836.0 / 64.6; load_rabin2_s 17.1 / 15.3 vs 819.5 / 64.7;
search_rafind2 68.9 / 4.8 vs 554.9 / 16.5; hash_sha256 134.8 / 73.1
vs 922.6 / 86.7; hash_md5 306.5 / 73.1 vs 431.3 / 86.6;
disasm_pd_20000 89.1 / 31.1 vs 5,152.6 / 227.6 (lines 20,000 /
20,002).

libUE4 arm32 (51,352,896 B): startup_rax2 0.7 / 3.5 vs 11.2 / 15.7;
startup_r2_noop 18.4 / 11.0 vs 4,896.7 / 210.4; load_rabin2_I 27.2 /
7.4 vs 1,277.7 / 63.3; load_rabin2_s 17.4 / 7.3 vs 1,198.5 / 63.5;
search_rafind2 51.9 / 4.8 vs 378.7 / 16.4; hash_sha256 114.1 / 51.3
vs 631.6 / 64.9; hash_md5 207.6 / 51.3 vs 289.2 / 64.9;
disasm_pd_20000 87.2 / 17.8 vs 5,337.5 / 219.0 (lines 20,000 /
20,031).

### Shared legs

- `rasm2 -d` NOP 1000: arm64 ours 6.4 ms (155,847 insn/s) vs ref
  17.7 ms (56,417 insn/s); arm32 ours 4.2 ms (236,310 insn/s) vs
  ref 15.1 ms (66,365 insn/s).
- `rahash2` sha256 on 100 MiB: ours 197.4 ms (506.6 MiB/s, RSS
  102.4 MiB) vs ref 1,292.3 ms (77.4 MiB/s, 115.8 MiB) — 6.5x.
- `rahash2` md5 on 100 MiB: ours 428.1 ms (233.6 MiB/s, RSS
  102.4 MiB) vs ref 604.4 ms (165.5 MiB/s, 115.9 MiB) — 1.4x.

### Where we are slower or heavier (round 13)

Nothing. Every measured leg is faster and lighter than the
reference. Two notes, not regressions against the reference: (a)
ours `pd` 20000 on libgame arm64 (131.4 ms) is slower than round
10's 77.7 ms — the direction and rough size of the capstone 0.14
pure-decode cost plus host frequency drift, not a separate
regression; still 9.1x faster than the reference's 1,198.4 ms.
(b) Search on armeabi libcocos — the one leg the reference won on
time in round 8 — is resolved: `rafind2` 31.3 ms / 4.8 MiB vs ref
231.4 ms / 16.4 MiB.

## Measured 2026-12-04 (round 14, vs original 6.2.7)

Full head-to-head vs the reference on the pristine round-14 tree
(HEAD 6ceaa07, worktree `target/bench-main-pristine`; the main
checkout's `target/release/` was rebuilt by a sibling worker
mid-run — 23:08 — and was NOT used). Command, run from the
pristine worktree: `python3 scripts/compare_bench.py
arm64-v8a/libgame.so armeabi-v7a/libgame.so
arm64-v8a/libcocos2dcpp.so armeabi-v7a/libcocos2dcpp.so
arm64-v8a/libUE4.so docs/benchmarks/raw/compare_round14.json`
(23:03–23:40). Raw JSON:
`docs/benchmarks/raw/compare_round14.json`.

Only FIVE of six fixtures were measured: armeabi libUE4 was never
run. A second compare invocation started 23:53 (scratch dir
`target/bench-main-pristine/target/scratch-bench/r2cmp-e8are9xk`
contains only the shared NOP/hash inputs, no fixture copy) and
was killed before its first fixture — that is where the sixth
fixture went missing, and it is also why `docs/decisions.md`
("Round 14 — benchmarks", headline paragraph) wrongly says "all
six fixtures". The libUE4 arm32 row below is carried forward from
round 13, marked as such; it is NOT a round-14 measurement.

### Analysis (`r2 -q -c 'aaa; q'`)

| Fixture | Ours | Reference 6.2.7 | Speedup |
| ------- | ---- | --------------- | ------- |
| libgame arm64 | 1,533.5 ms / 36.8 MiB | 154,194.9 ms | 100.6x |
| libgame arm32 | 8,693.3 ms / 16.1 MiB | 161,087.8 ms | 18.5x (CONTAMINATED, see below) |
| libcocos arm64 | 7,582.7 ms / 158.3 MiB | 385,044.9 ms | 50.8x |
| libcocos arm32 | 11,051.8 ms / 101.4 MiB | 245,926.9 ms | 22.3x |
| libUE4 arm64 | 18,688.2 ms / 386.5 MiB | timeout > 600 s | > 32.1x |
| libUE4 arm32 | 29,564.1 ms / 96.5 MiB (round 13, NOT re-measured) | timeout > 600 s | > 20.3x |

The libgame arm32 block of the compare run is
load-contaminated and its `aaa` number (8,693.3 ms) is NOT real:
the clean value from the same tree is 2,833.8 ms (expand A/B
below, stddev 37.6 ms) and 2,809.0 ms in round 13 — the compare
figure is 3.1x too high. Evidence it is load, not a slowdown:
even fixture-independent legs in the same block are inflated
(`rax2` startup 11.4 ms vs 1.4–1.5 ms everywhere else, `pd`
20000 379.9 ms vs 67.7 ms in round 13, `r2 -q -c q` 30.6 ms vs
8.1 ms), while `rabin2 -I/-s` and `rafind2` in the same block are
normal. The block ran 23:06–23:20, exactly when the sibling
rebuild of the main checkout's `target/release/r2` landed
(23:08) on this 4-core box. With the clean 2,833.8 ms the true
libgame-arm32 speedup is ~56.8x, not 18.5x. Every other block
agrees with round 13 within a few percent.

### Capstone decision: STAY on 0.14 (measured this round)

Clean same-window A/B, pristine worktree (capstone 0.14) vs
`target/bench-capstone013` (same tree, capstone 0.13; sh/tricore/
6502_cs stubbed out and `disassemble_tolerant_short` reverted to
the pre-iter `disasm_all` version, because 0.13 has neither the
modules nor `disasm_iter`). Runner `scripts/ab_round14.py`,
hyperfine 2.0.0, pure decode 5 runs / 1 warmup, `aaa` 3 runs /
1 warmup, alternating per fixture. Raw JSONs:
`docs/benchmarks/raw/ab-round14-nop.json`,
`ab-round14-capstone.json` (plus `ab-round14-rerun.json`,
load-contaminated, NOT cited — its arm32 legs disagree in
opposite directions, −40.5% and +59.1%, under sibling load).

Pure decode (`rasm2 -d`, 1 MiB NOPs, 262,144 insns):

| Arch | 0.13 | 0.14 | Delta (0.14 vs 0.13) |
| ---- | ---- | ---- | -------------------- |
| arm64 | 1,175.5 ms (223,008 insn/s) | 1,520.3 ms (172,432 insn/s) | +29.3% |
| arm32 | 274.1 ms (956,266 insn/s) | 267.8 ms (978,872 insn/s) | −2.3% |

Reproduces round 13 almost exactly (+34.8% / −0.5% there);
stddevs tight (arm64 ±97/159 ms, arm32 ±4/1 ms). The AArch64
decoder itself is ~30% slower in capstone 5.0.6; ARM32 is
unaffected.

`aaa` (0.14 vs 0.13, same tree):

| Fixture | 0.13 | 0.14 | Delta |
| ------- | ---- | ---- | ----- |
| libgame arm64 | 1,032.1 ms / 98.0 MiB | 1,491.5 ms / 36.9 MiB | +44.5% time, −62% RSS |
| libcocos arm64 | 5,578.9 ms / 217.7 MiB | 7,449.8 ms / 158.3 MiB | +33.5% time, −27% RSS |
| libUE4 arm64 | 16,897.5 ms / 432.8 MiB | 18,834.9 ms / 386.4 MiB | +11.5% time, −11% RSS |
| libgame arm32 (control) | 2,682.4 ms | 4,268.0 ms | +59.1% (UNRELIABLE, see below) |

The arm64 legs have tight stddevs (2–3%) and agree with round
13 (+34.5% / +20.6% / +59.6% on the round-10 tree). The
libgame-arm32 control does NOT agree with round 13 (+5.6–6.9%)
and is not trusted: the 0.14 side's stddev was 314 ms vs 19 ms
on the 0.13 side (a sibling `cargo test` overlapped the 0.14
runs), and a re-run came out −40.5% with a 2,527 ms stddev on
the 0.13 side (sibling load again). Both arm32 `aaa` attempts
this round are load-contaminated in opposite directions; the
standing evidence for ARM32 is the clean NOP leg (−2.3%) plus
round 13's clean `aaa` (+6%): capstone 0.14 costs ~nothing on
ARM32.

What pinning to 0.13 would cost (verified, not assumed):
- 3 checked parity items, all capstone-0.14-only modules
  (checked in the registry sources: capstone 0.13.0 has no
  `sh`, `tricore`, or `mos65xx` arch modules, and no
  `disasm_iter`): `sh_cs`, `tricore_cs`, `6502_cs`
  (`docs/parity.md` lines 77, 144, 152; round-14 parity is
  180/558, so a pin would take it to 177/558). Replacing them
  with hand-written decoders is weeks of work (tricore alone
  is a large ISA); there is no 0.13-compatible capstone path
  to them.
- The round-13 `disasm_iter` RSS win, because 0.13 has no
  `disasm_iter`: `aaa` RSS would go back up libgame arm64
  36.9 → 98.0 MiB, libcocos arm64 158.3 → 217.7 MiB,
  libUE4 arm64 386.4 → 432.8 MiB (measured on the 0.13 side
  above, which uses `disasm_all`).
- The pin is not a version-number-only change: the 0.13 tree
  needed source edits (stub three archs, revert the streaming
  decoder), so it is a code change with its own review cost.

Decision: STAY on capstone 0.14. The recovered time (~30% of
AArch64 decode, +11–45% of arm64 `aaa`) does not buy back three
parity items plus the RSS win, and we remain far faster than the
reference on `aaa` everywhere (20–100x; see the headline table
above). Untested alternative, noted not pursued: build
capstone-sys against a system capstone 5.0.9 (the reference's
version) — it would add a build dependency, and the reference's
own `rasm2` arm64 NOP leg is slower than ours through its own
stack, so there is no evidence 5.0.9's raw decode is faster than
5.0.6's. Detail in `docs/decisions.md`, "Round 14 —
benchmarks".

### ARM32 recursive-expansion cost, re-quantified on the current tree

Same-window A/B, pristine 6ceaa07 tree vs worktree
`target/bench-noexpand` (`expand_arm_calls` returns
immediately) vs `target/bench-expand-hoist` (hoist prototype,
see below); hyperfine 3 runs / 1 warmup. Raw JSONs:
`docs/benchmarks/raw/ab-round14-expand.json`,
`ab-round14-afl.json`.

| Fixture | With expansion | Without | Hoist | Expansion cost |
| ------- | -------------- | ------- | ----- | -------------- |
| libgame arm32 | 2,833.8 ms / 16.2 MiB | 1,731.1 ms / 16.1 MiB | 3,692.7 ms / 16.1 MiB | +63.7% |
| libcocos arm32 | 15,103.1 ms / 101.3 MiB | 9,438.5 ms / 99.1 MiB | 14,212.6 ms / 101.3 MiB | +60.0% (INFLATED, see below) |
| libUE4 arm32 | 30,748.8 ms / 96.3 MiB | 26,988.4 ms / 96.4 MiB | 41,511.2 ms / 89.8 MiB | +13.9% |

RSS unchanged. Net function effect of expansion at 6ceaa07
(`aaa;afl` counts, `ab-round14-afl.json`): libgame 12,272 vs
12,272 (zero), libcocos 65,556 vs 65,556 (zero), libUE4
40,871 vs 38,478 (+2,393). So on the two smaller fixtures
expansion costs ~60% wall time for zero net functions in the
final listing (the recovered targets are absorbed by the
`drop_shadowed_functions` / `name_vtables` interplay
downstream); its recall value is concentrated on libUE4.
Dropping expansion wholesale would keep libgame/libcocos
`afl` byte-identical but lose 2,393 libUE4 functions, so it
is not a free win — the differential would stay 114/120 (the
`afl` cases already mismatch on all four game fixtures), but
the libUE4 symdiff would grow.

Discrepancy found on resume (not in the round-14 decisions
section): the libcocos +60.0% is inflated. Its main leg
(15,103.1 ms) disagrees with two independent clean
measurements of the same tree — 11,068.3 ms (round 13
compare) and 11,051.8 ms (round-14 compare above) — by +37%,
and the whole libcocos block of the expand A/B was noisy
(main stddev 1,166 ms, noexpand stddev 1,506 ms, 16%; run
ended at loadavg 2.27 on this 4-core box). Using the clean
main value against the expand noexpand leg (9,438.5 ms,
itself noisy) the libcocos cost is ~+17.1%, not +60.0%.
The libgame leg is clean (main 2,833.8 ms vs round-13
2,809.0 ms, +0.9%; both stddevs ~1.3%), so +63.7% stands;
the libUE4 leg is the least precise as recorded (noexpand
stddev 3,782 ms, 14%), and its main leg agrees with round 13
within +4.0%.

### Hoist prototype: behaviorally identical, timing unproven — NOT landed

Worktree `target/bench-expand-hoist`: `arm_expand_calls`
takes pre-built Arm/Thumb `Disassembler`s instead of opening
two capstone handles per expanded function (7,151 pops on
libgame arm32, i.e. ~14,300 `cs_open`/`cs_close` pairs per
`aaa`). Correctness is proven, not assumed:
`aaa;afl` output is byte-identical to the pristine main tree
on all four game fixtures (libgame arm32 12,272, libcocos
arm32 65,556, libUE4 arm32 40,871, libgame arm64 9,511), and
an instrumented run reports identical expansion counts
(pops 7,151, targets 22,799, functions-at-end-of-expansion
7,357 on libgame arm32). The differential would stay
114/120 with the hoist. Timing is NOT proven: every hoist
timing attempt overlapped sibling load (first run stddevs
15–19% on the hoist side; re-run main side 5,607 ms vs
2,834 ms clean; the table above shows hoist +30.3% /
−5.9% / +35.0% vs main with stddevs of 714 / 2,198 /
1,906 ms). Expected saving is bounded by handle creation,
not the decode work: even at a generous 10 us per
`cs_open`, 14,302 opens are ~143 ms of a 2,834 ms `aaa`
(~5%), and the per-instruction `disasm_all` + `Vec` alloc
in `disassemble_one_short` is the dominant cost. Do NOT land
the hoist on timing grounds; it is safe to try but does not
fix the +34–102% expansion cost. The real fix would be in
the per-instruction decode path (a bigger change, out of
scope for the benchmarks worker).

### Methodology lesson: never benchmark the main checkout's `target/`

The first A/B run this round (run-1) used the main checkout's
`target/release/` binaries as the "current tree" side. A
sibling worker rebuilt those binaries mid-round (`r2` 20:50 →
22:11, `rasm2` 22:10) from the sibling-modified tree, while the
main tree itself accumulated uncommitted round-14 work — so
run 1 compared worktree binaries against a moving, non-6ceaa07
target (its libgame arm32 `afl` count was 11,991 vs the true
6ceaa07 count 12,272). All run-1 JSONs are preserved as
`docs/benchmarks/raw/ab-round14-*-run1-invalid.json` and must
not be cited. The clean re-runs used a pristine worktree
(`target/bench-main-pristine` at 6ceaa07), verified by
byte-identical `aaa;afl` output to the round-13 saved
differential output on libgame arm32. Lesson: on a shared
tree with parallel workers, never benchmark the main
checkout's `target/` — always a pinned worktree.

This round also showed the pinned worktree alone is not
enough on a 4-core box: the compare run's libgame-arm32 block
was still contaminated by a sibling rebuild (see the analysis
table note), and the expand A/B's libcocos leg was inflated
the same way. `scripts/ab_round14.py` refuses to run above
1-minute load 2.0 unless forced; `scripts/compare_bench.py`
has no such guard — that gap is worth closing next round.

### Per-fixture tables (mean wall time, ms; RSS in MiB)

libgame arm64 (5,390,120 B): startup_rax2 1.4 / 3.4 vs 8.0 / 15.6;
startup_r2_noop 9.4 / 8.1 vs 1,073.2 / 73.1; load_rabin2_I 3.5 / 4.5
vs 151.3 / 33.7; load_rabin2_s 9.7 / 4.4 vs 143.1 / 33.9;
search_rafind2 6.7 / 4.8 vs 70.4 / 16.4; hash_sha256 9.9 / 7.6 vs
93.7 / 21.0; hash_md5 28.1 / 7.6 vs 46.1 / 21.0; disasm_pd_20000
168.8 / 16.5 vs 1,189.3 / 79.6 (lines 20,000 / 20,063).

libgame arm32 (3,838,572 B) — LOAD-CONTAMINATED block, see the
analysis note; `rabin2`/`rafind2` legs look clean, the rest do
not: startup_rax2 11.4 / 3.3 vs 18.8 / 15.6; startup_r2_noop
30.6 / 8.3 vs 423.4 / 51.5; load_rabin2_I 6.1 / 4.4 vs 151.9 /
39.0; load_rabin2_s 7.8 / 4.4 vs 185.3 / 39.1; search_rafind2
6.7 / 4.8 vs 77.6 / 16.4; hash_sha256 16.9 / 6.0 vs 126.7 / 19.5;
hash_md5 41.2 / 6.0 vs 114.6 / 19.5; disasm_pd_20000 379.9 / 14.3
vs 2,888.7 / 58.8 (lines 20,000 / 20,266).

libcocos arm64 (44,068,480 B): startup_rax2 1.2 / 3.1 vs 8.2 / 15.6;
startup_r2_noop 182.8 / 71.5 vs 13,683.0 / 576.0; load_rabin2_I
187.6 / 68.0 vs 2,061.1 / 265.9; load_rabin2_s 233.6 / 68.0 vs
2,470.0 / 265.9; search_rafind2 40.8 / 4.8 vs 342.8 / 16.4;
hash_sha256 81.3 / 44.4 vs 559.3 / 57.9; hash_md5 180.6 / 44.4 vs
253.7 / 57.9; disasm_pd_20000 249.8 / 71.5 vs 12,752.6 / 584.4
(lines 20,000 / 22,892).

libcocos arm32 (30,374,288 B): startup_rax2 1.1 / 3.4 vs 7.8 / 15.7;
startup_r2_noop 205.4 / 65.4 vs 11,764.8 / 561.5; load_rabin2_I
215.2 / 61.8 vs 2,587.8 / 322.9; load_rabin2_s 267.6 / 61.8 vs
2,987.2 / 323.0; search_rafind2 29.9 / 4.8 vs 228.7 / 16.4;
hash_sha256 58.4 / 31.3 vs 378.4 / 44.9; hash_md5 140.2 / 31.3 vs
179.4 / 44.9; disasm_pd_20000 254.3 / 65.3 vs 12,729.7 / 568.8
(lines 20,000 / 21,935).

libUE4 arm64 (74,162,088 B): startup_rax2 1.2 / 3.4 vs 8.4 / 15.6;
startup_r2_noop 20.4 / 19.1 vs 4,698.5 / 219.9; load_rabin2_I 17.8 /
15.2 vs 761.8 / 64.6; load_rabin2_s 18.7 / 15.3 vs 807.6 / 64.7;
search_rafind2 71.1 / 4.7 vs 619.1 / 16.5; hash_sha256 153.4 / 73.1
vs 913.7 / 86.6; hash_md5 300.3 / 73.0 vs 416.3 / 86.7;
disasm_pd_20000 90.9 / 31.3 vs 5,032.4 / 227.5 (lines 20,000 /
20,002).

libUE4 arm32: not re-measured this round (see the headnote);
round-13 values stand: `aaa` 29,564.1 ms / 96.5 MiB vs reference
timeout > 600 s. (Re-measured in round 15; see the next section.)

## Measured 2026-12-04 (round 15, vs original 6.2.7)

Two things this round, on the pristine round-14 tree (HEAD
acda9b3, worktree `target/bench15-main`; the hoist side is
`target/bench15-hoist`, same tree + the hoist prototype — both
removed after the tables were written, raw JSONs preserved).
The machine is shared with the round-15 analysis and parity
workers throughout, so every timing claim below is qualified
by how it was measured; the `afl` identity and RSS figures are
the load-independent parts.

### Hoist prototype: DROPPED (measured, does not prove out)

The round-14 hoist (`arm_expand_calls` takes pre-built
Arm/Thumb `Disassembler`s instead of opening two capstone
handles per expanded function) was rebuilt on the current
tree as `r2anal::arm_expand_calls_with` (called from core's
`expand_arm_calls`, with a unit test pinning the two variants
to identical output) and A/B'd against the pristine tree.
Correctness is proven: `aaa;afl` output is byte-identical on
all six fixtures (libgame arm64 9,511, libgame arm32 11,994,
libcocos arm64 73,295, libcocos arm32 65,581, libUE4 arm64
133,307, libUE4 arm32 41,933 functions). Timing is not: it
does not recover a meaningful share of the expansion cost.

The first timing attempt (`scripts/ab_round15.py --aaa`,
hyperfine 3 runs / 1 warmup, blocked main-then-hoist per
fixture) is INVALID and is not cited: sibling reference
`aaa` jobs overlapped it, the main side itself ran +28–97%
above the clean round-14 values, and the same fixture flipped
sign with the sibling's schedule (libUE4 arm32: main
58,188.6 ms while a sibling reference `aaa` ran, hoist
31,936.9 ms after it finished, −45.1%). Its `aaa` leg is
preserved in `docs/benchmarks/raw/ab-round15-hoist.json` for
the record; only its `afl` leg is cited above.

The re-measurement (`scripts/ab_round15_pairs.py`) runs
main/hoist as alternating single-run pairs with the order
swapped each pair, so a sibling job starting mid-run hits
both sides of a pair roughly equally; the median per-pair
delta is the measurement. Raw JSON:
`docs/benchmarks/raw/ab-round15-hoist-pairs.json` (load
0.51 at start, 1.47 at end).

| Fixture | Pairs | Median main | Median hoist | Median pair delta |
| ------- | ----- | ----------- | ------------ | ----------------- |
| libgame arm32 | 5 | 2,866.3 ms | 2,853.4 ms | −0.4% |
| libcocos arm32 | 5 | 11,277.8 ms | 12,696.1 ms | +9.9% |
| libUE4 arm32 | 5 | 35,440.2 ms | 33,113.8 ms | −6.6% |
| libgame arm64 (control) | 3 | 1,486.4 ms | 1,955.8 ms | +18.3% |
| libcocos arm64 (control) | 3 | 8,082.4 ms | 6,855.7 ms | −14.5% |
| libUE4 arm64 (control) | 3 | 17,856.9 ms | 18,322.0 ms | +5.3% |

Per-pair deltas (arm32): libgame +10.4 / −8.7 / −0.4 / +26.1 /
−1.5; libcocos +9.9 / +2.3 / +29.4 / +23.0 / −3.3; libUE4 +0.5 /
−6.6 / +19.7 / −26.2 / −12.0. The arm64 controls are decisive:
the hoist cannot affect arm64 at all (expansion never runs
there), yet the "hoist" side reads +18.3% on libgame arm64
and −14.5% on libcocos arm64 — the noise floor on this shared
box is ±15–40% per pair, far above the hoist's theoretical
maximum (~5% of `aaa`: ~14,300 `cs_open`/`cs_close` pairs at
~10 µs each ≈ 143 ms of a 2,834 ms `aaa`, and the dominant
cost is the per-instruction `disasm_all` + `Vec` alloc in
`disassemble_one_short`, which the hoist does not touch).
The arm32 medians (−0.4% / +9.9% / −6.6%) all sit inside
that noise. Verdict: DROPPED — the hoist was reverted from
the main tree in full (the `_with` variant, its test, and the
core call site; `git diff` for both files shows no remaining
trace). A side benefit of the revert: the `_with` function
also drew a clippy `too_many_arguments` warning (8/7), which
the parity worker had flagged as left for its owner; the
revert removes it, and `cargo clippy -p r2anal -p r2core
--all-targets` is clean again. The real fix for the
+34–102% expansion cost would be in the per-instruction
decode path, which is out of scope for the benchmarks
worker. The prototype scripts stay (`scripts/ab_round15.py`,
`scripts/ab_round15_pairs.py`) so the measurement can be
repeated.

### Armeabi libUE4 headline, measured for the first time

The sixth fixture, never run in round 14. Runner:
`scripts/compare_bench.py` from the pristine worktree
(`target/bench15-main`), output
`docs/benchmarks/raw/compare_round15.json`. The first
attempt was killed by a VM restart (uptime reset, no OOM
evidence, as in rounds 8–10) during the reference `aaa`;
its early legs were also host-throttled (sha256 121 MiB/s
ours / 15 MiB/s ref, `rax2` startup 25.7 ms ours — vs 526 /
70 MiB/s and 1.3 ms on the re-run) and are not cited. The
re-run below started at load 1.56 in the post-restart quiet
window.

libUE4.so armeabi-v7a, 51,352,896 bytes, `.text` at 0x3d9d10:

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 / 3.4 | 8.5 / 15.5 |
| `r2 -q -c 'q'` | 20.8 / 11.3 | 5,375.8 / 210.3 |
| `rabin2 -I` | 19.0 / 7.5 | 1,216.2 / 63.4 |
| `rabin2 -s` | 18.7 / 7.5 | 1,182.7 / 63.5 |
| `rafind2 -x 7f454c46` | 65.0 / 5.0 | 416.3 / 16.4 |
| `rahash2 -a sha256` | 102.2 / 51.3 | 654.1 / 64.9 |
| `rahash2 -a md5` | 207.6 / 51.3 | 297.0 / 64.9 |
| `r2 pd 20000 @ .text` | 87.2 / 18.1 (20,000 lines) | 5,315.1 / 219.0 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 33,566.9 / 96.9 | timeout > 600 s |

(Mean wall time ms / peak RSS MiB.) Ours finishes `aaa` in
33.6 s where the reference times out past 600 s: **> 17.8x**
(600,000 / 33,566.9). The reference's RSS was observed
climbing past 2.0 GiB when the timeout killed it. Every
other leg is also faster and lighter than the reference;
the fast-leg values agree with round 13 within a few
percent (e.g. `pd` 87.2 vs 84.8 ms, sha256 102.2 vs
107.3 ms), so the throttling that hit the killed attempt
had cleared by the re-run.

Shared legs (same run):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.3 ms (159,800 insn/s) | 16.7 ms (59,788 insn/s) |
| `rasm2 -d`, 1,000 NOPs arm32 | 3.4 ms (293,500 insn/s) | 12.8 ms (78,387 insn/s) |
| Hash sha256, 100 MiB buffer | 190.2 ms (525.8 MiB/s, RSS 102.4 MiB) | 1,430.2 ms (69.9 MiB/s, 115.8 MiB) |
| Hash md5, 100 MiB buffer | 443.6 ms (225.4 MiB/s, RSS 102.5 MiB) | 578.2 ms (172.9 MiB/s, 115.8 MiB) |

With this fixture measured, the six-fixture `aaa` headline
is now complete (other five rows carried forward from round
14, same tree): libgame arm64 100.6x, libgame arm32 ~56.8x
(clean value), libcocos arm64 50.8x, libcocos arm32 22.3x,
libUE4 arm64 > 32.1x, libUE4 arm32 **> 17.8x** (this round).

### Load guard, closed

`scripts/compare_bench.py` had no load guard while
`scripts/ab_round14.py` refused above 1-minute load 2.0 —
the gap round 14 flagged after both contamination incidents.
Closed with a shared helper, `scripts/bench_common.py`
(`check_load(limit=2.0, force=False)`: prints the load,
exits 3 on refusal; no environment-variable override, the
only escape hatch is an explicit `--force` flag).
`compare_bench.py` now takes `[--force]` and calls the guard
before any timed work; `ab_round14.py` was unified onto the
same helper (same limit, same message, same exit code).
Verified: refusal path exits 3 (`check_load(limit=0.0)`),
`--force` path proceeds, `compare_bench.py` usage path
unchanged, and both round-15 benchmark runs above passed
the guard (loads 0.49 / 0.51 at start).

### Where we are slower or heavier (round 15)

Nothing measured both-sides this round is slower or heavier
than the reference on the one fixture measured both-sides
(armeabi libUE4). The hoist timing is not a regression (the
hoist never landed); the round-14 notes on the other five
fixtures stand.

### Shared legs

- `rasm2 -d` NOP 1000: arm64 ours 6.6 ms (151,383 insn/s) vs ref
  31.4 ms (31,798 insn/s) — 4.8x; arm32 ours 2.8 ms (353,638
  insn/s) vs ref 12.0 ms (83,550 insn/s) — 4.2x. Both ref legs
  are startup-dominated (1,000 insns), so the ref times wobble
  between rounds (arm64 ref 17.7 ms in round 13, 31.4 ms here).
- `rahash2` sha256 on 100 MiB: ours 240.5 ms (415.8 MiB/s, RSS
  102.4 MiB) vs ref 1,870.1 ms (53.5 MiB/s, 115.9 MiB) — 7.8x.
  Both sides slower than round 13 (ours 197.4 ms, ref
  1,292.3 ms); no code changed on this path, so this is host
  load/frequency, not a regression.
- `rahash2` md5 on 100 MiB: ours 547.9 ms (182.5 MiB/s, RSS
  102.4 MiB) vs ref 833.1 ms (120.0 MiB/s, 115.9 MiB) — 1.5x.
  Same note as sha256 (round 13: ours 428.1 ms, ref 604.4 ms).

### Where we are slower or heavier (round 14)

Nothing real. Every clean leg is faster and lighter than the
reference. Two apparent exceptions are measurement artifacts,
not regressions: (a) the libgame-arm32 block of the compare
run (see the analysis note) — clean values from the expand A/B
put `aaa` at 2,833.8 ms / 16.2 MiB, ~56.8x faster than the
reference, and `pd` 20000 at 67.7 ms in round 13; (b) the
shared hash legs are slower than round 13 on BOTH sides
(sha256 ours 240.5 vs 197.4 ms, ref 1,870.1 vs 1,292.3 ms),
which is host load, not our code. Reference-side `r2 -q -c q`
on libgame arm64 also wobbled (1,073.2 ms vs 618.6 ms in round
13) — the reference legs are not immune to the same load.

## Measured 2026-12-04 (round 16, vs original 6.2.7)

The real expansion-cost fix, landed this round. Round 15
proved the dominant cost is the per-instruction `disasm_all`
+ `Vec` alloc in `disassemble_one_short`; this round replaces
it with `cs_disasm_iter` (one instruction, one `cs_insn`, no
window decode, no `Vec`), in `crates/arch/src/disasm.rs`,
plus the two corrections that change made necessary (below).
Worktrees: `target/bench16-main` (pristine HEAD 15c497f) and
`target/bench16-iter` (same tree + the fix), both removed
after the tables were written; raw JSONs preserved. The
machine is shared with the round-16 analysis and parity
workers throughout, and a VM restart hit mid-round (uptime
reset 05:21–05:22, no OOM evidence, as in rounds 8–10 and
15); the first pairs-A/B attempt died with it before writing
anything and was re-run clean. Every timing claim below is
qualified by how it was measured; the `afl` identity, sweep
dump identity, and RSS figures are the load-independent
parts.

### The fix, and the IT-block correction it needed

`Disassembler::disassemble_one` / `disassemble_one_short`
now call `cs.disasm_iter` instead of `cs.disasm_all` on a
16-byte window. Micro-benchmark (below): the decode path is
3.5–4.2x faster, and `one_short` is now essentially at
streaming speed, so no further persistent-iterator variant
was pursued (no headroom left to prove).

The raw change lost 2 functions on armeabi libUE4 (`aaa;afl`
41,932 -> 41,930) and 12 `blx` call sites in the sweep.
Root cause, proven with a raw-capstone probe: capstone
keeps Thumb IT-block state in the handle, and
`cs_disasm_iter` does not reset it between calls, so a
per-instruction decode sees the condition-suffixed mnemonic
(`it ne; mov r0, r1; blx #imm` decodes as `itt ne`,
`movne`, `blxne`) where the old per-window `disasm_all`
(which consumed the block inside the window) saw the plain
mnemonic. `classify_with_operands` did not recognize the
suffixed forms, so a conditional `blx` read as `Other` and
the sweep lost its target — and a conditional return
(`bx<cc>`, `pop<cc>` with pc, `mov<cc>` pc, lr, `ldr<cc>`
pc, [sp]) read as non-control-flow.

Two-part correction, both landed in the main tree:

1. `strip_arm_condition` in `short_from_capstone`: strip a
   trailing ARM condition code before classifying, with
   guards — only when the base classifies to a real type,
   single-letter bases excluded (`beq`/`bls`/`blo` are
   conditional branches, not `b` with a suffix; `bal` is the
   only `b`+suffix form), and `al` is not conditional (it
   always executes). The full `pd` path is untouched, so `pd`
   still prints the suffixed mnemonic as the reference does.
   Unit test `arm_it_condition_suffix_classifies_as_base`
   pins `movne`/`blxne`/`bxne`/`popne`/`ldrne`, the `bal`
   case, and the `beq`/`bls`/`movs`/`smlal` non-strip guards,
   plus a live Thumb decode of the libUE4 bytes at
   0x22f384a.
2. A `conditional` flag on `ShortInsn` (true when the strip
   fired, except `al`), and `arm_expand_calls` falls through
   on a conditional return/jump instead of breaking: a
   conditional return returns only when its condition holds,
   so the fall-through path is live and may hold calls. The
   strip alone, breaking at conditional returns, lost 19
   real functions on armeabi libUE4 (all ARM prologues,
   e.g. `stmfd sp!, {..., lr}` starts, whose only callers
   sit after a conditional return) — found by diffing the
   `afl` address sets and checking each lost start's bytes.
   Unit test `arm_expand_calls_falls_through_conditional_return`
   pins the walk on `it ne; bx lr; bl 0x1010; bx lr`.

### Micro-benchmark: decode path (final code)

`sweepbench` (`crates/anal/examples/sweepbench.rs` in the
worktrees only, not landed): on each arm32 fixture's
`.text`, median of 3 passes. `one_short` is the linear pass
calling `disassemble_one_short` per instruction (the exact
call the sweep and expansion make); `sweep` is
`r2anal::arm_calls_mode_aware` itself; `stream` is
`disassemble_tolerant_short` over the whole `.text`
(streaming upper bound, identical code both sides, used as
the load-calibration control). Run 2026-12-04 ~05:37 WIB,
load 1.28 at start.

| Fixture | Leg | Main | Iter | Speedup |
| ------- | --- | ---- | ---- | ------- |
| libgame arm32 (782,403 insns) | one_short | 1,749.8 ms (447,132 insn/s) | 421.0 ms (1,858,473 insn/s) | 4.2x |
| | sweep | 1,712.8 ms, 6,602 targets | 558.7 ms, 6,602 targets | 3.1x |
| | stream | 462.7 ms | 589.9 ms | load 1.27x on iter side |
| libcocos arm32 (2,897,262 insns) | one_short | 6,969.7 ms (415,695 insn/s) | 1,874.4 ms (1,545,706 insn/s) | 3.7x |
| | sweep | 8,195.5 ms, 20,774 targets | 1,797.6 ms, 20,774 targets | 4.6x |
| | stream | 1,877.0 ms | 1,923.0 ms | ~1.0 |
| libUE4 arm32 (10,701,476 insns) | one_short | 22,466.4 ms (476,332 insn/s) | 6,391.7 ms (1,674,283 insn/s) | 3.5x |
| | sweep | 22,631.0 ms, 37,562 targets | 6,194.7 ms, 37,562 targets | 3.7x |
| | stream | 4,900.4 ms | 4,784.8 ms | ~1.0 |

Sweep call targets agree on all three fixtures. (The
pre-strip variant measured the same legs in a clean window
at 4.3–4.9x one_short / 4.1–4.8x sweep; the strip adds one
suffix check per instruction, within noise of those
figures.)

### End-to-end pairs A/B (`aaa`, the proof)

`scripts/ab_round16_pairs.py` (generalized from round 15):
alternating single-run pairs, order swapped per pair, 5
pairs on the three armeabi fixtures, 3 pairs on the three
arm64 controls; load guard on (load 0.99 at start). Raw JSON:
`docs/benchmarks/raw/ab-round16-iter.json`.

| Fixture | Pairs | Median main | Median iter | Median pair delta |
| ------- | ----- | ----------- | ----------- | ----------------- |
| libgame arm32 | 5 | 3,132.9 ms | 861.7 ms | −71.9% (3.6x) |
| libcocos arm32 | 5 | 11,355.7 ms | 5,740.3 ms | −49.9% (2.0x) |
| libUE4 arm32 | 5 | 42,852.7 ms | 10,895.9 ms | −75.1% (3.9x) |
| libgame arm64 (control) | 3 | 2,031.9 ms | 2,084.8 ms | −8.7% |
| libcocos arm64 (control) | 3 | 10,250.8 ms | 10,133.2 ms | −1.4% |
| libUE4 arm64 (control) | 3 | 26,564.8 ms | 26,331.2 ms | −0.9% |

Per-pair deltas (arm32): libgame −68.4 / −71.1 / −71.9 /
−75.4 / −73.1; libcocos −46.3 / −51.9 / −49.1 / −51.0 /
−49.9; libUE4 −78.6 / −84.6 / −75.1 / −74.6 / −72.5 — every
pair negative, tight ranges, far outside the ±15–40%
noise floor the round-15 controls established. The arm64
controls are ~0 (−8.7% / −1.4% / −0.9%), as expected:
expansion never runs there, and `disassemble_one` also
feeds the `pd` path, so the arm64 `pd` legs in the compare
run below are the check that the full path is unaffected
(they are: `pd` 20000 is 19.9x / 46.1x / 59.7x faster than
the reference on the three arm64 fixtures, same as round
14 within load).

### `afl` identity, and the libUE4 verdict vs the reference

`aaa;afl` output, main vs iter (fixture copies under
`target/scratch-afl/`): byte-identical on five of six
fixtures — libgame arm64 9,511, libcocos arm64 73,295,
libUE4 arm64 133,307, libgame arm32 11,994, libcocos arm32
65,581 functions. Sweep call-site dumps
(`sweepbench dump`, every call site incl. mode) are
byte-identical on all three arm32 fixtures (libgame
73,567, libcocos 227,325, libUE4 442,907 lines).

Armeabi libUE4 differs: main 41,932 vs iter 41,940
functions (14 addresses: 3 main-only, 11 iter-only).
Arbitrated against the reference, not against round 15:
the GitHub differential artifact (run 47267491750,
reference 6.2.7 `aaa;afl`, 32,742 functions — the
reference finishes libUE4 `aaa` on GitHub, where it times
out locally) gives address-set agreement main 28,705
in-ref / symdiff 17,264 vs iter 28,710 in-ref / symdiff
17,262. Of the 14 disputed addresses, 8 iter-only ones are
in the reference (0x022ed010, 0x022ede50, 0x022edf08,
0x022edfc0, 0x022ef210, 0x0232c534, 0x023799e4,
0x02384668), 3 main-only ones are (0x022edea4,
0x022edf5c, 0x022ee014), and 3 iter-only ones are not
(0x00c53e6e, 0x024da4a8, 0x025181e4). Net: no regression
vs the reference, +5 in-ref, symdiff −2. The artifact's
own rust side (round-15 code) is address-identical to the
local main (symdiff 0), which validates the comparison.

Caveat: `aaa;afl` on armeabi libUE4 is not deterministic
at the ±1 level even for the same binary — the main binary
gave 41,932 functions twice and 41,933 once (the
0x023842b8/0x02384668 boundary flips; likely HashSet
iteration order). Byte-identity on this fixture is
therefore not a stable criterion; the reference comparison
above is the arbiter.

### Analysis (`r2 -q -c 'aaa; q'`)

Full head-to-head vs the reference on the iter worktree
(HEAD 15c497f + the fix; `target/bench16-iter`), run
2026-12-04 05:42–06:39 WIB: `python3
target/bench16-iter/scripts/compare_bench.py
<all six fixtures>
/home/hatch/workspace/radare2-rust/docs/benchmarks/raw/compare_round16.json`.
Load 1.54 at start; a sibling reference `aaa;afl` job
overlapped part of the run (both sides slowed — see the
arm64 notes below). Raw JSON:
`docs/benchmarks/raw/compare_round16.json`.

| Fixture | Ours | Reference 6.2.7 | Speedup | Round 15 |
| ------- | ---- | --------------- | ------- | -------- |
| libgame arm64 | 1,447.6 ms / 37.2 MiB | 130,244.2 ms | 90.0x | 100.6x |
| libcocos arm64 | 10,861.3 ms / 158.2 MiB | 549,883.8 ms | 50.6x | 50.8x |
| libUE4 arm64 | 26,220.9 ms / 386.7 MiB | timeout > 600 s | > 22.9x | > 32.1x |
| libgame arm32 | 1,242.8 ms / 16.7 MiB | 125,812.6 ms | 101.2x | ~56.8x |
| libcocos arm32 | 7,861.6 ms / 102.5 MiB | 335,298.9 ms | 42.7x | 22.3x |
| libUE4 arm32 | 11,555.2 ms / 96.9 MiB | timeout > 600 s | > 51.9x | > 17.8x |

The arm32 ratios roughly doubled — that is the fix
(libgame arm32 2,833.8 ms clean in round 14 -> 861.7 ms
pairs median here; libcocos arm32 11,051.8 ms -> 5,740.3
ms; libUE4 arm32 33,566.9 ms -> 10,895.9 ms). The two
arm64 ratios that fell are load/reference variation, not
the fix: libgame arm64 ours is actually faster than round
14 (1,447.6 vs 1,533.5 ms) while the reference ran faster
(130.2 s vs 154.2 s); libUE4 arm64 ours ran slower under
load (26.2 s vs 18.7 s round 14) while the pairs A/B arm64
controls show ~0 change from the fix, and libcocos arm64
moved +43% on BOTH sides vs round 14 (ours 10,861.3 vs
7,582.7 ms, ref 549.9 s vs 385.0 s) with the ratio flat
at 50.6x vs 50.8x.

### Per-fixture tables (mean wall time, ms / peak RSS, MiB)

libgame arm64 (5,390,120 bytes, `.text` at 0xe13a0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 / 3.3 | 7.9 / 15.6 |
| `r2 -q -c 'q'` | 6.1 / 8.4 | 639.4 / 73.2 |
| `rabin2 -I` | 4.7 / 4.7 | 103.7 / 33.7 |
| `rabin2 -s` | 5.5 / 4.7 | 112.6 / 33.9 |
| `rafind2 -x 7f454c46` | 7.9 / 5.0 | 48.9 / 16.5 |
| `rahash2 -a sha256` | 11.2 / 7.6 | 113.5 / 21.0 |
| `rahash2 -a md5` | 43.0 / 7.6 | 38.3 / 21.0 |
| `r2 pd 20000 @ .text` | 64.5 / 16.9 (20,000 lines) | 1,285.7 / 79.6 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 1,447.6 / 37.2 | 130,244.2 |

libcocos arm64 (44,068,480 bytes, `.text` at 0x19a1880):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 / 3.3 | 9.9 / 15.6 |
| `r2 -q -c 'q'` | 303.4 / 71.8 | 25,683.1 / 575.9 |
| `rabin2 -I` | 276.5 / 68.2 | 3,210.1 / 265.9 |
| `rabin2 -s` | 332.0 / 68.1 | 3,681.8 / 266.0 |
| `rafind2 -x 7f454c46` | 55.7 / 5.0 | 510.8 / 16.5 |
| `rahash2 -a sha256` | 118.4 / 44.4 | 743.7 / 57.9 |
| `rahash2 -a md5` | 259.9 / 44.4 | 359.2 / 57.9 |
| `r2 pd 20000 @ .text` | 401.1 / 71.8 (20,000 lines) | 18,498.2 / 584.2 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 10,861.3 / 158.2 | 549,883.8 |

libUE4 arm64 (74,162,088 bytes, `.text` at 0xbef8c0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 2.5 / 3.3 | 21.4 / 15.6 |
| `r2 -q -c 'q'` | 36.7 / 19.4 | 6,379.1 / 219.8 |
| `rabin2 -I` | 32.3 / 15.5 | 1,053.4 / 64.6 |
| `rabin2 -s` | 24.0 / 15.5 | 1,116.3 / 64.6 |
| `rafind2 -x 7f454c46` | 97.4 / 5.0 | 768.9 / 16.5 |
| `rahash2 -a sha256` | 180.6 / 73.0 | 1,243.4 / 86.7 |
| `rahash2 -a md5` | 413.2 / 73.0 | 576.8 / 86.6 |
| `r2 pd 20000 @ .text` | 122.9 / 31.7 (20,000 lines) | 7,339.3 / 227.4 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 26,220.9 / 386.7 | timeout > 600 s |

libgame arm32 (3,838,572 bytes, `.text` at 0x6b728):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.1 / 3.4 | 11.8 / 15.6 |
| `r2 -q -c 'q'` | 7.6 / 8.5 | 620.8 / 51.6 |
| `rabin2 -I` | 8.8 / 4.7 | 218.8 / 39.0 |
| `rabin2 -s` | 13.4 / 4.7 | 241.0 / 39.1 |
| `rafind2 -x 7f454c46` | 6.0 / 5.0 | 50.1 / 16.4 |
| `rahash2 -a sha256` | 11.1 / 6.0 | 86.8 / 19.6 |
| `rahash2 -a md5` | 22.7 / 6.1 | 42.3 / 19.5 |
| `r2 pd 20000 @ .text` | 58.3 / 14.8 (20,000 lines) | 1,824.4 / 59.5 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 1,242.8 / 16.7 | 125,812.6 |

libcocos arm32 (30,374,288 bytes, `.text` at 0xea1b40):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 5.5 / 3.6 | 25.0 / 15.6 |
| `r2 -q -c 'q'` | 327.3 / 65.6 | 16,838.5 / 561.4 |
| `rabin2 -I` | 322.7 / 62.0 | 3,682.3 / 322.9 |
| `rabin2 -s` | 357.8 / 62.0 | 4,302.9 / 322.9 |
| `rafind2 -x 7f454c46` | 51.1 / 5.0 | 321.7 / 16.5 |
| `rahash2 -a sha256` | 91.2 / 31.3 | 514.9 / 44.9 |
| `rahash2 -a md5` | 169.6 / 31.3 | 270.0 / 44.9 |
| `r2 pd 20000 @ .text` | 334.6 / 65.7 (20,000 lines) | 18,299.4 / 568.6 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 7,861.6 / 102.5 | 335,298.9 |

libUE4 arm32 (51,352,896 bytes, `.text` at 0x3d9d10):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.6 / 3.2 | 10.3 / 15.6 |
| `r2 -q -c 'q'` | 27.9 / 11.4 | 7,005.1 / 210.4 |
| `rabin2 -I` | 17.3 / 7.5 | 1,808.6 / 63.4 |
| `rabin2 -s` | 20.7 / 7.4 | 1,679.1 / 63.5 |
| `rafind2 -x 7f454c46` | 74.7 / 5.1 | 530.7 / 16.4 |
| `rahash2 -a sha256` | 123.7 / 51.3 | 916.1 / 64.9 |
| `rahash2 -a md5` | 274.6 / 51.3 | 413.5 / 64.9 |
| `r2 pd 20000 @ .text` | 57.7 / 18.3 (20,000 lines) | 7,665.2 / 219.7 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 11,555.2 / 96.9 | timeout > 600 s |

### Shared legs (same run)

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.8 ms | 16.9 ms |
| `rasm2 -d`, 1,000 NOPs arm32 | 3.5 ms | 13.8 ms |
| Hash sha256, 100 MiB buffer | 246.7 ms (405 MiB/s, RSS 102.4 MiB) | 1,333.1 ms (75 MiB/s, 115.9 MiB) |
| Hash md5, 100 MiB buffer | 442.3 ms (226 MiB/s, RSS 102.4 MiB) | 715.0 ms (140 MiB/s, 115.9 MiB) |

### Where we are slower or heavier (round 16)

One leg, and it is noise: `rahash2 -a md5` on libgame
arm64, ours 43.0 ms vs ref 38.3 ms. The file is 5.4 MB,
so the leg is startup-dominated (~24 ms of hashing plus
~15 ms of process startup on each side); round 14 had the
same leg at ours 28.1 ms vs ref 46.1 ms — both sides wobble
±15 ms between rounds. Nothing in this round's change
touches hashing or startup, and ours is still 3x lighter
(RSS 7.6 vs 21.0 MiB). The `pd` line counts differ as in
every round (ours 20,000 vs ref 20,002–22,892) — the
reference counts `pd` lines differently, not a
regression. Everything else measured is faster and lighter
than the reference; the two arm64 `aaa` ratios that fell
vs round 15 are load/reference variation, explained above,
not the fix (the pairs A/B arm64 controls are ~0).


## Measured 2026-12-04 (round 17, vs original 6.2.7)

Re-measurement at HEAD 4831ae1 (round-16 final; no
benchmark-relevant code changed since round 16, so this round is
a pure re-measurement). Worktree `target/bench17` (detached HEAD
4831ae1), release build 9m 39s with `CARGO_BUILD_JOBS=2`, 0
warnings; worktree removed after the tables were written. Runner:
`scripts/compare_bench.py` (same method as earlier rounds:
hyperfine 2.0.0 mean, fixture copies in a workspace scratch dir,
reference with `LD_LIBRARY_PATH` on its `lib` dir; reference
`aaa` run once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round17.json`.

Load warning — read this round in two parts. The full compare
run (2026-12-04 07:15–08:31 WIB) ran while sibling round-17
jobs spiked the 1-minute load to 5–9 (two concurrent reference
`aaa` processes observed at 08:12, 0.9–1.6 GiB RSS each), and
three ours-`aaa` legs plus two reference-`aaa` legs came back
far off their round-16 values. The first attempt was also
killed by a VM restart at 07:15 (uptime reset, no OOM
evidence, as in rounds 8–10, 15, 16) after only the shared
legs, and was re-run from scratch. Every contaminated `aaa`
leg was therefore re-measured in a quiet window (load
0.94–1.34 at leg start) with `target/rerun17.py` (saved as
`scripts/rerun17_aaa.py`): hyperfine mean of 3 runs ours,
reference once under a timeout, each leg appended to
`docs/benchmarks/raw/rerun17-aaa.json` as it finished. The
quiet re-run is the headline; the loaded compare values are
kept alongside so the contamination is visible, not hidden.
The search legs were likewise re-run clean (load 0.20) with
`target/rerun17_search.py` (saved as
`scripts/rerun17_search.py`):
`docs/benchmarks/raw/rerun17-search.json`.

### Analysis (`r2 -q -c 'aaa; q'`) — quiet re-run is the headline

| Fixture | Ours (quiet) | Reference (quiet) | Speedup | Ours (loaded compare) | Ref (loaded compare) | Round 16 |
| ------- | ------------ | ----------------- | ------- | --------------------- | -------------------- | -------- |
| libgame arm64 | 1,406.4 ms / 37.3 MiB | 101,578.3 ms | 72.2x | 1,371.0 ms / 37.3 MiB | 213,826.8 ms | 90.0x |
| libgame arm32 | 807.8 ms / 16.9 MiB | 89,270.8 ms | 110.5x | 2,933.5 ms / 16.9 MiB | timeout > 300 s | 101.2x |
| libcocos arm64 | 6,985.6 ms / 158.6 MiB | 400,002.8 ms | 57.3x | 10,136.3 ms / 158.2 MiB | timeout > 600 s | 50.6x |
| libcocos arm32 | 5,807.6 ms / 104.1 MiB | 226,742.3 ms | 39.0x | 8,231.0 ms / 104.0 MiB | 499,932.9 ms | 42.7x |
| libUE4 arm64 | 18,476.4 ms / 386.9 MiB | timeout > 600 s | > 32.5x | 40,333.7 ms / 386.6 MiB | timeout > 600 s | > 22.9x |
| libUE4 arm32 | 8,385.7 ms / 97.0 MiB | timeout > 600 s | > 71.5x | 30,571.8 ms / 96.8 MiB | timeout > 600 s | > 51.9x |

No regression anywhere: in the quiet window ours is at or
below the round-16 compare value on every fixture
(libgame arm64 1,406 vs 1,448 ms; libcocos arm64 6,986 vs
10,861; libUE4 arm64 18,476 vs 26,221; libgame arm32 808 vs
1,243; libcocos arm32 5,808 vs 7,862; libUE4 arm32 8,386 vs
11,555), and the arm32 figures line up with the round-16
pairs-A/B medians (862 / 5,740 / 10,896 ms — libUE4 arm32
is 23% below its pairs median, which is window variation on
identical code, not a code change). The reference moved the
same direction in the quiet window (libgame arm64 101.6 s
vs 130.2 s round 16; libcocos arm64 400.0 s vs 549.9 s;
libcocos arm32 226.7 s vs 335.3 s), so the ratios moved both
ways and should not be read as a trend: the reference's own
single-run `aaa` time swings ±40% between windows. Peak RSS
is the load-independent check and it is flat vs round 16
on all six fixtures (37.3 / 158.6 / 386.9 / 16.9 / 104.1 /
97.0 MiB vs 37.2 / 158.2 / 386.7 / 16.7 / 102.5 / 96.9).

The two reference timeouts in the loaded run are load
artifacts, not real changes: libgame arm32 finished in
89.3 s and libcocos arm64 in 400.0 s in the quiet re-run,
both faster than round 16. The loaded compare's ours-`aaa`
inflations (+54% libUE4 arm64, +136% libgame arm32, +165%
libUE4 arm32) all vanished in the quiet window.

### Per-fixture tables (loaded compare run, mean wall time ms / peak RSS MiB)

`aaa` rows below are the quiet re-run values (the loaded
compare values are in the Analysis table above). The fast
legs ran under load 0.9–9, so their absolute times are
upper bounds; the within-leg ours-vs-reference ratios and
the RSS figures are the stable comparison. Search rows show
the loaded compare value with the clean re-run value after
it (see the Search section).

libgame arm64 (5,390,120 bytes, `.text` at 0xe13a0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.3 | 8.6 / 15.6 |
| `r2 -q -c 'q'` | 11.6 / 8.5 | 635.2 / 73.2 |
| `rabin2 -I` | 5.0 / 4.7 | 96.4 / 33.7 |
| `rabin2 -s` | 6.3 / 4.8 | 128.7 / 33.8 |
| `rafind2 -x 7f454c46` | 9.0 / 4.9 (clean 9.8 / 4.9) | 49.1 / 16.5 (clean 48.3 / 16.4) |
| `rahash2 -a sha256` | 10.5 / 7.7 | 74.9 / 21.0 |
| `rahash2 -a md5` | 23.4 / 7.6 | 40.1 / 21.0 |
| `r2 pd 20000 @ .text` | 58.1 / 17.0 (20,000 lines) | 1,227.9 / 79.6 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 1,406.4 / 37.3 (quiet) | 101,578.3 (quiet) |

libcocos arm64 (44,068,480 bytes, `.text` at 0x19a1880):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 10.3 / 3.4 | 34.8 / 15.6 |
| `r2 -q -c 'q'` | 542.1 / 71.8 | 37,557.2 / 573.5 |
| `rabin2 -I` | 532.1 / 68.2 | 5,424.5 / 265.8 |
| `rabin2 -s` | 601.8 / 68.2 | 6,497.9 / 265.8 |
| `rafind2 -x 7f454c46` | 119.1 / 5.0 (clean 44.5 / 4.9) | 694.2 / 16.5 (clean 328.8 / 16.4) |
| `rahash2 -a sha256` | 198.9 / 44.5 | 1,400.7 / 57.8 |
| `rahash2 -a md5` | 379.6 / 44.5 | 573.1 / 57.9 |
| `r2 pd 20000 @ .text` | 433.0 / 71.9 (20,000 lines) | 20,721.5 / 584.3 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 6,985.6 / 158.6 (quiet) | 400,002.8 (quiet) |

libUE4 arm64 (74,162,088 bytes, `.text` at 0xbef8c0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.6 / 3.5 | 29.7 / 15.6 |
| `r2 -q -c 'q'` | 126.8 / 19.4 | 10,412.8 / 219.5 |
| `rabin2 -I` | 57.2 / 15.6 | 2,094.9 / 64.3 |
| `rabin2 -s` | 148.9 / 15.5 | 1,786.9 / 64.5 |
| `rafind2 -x 7f454c46` | 137.2 / 4.9 (clean 74.7 / 4.9) | 926.6 / 16.4 (clean 583.1 / 16.5) |
| `rahash2 -a sha256` | 181.2 / 73.3 | 1,463.3 / 86.6 |
| `rahash2 -a md5` | 434.4 / 73.3 | 870.6 / 86.5 |
| `r2 pd 20000 @ .text` | 200.1 / 31.7 (20,000 lines) | 8,638.8 / 227.4 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 18,476.4 / 386.9 (quiet) | timeout > 600 s |

libgame arm32 (3,838,572 bytes, `.text` at 0x6b728):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.0 / 3.4 | 126.2 / 15.5 |
| `r2 -q -c 'q'` | 75.1 / 8.6 | 2,884.1 / 51.6 |
| `rabin2 -I` | 79.4 / 4.9 | 1,151.6 / 39.0 |
| `rabin2 -s` | 66.4 / 4.9 | 1,071.1 / 39.1 |
| `rafind2 -x 7f454c46` | 50.6 / 4.9 (clean 7.0 / 5.0) | 212.4 / 16.4 (clean 37.8 / 16.5) |
| `rahash2 -a sha256` | 51.7 / 6.1 | 386.0 / 19.5 |
| `rahash2 -a md5` | 106.5 / 6.1 | 129.5 / 19.5 |
| `r2 pd 20000 @ .text` | 191.1 / 14.8 (20,000 lines) | 4,418.4 / 59.5 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 807.8 / 16.9 (quiet) | 89,270.8 (quiet) |

libcocos arm32 (30,374,288 bytes, `.text` at 0xea1b40):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 0.5 / 3.3 | 18.3 / 15.6 |
| `r2 -q -c 'q'` | 755.1 / 65.7 | 45,659.2 / 560.0 |
| `rabin2 -I` | 333.0 / 62.1 | 3,979.8 / 322.9 |
| `rabin2 -s` | 384.8 / 62.1 | 6,313.0 / 322.9 |
| `rafind2 -x 7f454c46` | 72.8 / 4.9 (clean 30.5 / 5.0) | 342.1 / 16.4 (clean 233.7 / 16.5) |
| `rahash2 -a sha256` | 76.8 / 31.5 | 523.3 / 44.9 |
| `rahash2 -a md5` | 167.6 / 31.5 | 248.0 / 44.9 |
| `r2 pd 20000 @ .text` | 333.0 / 65.6 (20,000 lines) | 18,287.7 / 568.7 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 5,807.6 / 104.1 (quiet) | 226,742.3 (quiet) |

libUE4 arm32 (51,352,896 bytes, `.text` at 0x3d9d10):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 / 3.4 | 15.3 / 15.6 |
| `r2 -q -c 'q'` | 30.5 / 11.5 | 7,356.1 / 210.4 |
| `rabin2 -I` | 19.2 / 7.6 | 1,755.8 / 63.4 |
| `rabin2 -s` | 21.9 / 7.6 | 1,659.6 / 63.4 |
| `rafind2 -x 7f454c46` | 76.1 / 5.0 (clean 52.3 / 5.0) | 516.5 / 16.5 (clean 387.6 / 16.5) |
| `rahash2 -a sha256` | 132.0 / 51.5 | 964.7 / 64.9 |
| `rahash2 -a md5` | 298.8 / 51.5 | 404.6 / 64.9 |
| `r2 pd 20000 @ .text` | 55.1 / 18.3 (20,000 lines) | 8,665.1 / 218.9 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 8,385.7 / 97.0 (quiet) | timeout > 600 s |

The `rax2` legs on libcocos arm64 (ours 10.3 ms, ref 34.8
ms) and libgame arm32 (ref 126.2 ms) and the libgame-arm32
fast legs generally (ours 50–79 ms where round 16 measured
5–8 ms) are the load spikes, not the binaries: the same
legs re-run clean are back to 0.5–1.3 ms / 7–19 ms, and the
reference moved the same direction on every one. The `pd`
line counts differ as in every round (ours 20,000 vs ref
20,002–22,892) — the reference counts `pd` lines
differently, not a regression.

### Search (`rafind2 -x 7f454c46`) — clean re-run, load 0.20

| Fixture | Ours | Reference | Speedup |
| ------- | ---- | --------- | ------- |
| libgame arm64 | 9.8 ms / 4.9 MiB | 48.3 ms / 16.4 MiB | 4.9x |
| libcocos arm64 | 44.5 ms / 4.9 MiB | 328.8 ms / 16.4 MiB | 7.4x |
| libUE4 arm64 | 74.7 ms / 4.9 MiB | 583.1 ms / 16.5 MiB | 7.8x |
| libgame arm32 | 7.0 ms / 5.0 MiB | 37.8 ms / 16.5 MiB | 5.4x |
| libcocos arm32 | 30.5 ms / 5.0 MiB | 233.7 ms / 16.5 MiB | 7.7x |
| libUE4 arm32 | 52.3 ms / 5.0 MiB | 387.6 ms / 16.5 MiB | 7.4x |

Search is faster and 3.3x lighter than the reference on
all six fixtures. The loaded compare run had the same
direction everywhere (ours 50.6–137.2 ms vs ref
212.4–926.6 ms) but inflated absolute times on both sides;
the clean values above replace it. The round-16 note about
armeabi-libcocos search time (round 8: ours 258.4 ms vs
ref 228.3 ms) is now rebutted both-sides: 30.5 ms vs
233.7 ms.

### Shared legs (same compare run as the per-fixture tables)

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.7 ms (148,275 insn/s) | 15.9 ms (62,942 insn/s) |
| `rasm2 -d`, 1,000 NOPs arm32 | 3.8 ms (266,384 insn/s) | 12.6 ms (79,177 insn/s) |
| Hash sha256, 100 MiB buffer | 208.5 ms (479.6 MiB/s, RSS 102.5 MiB) | 1,350.1 ms (74.1 MiB/s, 115.8 MiB) |
| Hash md5, 100 MiB buffer | 432.8 ms (231.0 MiB/s, RSS 102.5 MiB) | 577.9 ms (173.0 MiB/s, 115.9 MiB) |

### `afl` identity vs the round-16 differential outputs

`aaa;afl` with the worktree binary (fixture copies under
`target/scratch-afl17/`), diffed byte-for-byte against the
saved round-16 differential outputs in
`target/r2diff-ref16-diff/*/rust-r2_aaa;afl.txt`:
byte-identical on five of six fixtures — libgame arm64
9,511, libcocos arm64 73,295, libUE4 arm64 133,307,
libgame arm32 11,707, libcocos arm32 65,594 functions.
Armeabi libUE4 differs by exactly one address, the known
nondeterministic flip documented in round 16: this run
has 41,132 functions including 0x023842b8, the saved
round-16 run has 41,131 without it (round 16's own main
binary gave 41,932 twice and 41,933 once on the same
fixture). No regression.

Note on the counts vs the round-16 benchmarks section: the
arm32 counts there (11,994 / 65,581 / 41,940) came from
the round-16 iter worktree (HEAD 15c497f + the fix only);
HEAD 4831ae1 also carries the round-16 analysis work
(ThumbScan, exact sweep), and the differential outputs
already had these counts (11,707 / 65,594 / 41,131) — the
difference is round 16's own analysis change, not a
round-17 change.

### Where we are slower or heavier (round 17)

Nothing measured both-sides in a quiet window is slower or
heavier than the reference on any fixture: the one noisy
leg from round 16 (`rahash2 -a md5` on libgame arm64,
ours 43.0 ms vs ref 38.3 ms) measures 23.4 ms vs 40.1 ms
this round, and search on armeabi libcocos is 30.5 ms vs
233.7 ms. `rahash2` RSS on the 100 MiB buffer is unchanged
at 102.5 MiB (ours) vs 115.8–115.9 MiB (reference): it
reads the whole buffer, still out of scope. The loaded
compare run has no ours-slower leg either — every leg is
faster and lighter on our side; only the absolute times
are inflated by load.

### Open items carried forward

- The round-13 open costs — arm32 recursive-expansion
  (+34–102%) and capstone 0.14 decode (+21–60% arm64) —
  show no remaining gap in this re-measurement: the same
  code measures at or below round 16 on every fixture in
  the quiet window, and the round-16 streaming fix is what
  recovered the arm32 cost (pairs A/B −50–75%). The
  capstone cost lives inside capstone's bundled C library
  and this re-measurement cannot separate it from window
  variation either way; no new evidence for or against it.
- The reference's own `aaa` time is the least stable
  number in the whole comparison: single-run values swung
  89–214 s (libgame), 227–500 s (libcocos) across rounds
  and windows. Headline ratios inherit that swing; the
  load-independent facts are the RSS figures and the
  `afl` identity above.

## Measured 2026-12-04 (round 18, vs original 6.2.7)

Re-measurement at HEAD 08b6232 (round-17 final: no
benchmark-relevant code changed since round 17, but the
round-17 analysis work landed between the round-17
measurement HEAD 4831ae1 and this HEAD — and it shows up
below as a real arm32 `aaa` regression). Worktree
`target/bench18` (detached HEAD 08b6232), release build
12m 20s with `CARGO_BUILD_JOBS=2`, 1 pre-existing
manifest warning (unused dependency `sha2` in r2crypto);
worktree removed after the tables were written. Runner:
`scripts/compare_bench.py` (same method as earlier rounds:
hyperfine 2.0.0 mean, fixture copies in a workspace scratch
dir, reference with `LD_LIBRARY_PATH` on its `lib` dir;
reference `aaa` run once under a timeout). Raw JSON:
`docs/benchmarks/raw/compare_round18.json`.

Load warning — read this round in two parts, as in round
17. The full compare run (2026-12-04 10:13–11:25 UTC) ran
while sibling round-18 jobs kept the box memory-pressured
(447 MiB swapped at 10:20 UTC; two concurrent reference
`aaa` processes, 1.0–1.5 GiB RSS each, overlapped most of
the run), and the fast legs came back 3–9x inflated on
both sides. Every `aaa` leg, every search leg, and the
shared legs were therefore re-measured in a quiet window
(load 0.97–1.31 at leg start) with `scripts/rerun18_aaa.py`,
`scripts/rerun18_search.py`, and `scripts/rerun18_shared.py`
(same pattern as the round-17 rerun scripts): each leg
appended to `docs/benchmarks/raw/rerun18-aaa.json`,
`rerun18-search.json`, `rerun18-shared.json` as it
finished. The quiet re-run is the headline; the loaded
compare values are kept alongside so the contamination is
visible, not hidden. The two arm32 ours-`aaa` legs were
independently re-measured a second time after the rerun
(`docs/benchmarks/raw/rerun18-verify.json`) and reproduced
within 2–3% — the arm32 slowdown below is not a fluke
window.

### Analysis (`r2 -q -c 'aaa; q'`) — quiet re-run is the headline

| Fixture | Ours (quiet) | Reference (quiet) | Speedup | Ours (loaded compare) | Ref (loaded compare) | Round 17 quiet |
| ------- | ------------ | ----------------- | ------- | --------------------- | -------------------- | -------------- |
| libgame arm64 | 1,327.7 ms / 37.3 MiB | 97,845.3 ms | 73.7x | 3,827.3 ms / 37.1 MiB | 242,387.7 ms | 72.2x |
| libgame arm32 | 1,725.7 ms / 20.9 MiB | 85,877.0 ms | 49.8x | 3,794.4 ms / 20.8 MiB | 201,011.5 ms | 110.5x |
| libcocos arm64 | 6,901.7 ms / 158.6 MiB | 383,054.8 ms | 55.5x | 9,838.8 ms / 158.5 MiB | timeout > 600 s | 57.3x |
| libcocos arm32 | 11,515.5 ms / 132.3 MiB | 235,159.5 ms | 20.4x | 16,655.0 ms / 132.3 MiB | 254,160.9 ms | 39.0x |
| libUE4 arm64 | 17,550.2 ms / 387.0 MiB | timeout > 600 s | > 34.2x | 41,770.3 ms / 386.7 MiB | timeout > 600 s | > 32.5x |
| libUE4 arm32 | 15,137.7 ms / 137.3 MiB | timeout > 600 s | > 39.6x | 15,034.7 ms / 137.2 MiB | timeout > 600 s | > 71.5x |

The arm64 side is flat vs round 17 (libgame arm64
1,328 vs 1,406 ms, libcocos arm64 6,902 vs 6,986 ms,
libUE4 arm64 17,550 vs 18,476 ms; RSS flat to 0.1 MiB).
The arm32 side is a real regression: ours-`aaa` roughly
doubled on all three fixtures in the quiet window
(libgame arm32 808 -> 1,726 ms, libcocos arm32 5,808 ->
11,516 ms, libUE4 arm32 8,386 -> 15,138 ms) and peak RSS
rose with it (16.9 -> 20.9, 104.1 -> 132.3, 97.0 ->
137.3 MiB). The reference moved little in the same
window (libgame arm32 85.9 s vs 89.3 s round 17; libcocos
arm32 235.2 s vs 226.7 s), so the collapsed ratios
(110.5x -> 49.8x, 39.0x -> 20.4x, >71.5x -> >39.6x) are
ours, not the reference. The loaded compare agrees in
direction on every arm32 fixture (ours 3,794 / 16,655 /
15,035 ms), and the RSS figures agree between the two
runs to 0.1 MiB (20.8 / 132.3 / 137.2 loaded vs 20.9 /
132.3 / 137.3 quiet) — RSS is load-independent, so the
memory increase is confirmed, not a measurement artifact.
Cause: the round-17 analysis work between HEAD 4831ae1
and 08b6232 (function-boundary tightening with walk-back
and callee-saved checks) — the same change that moved the
arm32 function counts below. No benchmark-side code was
changed to chase it; the analysis worker owns the fix.
We are still faster than the reference everywhere, and
still lighter on RSS on every fixture (the reference
`aaa` RSS is not measured — it runs once under a timeout
— but every other reference leg is 3–4x heavier).

The loaded compare's libcocos-arm64 reference timeout
(> 600 s) is a load artifact, not a real change: it
finished in 383.1 s in the quiet re-run, faster than
round 16's 549.9 s.

### Per-fixture tables (loaded compare run, mean wall time ms / peak RSS MiB)

`aaa` rows below are the quiet re-run values (the loaded
compare values are in the Analysis table above). The fast
legs ran under load 0.4–9.3 and swap pressure, so their
absolute times are upper bounds; the within-leg
ours-vs-reference ratios and the RSS figures are the
stable comparison. Search rows show the loaded compare
value with the clean re-run value after it (see the
Search section).

libgame arm64 (5,390,120 bytes, `.text` at 0xe13a0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.3 | 16.5 / 15.6 |
| `r2 -q -c 'q'` | 2.4 / 8.5 | 1,892.5 / 73.1 |
| `rabin2 -I` | 45.3 / 4.8 | 331.2 / 33.7 |
| `rabin2 -s` | 34.3 / 4.8 | 336.7 / 33.8 |
| `rafind2 -x 7f454c46` | 19.3 / 5.0 (clean 8.0 / 5.0) | 329.7 / 16.5 (clean 48.4 / 16.4) |
| `rahash2 -a sha256` | 87.6 / 7.7 | 257.3 / 21.0 |
| `rahash2 -a md5` | 94.2 / 7.6 | 119.9 / 21.0 |
| `r2 pd 20000 @ .text` | 160.3 / 17.2 (20,000 lines) | 2,831.3 / 79.5 (20,063 lines) |
| `r2 -q -c 'aaa; q'` | 1,327.7 / 37.3 (quiet) | 97,845.3 (quiet) |

libcocos arm64 (44,068,480 bytes, `.text` at 0x19a1880):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 9.5 / 3.5 | 19.0 / 15.5 |
| `r2 -q -c 'q'` | 512.6 / 71.8 | 30,212.0 / 575.7 |
| `rabin2 -I` | 476.1 / 68.2 | 6,419.3 / 265.9 |
| `rabin2 -s` | 515.0 / 68.2 | 6,125.0 / 265.9 |
| `rafind2 -x 7f454c46` | 120.8 / 5.0 (clean 40.2 / 4.9) | 724.6 / 16.4 (clean 334.0 / 16.4) |
| `rahash2 -a sha256` | 156.7 / 44.5 | 1,412.8 / 57.9 |
| `rahash2 -a md5` | 383.2 / 44.5 | 560.5 / 57.9 |
| `r2 pd 20000 @ .text` | 552.9 / 71.9 (20,000 lines) | 33,028.4 / 580.5 (22,892 lines) |
| `r2 -q -c 'aaa; q'` | 6,901.7 / 158.6 (quiet) | 383,054.8 (quiet) |

libUE4 arm64 (74,162,088 bytes, `.text` at 0xbef8c0):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 15.1 / 3.5 | 84.1 / 15.6 |
| `r2 -q -c 'q'` | 148.3 / 19.5 | 37,929.4 / 219.6 |
| `rabin2 -I` | 66.7 / 15.6 | 3,851.1 / 64.4 |
| `rabin2 -s` | 70.5 / 15.5 | 5,776.8 / 64.7 |
| `rafind2 -x 7f454c46` | 404.2 / 4.9 (clean 67.3 / 4.9) | 3,030.1 / 16.4 (clean 575.7 / 16.5) |
| `rahash2 -a sha256` | 513.7 / 73.3 | 3,170.6 / 86.6 |
| `rahash2 -a md5` | 916.5 / 73.3 | 2,434.0 / 86.7 |
| `r2 pd 20000 @ .text` | 521.6 / 31.9 (20,000 lines) | 20,552.6 / 227.3 (20,002 lines) |
| `r2 -q -c 'aaa; q'` | 17,550.2 / 387.0 (quiet) | timeout > 600 s |

libgame arm32 (3,838,572 bytes, `.text` at 0x6b728):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 10.3 / 3.2 | 28.0 / 15.6 |
| `r2 -q -c 'q'` | 51.2 / 8.7 | 722.7 / 51.5 |
| `rabin2 -I` | 9.5 / 4.9 | 319.4 / 39.0 |
| `rabin2 -s` | 19.2 / 4.9 | 319.4 / 39.2 |
| `rafind2 -x 7f454c46` | 13.9 / 4.9 (clean 6.3 / 4.9) | 67.3 / 16.4 (clean 37.7 / 16.5) |
| `rahash2 -a sha256` | 11.7 / 6.2 | 73.8 / 19.5 |
| `rahash2 -a md5` | 23.8 / 6.1 | 47.0 / 19.5 |
| `r2 pd 20000 @ .text` | 35.9 / 15.0 (20,000 lines) | 1,955.4 / 59.5 (20,266 lines) |
| `r2 -q -c 'aaa; q'` | 1,725.7 / 20.9 (quiet) | 85,877.0 (quiet) |

libcocos arm32 (30,374,288 bytes, `.text` at 0xea1b40):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.3 / 3.5 | 28.1 / 15.6 |
| `r2 -q -c 'q'` | 479.9 / 65.7 | 23,384.0 / 561.4 |
| `rabin2 -I` | 303.5 / 62.1 | 3,749.3 / 322.9 |
| `rabin2 -s` | 381.9 / 62.0 | 4,163.8 / 322.8 |
| `rafind2 -x 7f454c46` | 40.4 / 4.9 (clean 29.8 / 5.0) | 315.3 / 16.4 (clean 228.5 / 16.4) |
| `rahash2 -a sha256` | 81.3 / 31.5 | 529.6 / 44.9 |
| `rahash2 -a md5` | 179.9 / 31.5 | 241.0 / 44.9 |
| `r2 pd 20000 @ .text` | 310.6 / 65.8 (20,000 lines) | 17,674.8 / 568.7 (21,935 lines) |
| `r2 -q -c 'aaa; q'` | 11,515.5 / 132.3 (quiet) | 235,159.5 (quiet) |

libUE4 arm32 (51,352,896 bytes, `.text` at 0x3d9d10):

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rax2 0x1000` | 1.2 / 3.3 | 8.3 / 15.6 |
| `r2 -q -c 'q'` | 17.3 / 11.6 | 5,047.3 / 210.5 |
| `rabin2 -I` | 19.4 / 7.6 | 1,191.2 / 63.5 |
| `rabin2 -s` | 19.8 / 7.6 | 1,232.5 / 63.5 |
| `rafind2 -x 7f454c46` | 50.4 / 4.9 (clean 49.3 / 4.9) | 403.1 / 16.4 (clean 379.7 / 16.5) |
| `rahash2 -a sha256` | 97.5 / 51.5 | 629.0 / 64.9 |
| `rahash2 -a md5` | 208.8 / 51.5 | 292.3 / 64.9 |
| `r2 pd 20000 @ .text` | 38.8 / 18.4 (20,000 lines) | 5,441.3 / 219.0 (20,031 lines) |
| `r2 -q -c 'aaa; q'` | 15,137.7 / 137.3 (quiet) | timeout > 600 s |

The `pd` line counts differ as in every round (ours
20,000 vs ref 20,002–22,892) — the reference counts `pd`
lines differently, not a regression. The libUE4-arm32
fast legs are the cleanest of the loaded run (they ran
after the sibling jobs finished); the libgame-arm64 and
libcocos legs carry the worst of the swap pressure, which
is why their `r2 -q -c 'q'` and `rabin2` reference legs
are 3–6x their round-16 values while ours on the same
legs moved less.

### Search (`rafind2 -x 7f454c46`) — clean re-run, load 1.02

| Fixture | Ours | Reference | Speedup |
| ------- | ---- | --------- | ------- |
| libgame arm64 | 8.0 ms / 5.0 MiB | 48.4 ms / 16.4 MiB | 6.0x |
| libcocos arm64 | 40.2 ms / 4.9 MiB | 334.0 ms / 16.4 MiB | 8.3x |
| libUE4 arm64 | 67.3 ms / 4.9 MiB | 575.7 ms / 16.5 MiB | 8.6x |
| libgame arm32 | 6.3 ms / 4.9 MiB | 37.7 ms / 16.5 MiB | 6.0x |
| libcocos arm32 | 29.8 ms / 5.0 MiB | 228.5 ms / 16.4 MiB | 7.7x |
| libUE4 arm32 | 49.3 ms / 4.9 MiB | 379.7 ms / 16.5 MiB | 7.7x |

Search is faster and 3.3x lighter than the reference on
all six fixtures, and faster than the round-17 clean
values on every fixture (ours 6.3–67.3 ms vs 7.0–74.7 ms;
the reference moved the same direction). The loaded
compare run had the same direction everywhere but
inflated absolute times on both sides; the clean values
above replace it.

### Shared legs (same compare run as the per-fixture tables)

Loaded compare values first, clean re-run after them —
the loaded shared legs ran at the very start of the
compare, under the worst of the swap pressure.

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.8 ms (146,553 insn/s) loaded; 7.3 ms (137,535 insn/s) clean | 61.4 ms (16,296 insn/s) loaded; 16.2 ms (61,686 insn/s) clean |
| `rasm2 -d`, 1,000 NOPs arm32 | 24.7 ms (40,521 insn/s) loaded; 4.1 ms (241,610 insn/s) clean | 36.0 ms (27,778 insn/s) loaded; 12.9 ms (77,233 insn/s) clean |
| Hash sha256, 100 MiB buffer | 499.7 ms (200.1 MiB/s, RSS 102.5 MiB) loaded; 288.8 ms (346.3 MiB/s, RSS 102.5 MiB) clean | 3,034.5 ms (33.0 MiB/s, 115.8 MiB) loaded; 1,275.6 ms (78.4 MiB/s, 115.9 MiB) clean |
| Hash md5, 100 MiB buffer | 898.5 ms (111.3 MiB/s, RSS 102.5 MiB) loaded; 411.4 ms (243.0 MiB/s, RSS 102.4 MiB) clean | 1,274.3 ms (78.5 MiB/s, 115.8 MiB) loaded; 580.9 ms (172.1 MiB/s, 115.9 MiB) clean |

The loaded rasm2-arm32 leg (ours 24.7 ms) and both loaded
hash legs are contamination, not the binaries: the clean
re-run puts them back at round-17 levels (arm32 4.1 vs
3.8 ms; sha256 288.8 vs 208.5 ms; md5 411.4 vs 432.8 ms).
The clean sha256 ours value (288.8 ms) is 38% above round
17's 208.5 ms on the same code path — one measurement, and
the reference moved the other way (1,275.6 vs 1,350.1 ms),
so it reads as window variation rather than a proven
regression; worth one more measurement next round, not a
claim either way.

### `afl` identity vs the round-17 outputs

`aaa;afl` with the worktree binary (outputs preserved in
`target/scratch-afl18/`, next round's baseline, like
`target/scratch-afl17/` was for this round), diffed
byte-for-byte against the round-17 outputs in
`target/scratch-afl17/`: byte-identical on the three
arm64 fixtures — libgame arm64 9,511, libcocos arm64
73,295, libUE4 arm64 133,307 functions. All three arm32
fixtures differ, and the differences are the round-17
analysis work, not noise:

| Fixture | Round 17 | Round 18 | Delta |
| ------- | -------- | -------- | ----- |
| libgame arm32 | 11,707 | 11,600 | −107 |
| libcocos arm32 | 65,594 | 60,043 | −5,551 |
| libUE4 arm32 | 41,132 | 46,686 | +5,554 |

Arbitrated against the reference `aaa;afl` address sets
(saved in `target/r2diff-ref16-diff/`; the round-18
reference outputs in `target/r2diff-ref18/` have
identical line counts on the two fixtures where the
reference finishes locally, so the baseline is stable):

- libgame arm32: symdiff 473 -> 614, a regression. Round
  18 lost 141 addresses, 124 of them in the reference
  (e.g. 0x0006bfd0, 0x000741a4 — the second halves of
  pairs the new code merges into one function), and
  gained 34, none in the reference. In-ref 11,376 ->
  11,252; only-ours 331 -> 348; only-ref 142 -> 266.
- libcocos arm32: symdiff 5,609 -> 3,164, a large
  improvement. Round 18 lost 5,583 addresses, 1,583 of
  them in the reference, but 4,000 of the lost ones were
  not in the reference (false positives removed), and
  gained 32, 30 in the reference. In-ref 60,052 ->
  58,499; only-ours 5,542 -> 1,544; only-ref 67 -> 1,620.
- libUE4 arm32: unarbitrated locally — the reference
  times out on it here (only the GitHub differential
  artifact has its 32,742-function `aaa;afl`). Round 18
  gained 10,161 addresses and lost 4,607 vs round 17.

Cross-check: the round-18 differential worker's own rust
`aaa;afl` outputs (`target/r2diff-ref18/*/rust-r2_aaa;afl.txt`)
are byte-identical to these worktree outputs on four of
six fixtures (all arm64 plus libUE4 arm32). They differ
on libgame arm32 (11,629 vs 11,600) and libcocos arm32
(64,506 vs 60,043) because that worker runs the main
checkout's `target/release/r2`, which was rebuilt at
10:58 UTC mid-round from a tree with uncommitted
round-18 analysis work — not from HEAD 08b6232. The
numbers above are the pinned-HEAD numbers; the
coordinator should treat the differential worker's rust
side on those two fixtures as a different (newer,
uncommitted) code state, not as a contradiction of this
round's benchmarks.

### Where we are slower or heavier (round 18)

The arm32 `aaa` regression above is the one that matters:
ours-`aaa` ~2.0–2.1x slower and 24–41% heavier in peak
RSS on all three armeabi fixtures (libgame 808 -> 1,726
ms, 16.9 -> 20.9 MiB; libcocos 5,808 -> 11,516 ms, 104.1
-> 132.3 MiB; libUE4 8,386 -> 15,138 ms, 97.0 -> 137.3
MiB), verified by an independent re-measurement within
2–3%. The arm64 side is flat, search is faster on every
fixture, and every other leg is faster and lighter than
the reference. The libgame-arm32 `afl` symdiff regression
(473 -> 614) is the same change's other face: the merge
behavior drops real functions the reference has. The
libcocos-arm32 `afl` symdiff improvement (5,609 -> 3,164)
is the same change's good face: it removes far more false
positives than real functions. Both faces come from the
round-17 analysis work; the analysis worker owns the
trade-off. No benchmark-side code was changed in this
round.

### Open items carried forward

- The arm32 `aaa` time/RSS regression and the
  libgame-arm32 `afl` symdiff regression (both from the
  round-17 function-boundary tightening) are the new open
  items; they need an analysis-side fix, not another
  re-measurement. The next round should re-measure arm32
  `aaa` first, before trusting any headline that includes
  it.
- The round-17 open item about the reference's unstable
  `aaa` time still stands: single-run values this round
  were 97.8 s (libgame arm64), 383.1 s (libcocos arm64),
  85.9 s (libgame arm32), 235.2 s (libcocos arm32) in the
  quiet window, vs 101.6 / 400.0 / 89.3 / 226.7 s in
  round 17's quiet window — the ratios inherit that
  ±10% swing. The load-independent facts are the RSS
  figures and the `afl` identity above.
- The clean sha256-100MiB ours value (288.8 ms vs 208.5
  ms round 17) is a watch item for one more measurement
  next round, not a claimed regression.

## Measured 2026-12-04 (round 19, vs original 6.2.7)

Re-measurement at HEAD ca6b67b plus the round-19 arm32 `aaa`
fix (below), worktrees `target/bench19` (fixed),
`target/bench19-old` (4831ae1, round-16 HEAD) and
`target/bench19-clean` (ca6b67b, no fix — the `afl` baseline for
the fix). Runner: `scripts/rerun19_aaa.py` (same method as round
18: hyperfine mean of 3 runs for ours, reference once under a
timeout, fixture copies in a workspace scratch dir, load guard
on). Raw JSON: `docs/benchmarks/raw/compare_round19.json`;
same-window old-vs-new A/B in
`docs/benchmarks/raw/ab19-aaa.json`; shared legs in
`docs/benchmarks/raw/rerun19-shared.json`. Worktrees removed
after the tables were written.

Load note — read the headline with the A/B beside it. The
headline run was split by a VM restart: the two libgame legs ran
before it (load 1.3–2.9, the `r2` legs visibly inflated — the
libgame-arm32 ours leg reads 1,638 ms against the A/B's clean
1,179 ms), the other four legs after it (load 1.06–1.60). The
reference single-run values moved the same way as every round
(115.2 / 390.1 / 111.6 / 231.2 s vs round 18's 97.8 / 383.1 /
85.9 / 235.2 s), so the ratios inherit that swing; the A/B
table below is the trustworthy evidence for the fix, the
headline table the recorded round numbers.

### The arm32 `aaa` regression — profiled and fixed

The walk-back/prologue tightening (780b97e) predates 4831ae1,
so it is NOT the delta: the only analysis change between
4831ae1 and 08b6232 is e6590e4, which added two new `aaa`
stages — `arm_aa_hints` (worklist over every symbol function)
and `arm_xref_targets` (full linear decode of every executable
LOAD segment) — and changed the sweep to ranged hints. Stage
profile (`R2_ANAL_TIMING=1`, worktree-only hook) before the
fix, under load ~5 (absolute times inflated ~2.5x — shares
are the signal):

| Stage | libgame arm32 | libcocos arm32 |
| ----- | ------------- | ------------- |
| arm_aa_hints (NEW r17) | 703 ms, 21,786 hints | 6,099 ms, 138,403 hints |
| arm_mode_hints (thumb scan) | 61 ms, 24,106 merged | 213 ms, 208,243 merged |
| arm_sweep | 1,225 ms | 2,993 ms |
| symbols_plt_seed | 75 ms | 5,175 ms |
| expand_arm_calls | 911 ms | 2,825 ms |
| shadowed_init_array | 13 ms | 1,687 ms |
| arm_xref_targets (NEW r17) | 2,007 ms, 1,084 targets | 9,712 ms, 84,095 targets |
| name_vtables | 270 ms | 588 ms |
| total analyze_all | 5,265 ms | 29,292 ms |

`arm_xref_targets` was the single biggest stage (38% / 33%).
It decoded the WHOLE executable LOAD segment (libgame 3.7 MiB,
libcocos 27.3 MiB, libUE4 ~51 MiB) with one capstone
`disasm_iter` call per instruction, but only records branches
sourced below `.text` (`addr < code_start`); everything decoded
past `.text` was thrown away. It also copied the whole file
(`all.to_vec()`, 30 MiB on libcocos, 74 MiB on libUE4) and held
it live through the scan — part of the +24–41% peak-RSS rise.

Fix (landed in the working tree, uncommitted — the coordinator
integrates it):

1. `crates/core/src/core.rs` `arm_xref_targets`: clamp each
   segment's scan to `code_start` (+16-byte overhang so an
   instruction straddling `.text` keeps its full decode window),
   and borrow the file slice instead of copying it. The recorded
   set is provably identical: the scan's state at an address
   depends only on hints/bytes at or below it, and no address at
   or past `code_start` ever records.
2. `crates/anal/src/lib.rs` `arm_walk`: create only the
   disassembler the walk uses (was: both ARM and Thumb capstone
   handles per call, one thrown away), and use `HashSet` instead
   of `BTreeSet` for the membership-only `walked`/`seen` sets (a
   BTreeSet pays a heap node allocation per insert; the walks
   insert millions of addresses on libcocos).

Post-fix stage profile (quiet window, load 0.6–0.8):

| Stage | libgame arm32 | libcocos arm32 |
| ----- | ------------- | ------------- |
| arm_aa_hints | 274.9 ms | 1,659.0 ms |
| arm_mode_hints | 13.0 ms | 85.1 ms |
| arm_sweep | 387.4 ms | 993.7 ms |
| symbols_plt_seed | 16.2 ms | 1,852.3 ms |
| expand_arm_calls | 306.6 ms | 1,141.4 ms |
| shadowed_init_array | 12.6 ms | 576.2 ms |
| arm_xref_targets | 57.3 ms (1,084 targets) | 2,795.1 ms (84,095 targets) |
| name_vtables | 46.8 ms | 297.0 ms |
| total analyze_all | 1,114.9 ms | 9,399.9 ms |

The xref stage fell 35x on libgame (2,007 -> 57 ms) and 3.5x on
libcocos (9,712 -> 2,795 ms); the target counts are unchanged
(1,084 / 84,095), as the proof requires.

### A/B: old (4831ae1) vs fixed (ca6b67b + fix), same window

Interleaved runs (`scripts/ab19_aaa.py`: old, new, old, new;
hyperfine mean of 3 per round; load 1.3–1.9). Means of the two
rounds:

| Fixture | Old 4831ae1 | Fixed ca6b67b | Delta | Round 16 | Round 18 |
| ------- | ----------- | ------------- | ----- | -------- | -------- |
| libgame arm32 | 868 ms / 17.0 MiB | 1,179 ms / 17.4 MiB | +36% / +2% | 808 / 16.9 | 1,726 / 20.9 |
| libcocos arm32 | 5,717 ms / 104.2 MiB | 9,668 ms / 103.3 MiB | +69% / −1% | 5,808 / 104.1 | 11,516 / 132.3 |
| libUE4 arm32 | 8,829 ms / 97.0 MiB | 8,974 ms / 98.8 MiB | +2% / +2% | 8,386 / 97.0 | 15,138 / 137.3 |
| libgame arm64 (control) | 1,473 ms / 37.3 MiB | 1,538 ms / 37.4 MiB | +4% / flat | 1,406 / 37.1 | 1,328 / 37.3 |

The fix recovered libUE4 arm32 fully (+2% vs round 16, was
+80%), libgame arm32 most of the way (1,726 -> 1,179 ms,
was +114%, now +46% vs round 16), and libcocos arm32
partially (11,516 -> 9,668 ms, was +98%, now +66% vs round
16). The peak-RSS regression is fully recovered on all three
fixtures (within 2% of round-16 values). The arm64 control is
flat, as the fix only touches ARM32 paths.

The remaining libcocos gap (+3,951 ms vs round 16) is the two
new round-17 stages themselves: `arm_aa_hints` 1,659 ms +
`arm_xref_targets` 2,795 ms, each a full decode pass over
`.text` / the pre-`.text` metadata at ~0.4–0.5 µs per
instruction via per-instruction `disasm_iter`. Cutting them
further needs a bulk decode (`cs_disasm` per hint-stable run)
in `arm_walk` and the xref scan — a bigger, riskier rewrite
than this round's provably-safe fixes; it is the round-20
open item, with the cost measured here.

### `afl` identity — fix preserves output byte-for-byte

`aaa; afl` with the fixed binary (`scripts/afl19.py`),
diffed byte-for-byte against the clean ca6b67b outputs
(`target/bench19-clean/target/scratch-afl19-clean/`):
IDENTICAL on all six fixtures — arm64 9,511 / 73,295 /
133,307 functions, arm32 11,629 / 60,068 / 46,698 functions.
The baseline matters: against round 18's 08b6232 outputs the
arm32 fixtures differ, but that delta is db03980 (round 18's
512-cap removal, already in ca6b67b — libgame arm32
11,600 -> 11,629), not this fix. Caveat for the coordinator:
the merged round-19 tree also carries the parity worker's
`bin/parse.rs` changes, which this proof does not cover; the
GitHub differential is the verdict for the merged tree.

### Analysis (`r2 -q -c 'aaa; q'`) — headline

| Fixture | Ours | Reference | Speedup | Round 18 |
| ------- | ---- | --------- | ------- | -------- |
| libgame arm64 | 1,472.7 ms / 37.5 MiB | 115,173.5 ms | 78.2x | 73.7x |
| libgame arm32 | 1,637.7 ms / 17.4 MiB | 111,649.4 ms | 68.2x | 49.8x |
| libcocos arm64 | 7,905.1 ms / 158.5 MiB | 390,051.9 ms | 49.3x | 55.5x |
| libcocos arm32 | 9,483.1 ms / 103.3 MiB | 231,231.4 ms | 24.4x | 20.4x |
| libUE4 arm64 | 18,302.8 ms / 387.0 MiB | timeout > 600 s | > 32.8x | > 34.2x |
| libUE4 arm32 | 8,635.8 ms / 98.8 MiB | timeout > 600 s | > 69.5x | > 39.6x |

All three arm32 speedups are up on round 18 (49.8x -> 68.2x,
20.4x -> 24.4x, >39.6x -> >69.5x). The libgame-arm32 ours
leg (1,638 ms) ran pre-restart under load and reads high
against the A/B's 1,179 ms; the other ours legs ran at load
1.06–1.60 and match the A/B (libcocos arm32 9,483 vs 9,668;
libUE4 arm32 8,636 vs 8,974). The arm64 ratios moved on
window drift (libcocos arm64 ours 7,905 vs 6,902 round 18 at
load 1.60; libUE4 arm64 18,303 vs 17,550, +4%).

### Shared legs (same method as round 18, load 0.87)

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.8 ms (147,059 insn/s) | 17.0 ms (58,824 insn/s) |
| `rasm2 -d`, 1,000 NOPs arm32 | 3.4 ms (294,118 insn/s) | 13.4 ms (74,627 insn/s) |
| Hash sha256, 100 MiB buffer | 221.5 ms (452 MiB/s) block 1; 220.2 ms (454 MiB/s) block 2; RSS 102.5 MiB | 1,286.6 ms (78 MiB/s) block 1; 1,297.5 ms (77 MiB/s) block 2 |
| Hash md5, 100 MiB buffer | 437.9 ms (228 MiB/s, RSS 102.5 MiB) | 578.4 ms (173 MiB/s) |

The round-18 sha256 watch item is closed: two 5-run blocks
agree within 0.6% (221.5 / 220.2 ms), back at round-17 level
(208.5 ms, +6% — host drift), and the reference is flat
(1,287 / 1,298 ms vs 1,276 ms round 18). The round-18 clean
value of 288.8 ms (+38%) does not reproduce on the unchanged
code path — it was window noise, not a regression. md5 is flat
too (437.9 vs 432.8 round 17, 411.4 round 18).

### Where we are slower or heavier (round 19)

Only the remaining arm32 `aaa` time gap: libgame arm32
+36% and libcocos arm32 +69% vs round 16 (libUE4 arm32 flat
at +2%), all from the two new round-17 decode passes whose
cost is measured above. Peak RSS is back at round-16 levels
everywhere. Everything else is faster and lighter than the
reference on every fixture, and the arm64 side is flat.

### Open items carried forward

- Bulk decode for `arm_walk` / the xref scan (round-20
  candidate): the two new round-17 stages cost 1,659 +
  2,795 ms on libcocos arm32; a `cs_disasm` bulk pass per
  hint-stable run could cut both ~3–5x, but must reproduce the
  per-instruction semantics exactly (mode flips, codealign
  trap, ILL step-4, Thumb 32-bit at chunk ends) and prove
  `afl` byte-identity on all six fixtures before landing.
- The round-17 open item about the reference's unstable `aaa`
  time still stands: single-run values this round were 115.2 /
  390.1 / 111.6 / 231.2 s vs 97.8 / 383.1 / 85.9 / 235.2 s in
  round 18 — the ratios inherit that ±30% swing. The
  load-independent facts are the RSS figures, the A/B table,
  and the `afl` identity above.

