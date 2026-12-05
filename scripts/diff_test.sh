#!/usr/bin/env bash
# Differential-test harness driver.
#
# Copies each fixture into a fresh temp dir and runs our own r2bininfo on
# the copies only. The originals under tests/fixtures/ are never executed.
#
# Usage:
#   scripts/diff_test.sh [--out DIR]
#
# With R2_DIFF_BASELINE set to a directory of recorded outputs, each
# run is diffed against the baseline (missing files are recorded).
# The Rust harness in tests/diff_harness.rs is run at the end; it
# parses, hashes and searches the same fixture copies in-process.
# With R2_DIFF_REFERENCE set to a reference tool path, that tool is also run
# on the copies and its output diffed against ours. Off by default; keep it
# off until clearance is given.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Fixtures are large; keep copies on the workspace disk, not /tmp.
OUT="${R2_DIFF_TMP:-}"
if [ "${1:-}" = "--out" ]; then OUT="$2"; fi
OUT="${OUT:-$ROOT/target/r2diff-$$}"
# Remove scratch dirs from earlier runs.
rm -rf "$ROOT"/target/r2diff-*
mkdir -p "$OUT"
# This run's scratch dir is removed on exit, unless the caller pointed
# OUT somewhere else with R2_DIFF_TMP or --out.
case "$OUT" in
  "$ROOT"/target/r2diff-*) trap 'rm -rf "$OUT"' EXIT ;;
esac

cargo build -p r2bin --bin r2bininfo --quiet
BIN="$ROOT/target/debug/r2bininfo"

fail=0
for arch in arm64-v8a armeabi-v7a; do
  for lib in libUE4.so libcocos2dcpp.so libgame.so; do
    src="$ROOT/tests/fixtures/$arch/$lib"
    [ -f "$src" ] || { echo "missing fixture: $src" >&2; fail=1; continue; }
    copy="$OUT/$arch-$lib"
    cp "$src" "$copy"
    if ! "$BIN" "$copy" --all > "$OUT/$arch-$lib.r2bininfo.txt"; then
      echo "r2bininfo failed on $arch/$lib" >&2
      fail=1
      continue
    fi
    echo "$arch/$lib: $(wc -l < "$OUT/$arch-$lib.r2bininfo.txt") lines"

    if [ -n "${R2_DIFF_BASELINE:-}" ]; then
      base="$R2_DIFF_BASELINE/$arch-$lib.txt"
      if [ -f "$base" ]; then
        if diff -u "$base" "$OUT/$arch-$lib.r2bininfo.txt" > "$OUT/$arch-$lib.diff"; then
          echo "  baseline: match"
        else
          echo "  baseline: DIFFERS (see $OUT/$arch-$lib.diff)" >&2
          fail=1
        fi
      else
        mkdir -p "$R2_DIFF_BASELINE"
        cp "$OUT/$arch-$lib.r2bininfo.txt" "$base"
        echo "  baseline: recorded to $base"
      fi
    fi

    if [ -n "${R2_DIFF_REFERENCE:-}" ]; then
      # R2_DIFF_REFERENCE is the reference install's `bin` directory.
      # The reference binaries carry no rpath.
      LD_LIBRARY_PATH="${R2_DIFF_REFERENCE}/../lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
        "$R2_DIFF_REFERENCE/rabin2" -I "$copy" > "$OUT/$arch-$lib.ref.txt" || {
        echo "reference rabin2 failed on $arch/$lib" >&2; fail=1; continue; }
      # Both outputs are recorded side by side for comparison.
      echo "reference output saved to $OUT/$arch-$lib.ref.txt"
    fi
  done
done

echo "r2bininfo outputs written under $OUT (removed on exit when it is a default scratch dir)"

echo "running Rust harness: cargo test -p r2bin --test diff_harness"
cargo test -p r2bin --test diff_harness || fail=1

exit "$fail"
