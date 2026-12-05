#!/bin/bash
# Decompile ALL functions in a .so to C pseudocode, in parallel.
# Usage: ./pdg_all_parallel.sh <file.so> [output.c] [jobs] [limit]
#   jobs:  how many r2 workers at once (default 2 — safe on a phone
#          with tight RAM; each worker holds ~10-40 MB. Raise to 4
#          only if the phone has free RAM to spare.)
#   limit: only decompile the first N functions (for testing)
# The function list is split into N shards; each worker decompiles
# its own shard to its own part file, then the parts are merged in
# order, so the output is in the same function order as afl.
set -u
SO="${1:?usage: pdg_all_parallel.sh <file.so> [output.c] [jobs] [limit]}"
OUT="${2:-decompiled.c}"
JOBS="${3:-2}"
LIMIT="${4:-0}"
R2="${R2:-}"
if [ -z "$R2" ]; then
  if [ -x ./target/release/r2 ]; then R2=./target/release/r2
  elif [ -x ./r2 ]; then R2=./r2
  else R2=r2; fi
fi

# Termux (Android) has no /tmp — $TMPDIR points at the app's tmp dir.
# Fall back to the current directory if neither exists.
TMPDIR="${TMPDIR:-/tmp}"
[ -d "$TMPDIR" ] || TMPDIR="."
WORK="$TMPDIR/pdg_all_par"
mkdir -p "$WORK"

"$R2" -q -c 'aaa; afl' "$SO" 2>/dev/null | awk '/^0x/ {print $1}' > "$WORK/funcs.txt"
total=$(wc -l < "$WORK/funcs.txt")
if [ "$total" -eq 0 ]; then
  echo "ERROR: no functions found — r2 failed to list them. Raw output:"
  "$R2" -q -c 'aaa; afl' "$SO" 2>&1 | head -5
  echo "Check: is the r2 binary in this folder and executable? (chmod +x r2)"
  exit 1
fi
if [ "$LIMIT" -gt 0 ] && [ "$LIMIT" -lt "$total" ]; then
  head -n "$LIMIT" "$WORK/funcs.txt" > "$WORK/funcs.lim"
  mv "$WORK/funcs.lim" "$WORK/funcs.txt"
  total="$LIMIT"
fi
echo "found $total functions in $SO, $JOBS workers"

# Split the list into JOBS shards (round-robin lines keep shards even).
split -n "l/$JOBS" -d "$WORK/funcs.txt" "$WORK/shard_"

worker() {
  shard="$1"
  part="$2"
  : > "$part"
  while read -r addr; do
    {
      echo ""
      echo "// ========== function $addr =========="
      # `s` and `af` echo the address; strip those two lines.
      "$R2" -q -c "s $addr; af; pdg $addr" "$SO" 2>/dev/null | grep -v "^${addr}$"
    } >> "$part"
  done < "$shard"
}

i=0
for shard in "$WORK"/shard_*; do
  worker "$shard" "$WORK/part_$i.c" &
  i=$((i + 1))
done
wait

: > "$OUT"
for part in "$WORK"/part_*.c; do cat "$part" >> "$OUT"; done
rm -rf "$WORK"
echo "done: $total functions -> $OUT ($(wc -l < "$OUT") lines)"
