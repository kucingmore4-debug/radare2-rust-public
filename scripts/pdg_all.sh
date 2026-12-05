#!/bin/bash
# Decompile ALL functions in a .so to C pseudocode, one by one.
# Usage: ./pdg_all.sh <file.so> [output.c] [limit]
#   limit: only decompile the first N functions (for testing)
# Each function is a separate r2 call (s + af + pdg), so no full `aaa`
# is ever run — fast and low-RAM. libgame.so (9,511 functions) takes
# roughly 30-60 minutes.
set -u
SO="${1:?usage: pdg_all.sh <file.so> [output.c] [limit]}"
OUT="${2:-decompiled.c}"
LIMIT="${3:-0}"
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
FUNCS="$TMPDIR/pdg_all_funcs.txt"

"$R2" -q -c 'aaa; afl' "$SO" 2>/dev/null | awk '/^0x/ {print $1}' > "$FUNCS"
total=$(wc -l < "$FUNCS")
if [ "$total" -eq 0 ]; then
  echo "ERROR: no functions found — r2 failed to list them. Raw output:"
  "$R2" -q -c 'aaa; afl' "$SO" 2>&1 | head -5
  echo "Check: is the r2 binary in this folder and executable? (chmod +x r2)"
  exit 1
fi
echo "found $total functions in $SO"
: > "$OUT"
i=0
while read -r addr; do
  if [ "$LIMIT" -gt 0 ] && [ "$i" -ge "$LIMIT" ]; then break; fi
  i=$((i + 1))
  {
    echo ""
    echo "// ========== function $addr ($i/$total) =========="
    # `s` and `af` echo the address; strip those two lines.
    "$R2" -q -c "s $addr; af; pdg $addr" "$SO" 2>/dev/null | grep -v "^${addr}$"
  } >> "$OUT"
  if [ $((i % 100)) -eq 0 ]; then echo "[$i/$total] $addr"; fi
done < "$FUNCS"
echo "done: $i functions -> $OUT ($(wc -l < "$OUT") lines)"
