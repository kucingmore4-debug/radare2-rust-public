#!/bin/sh
# Run the criterion benches, timing the whole suite with hyperfine
# when it is installed. Usage: scripts/bench.sh [bench-name...]
set -eu
cd "$(dirname "$0")/.."
command -v cargo >/dev/null 2>&1 || export PATH="$HOME/.cargo/bin:$PATH"

# bench-name -> owning package
bench_pkg() {
    case "$1" in
        hash) echo r2hash ;;
        search) echo r2search ;;
        disasm) echo r2arch ;;
        parse) echo r2bin ;;
        *) echo "unknown bench: $1" >&2; exit 1 ;;
    esac
}

if [ "$#" -gt 0 ]; then
    BENCHES="$*"
else
    BENCHES="hash search disasm parse"
fi

if command -v hyperfine >/dev/null 2>&1; then
    echo "hyperfine: $(hyperfine --version)"
    for b in $BENCHES; do
        hyperfine --warmup 1 --min-runs 3 \
            "cargo bench -p $(bench_pkg "$b") --bench $b" \
            || echo "bench $b failed (see above)"
    done
else
    echo "hyperfine not found; running cargo bench directly (no hyperfine timing)."
    echo "Install it from https://github.com/sharkdp/hyperfine to get timed runs."
    for b in $BENCHES; do
        cargo bench -p "$(bench_pkg "$b")" --bench "$b" || echo "bench $b failed (see above)"
    done
fi
