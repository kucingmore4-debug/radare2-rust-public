#!/usr/bin/env python3
"""Round 65: stepwise reference probe — which `aaa` step first creates
the 66 b-only sym.plt stubs on arm64 libcocos? Runs the reference r2
on a scratch copy per step prefix, saves afl, counts how many of the
66 only-ref sym.plt addresses appear."""
import json, os, re, shutil, subprocess, sys, time
ROOT = "/home/hatch/workspace/radare2-rust"
REFBIN = "/home/hatch/workspace/reference/install/bin/r2"
REFLIB = "/home/hatch/workspace/reference/install/lib"
FIX = ROOT + "/tests/fixtures/arm64-v8a/libcocos2dcpp.so"
OUT = ROOT + "/target/round65/refprobe"
os.makedirs(OUT, exist_ok=True)
OV = json.load(open(ROOT + "/target/round64/overlap.json"))
only66 = [int(a, 16) for a in OV["arm64-v8a-libcocos2dcpp.so"]["only_ref"]
          if OV["arm64-v8a-libcocos2dcpp.so"]["ref_names"][a].startswith("sym.plt.")]
STEPS = [
    ("s0_aa", "aa"),
    ("s1_aac", "aa; aac"),
    ("s2_aar", "aa; aac; aar"),
    ("s3_avrr", "aa; aac; aar; avrr"),
    ("s4_method", "aa; aac; aar; avrr; af @@ method.*"),
    ("s5_aap", "aa; aac; aar; avrr; af @@ method.*; aap"),
    ("s6_aaef", "aa; aac; aar; avrr; af @@ method.*; aap; aaef"),
    ("s7_aaft", "aa; aac; aar; avrr; af @@ method.*; aap; aaef; aaft"),
    ("s8_aavq", "aa; aac; aar; avrr; af @@ method.*; aap; aaef; aaft; aavq"),
]
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
def run(tag, cmds):
    copy = os.path.join(OUT, f"{tag}.so")
    shutil.copyfile(FIX, copy)
    t0 = time.time()
    env = dict(os.environ, LD_LIBRARY_PATH=REFLIB)
    p = subprocess.run([REFBIN, "-q", "-c", f"{cmds}; afl", copy],
                       capture_output=True, text=True, timeout=1200, env=env)
    dt = time.time() - t0
    addrs = set()
    for ln in ANSI.sub("", p.stdout).splitlines():
        m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln.strip())
        if m:
            addrs.add(int(m.group(1), 16))
    hit = sum(1 for a in only66 if a in addrs)
    print(f"{tag}: {len(addrs)} functions, {hit}/66 of the b-only sym.plt present, {dt:.0f}s, rc={p.returncode}", flush=True)
    open(os.path.join(OUT, f"{tag}.afl"), "w").write(p.stdout)
    if p.stderr.strip():
        open(os.path.join(OUT, f"{tag}.err"), "w").write(p.stderr)
    return hit
if __name__ == "__main__":
    which = sys.argv[1:] or [s[0] for s in STEPS]
    for tag, cmds in STEPS:
        if tag in which:
            run(tag, cmds)
