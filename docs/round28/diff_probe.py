#!/usr/bin/env python3
"""Round 28 core_java probe: `java ...` vs reference on class fixtures."""
import os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin/r2")
REFLIB = os.path.expanduser("~/workspace/reference/install/lib")
OURS = os.path.join(ROOT, "target/release/r2")
CMDS = [
    "java help", "java summary", "java prototypes a", "java prototypes c",
    "java prototypes m", "java prototypes f", "java prototypes i",
    "java prototypes j", "java resolve_cp s 1", "java resolve_cp s 2",
    "java resolve_cp s 30", "java resolve_cp t 1", "java resolve_cp c 1",
    "java resolve_cp a 1", "java resolve_cp e 1", "java calc_flags l",
    "java calc_flags c public super", "java flags_str c 33",
    "java flags_str m 9", "java flags_str f 26", "java m_info c 0",
    "java m_info n 0", "java m_info s 0", "java f_info c 0",
    "java f_info n 0", "java f_info s 0", "java exc",
    "java find_cp_value s Game",
]
FIXTURES = ["game.class", "minimal.class", "noattr.class"]
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
def run(binpath, cmd, fixture, env=None):
    e = dict(os.environ); e.update(env or {})
    r = subprocess.run([binpath, "-e", "scr.color=0", "-q", "-c", cmd, fixture],
                       capture_output=True, text=True, env=e, cwd=ROOT, timeout=60)
    return ANSI.sub("", r.stdout + r.stderr).strip()
def main():
    ok = total = 0
    for fx in FIXTURES:
        path = f"tests/fixtures/parity25/{fx}"
        for cmd in CMDS:
            total += 1
            ref = run(REF, cmd, path, {"LD_LIBRARY_PATH": REFLIB})
            ours = run(OURS, cmd, path)
            if ref == ours:
                ok += 1
            else:
                print(f"DIFF {fx} {cmd!r}")
                print(" ref :", ref[:300].replace("\n", " | "))
                print(" ours:", ours[:300].replace("\n", " | "))
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())
