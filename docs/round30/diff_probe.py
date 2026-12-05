#!/usr/bin/env python3
"""Round 30 parity probe: uxn/ws arch vs reference (malbolge is
not registered in the installed reference; source-verified)."""
import os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
CASES = []
for h in ["000102203f6080a0ff","80","8001","a00102","2c1234","ff07","e00102","4001"]:
    CASES.append(["-a","uxn","-d",h])
for h in ["2020090a","200a200a","090a2020","0a0a0a","61","20","09092020","200920200a","0a200a200a61","0a09200a61","2020090a61","090a0a","200a09","200a0a"]:
    CASES.append(["-a","ws","-d",h])
def main():
    ok=0
    for args in CASES:
        ref=run([os.path.join(REF,"rasm2")]+args,ENV)
        ours=run([os.path.join(ROOT,"target/release/rasm2")]+args)
        norm=lambda t: re.sub(r"^0x[0-9a-f]+\s+","",t,flags=re.M)
        m=norm(ref)==norm(ours); ok+=m
        print(f"{'ok ' if m else 'DIFF'} {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{len(CASES)}")
    return 0 if ok==len(CASES) else 1
if __name__=="__main__":
    sys.exit(main())
