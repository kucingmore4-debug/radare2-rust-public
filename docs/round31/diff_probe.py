#!/usr/bin/env python3
"""Round 31 parity probe: jdh8/propeller/sm5xx arch vs reference."""
import os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
CASES = []
for h in ["0001","0802","1003","1801","200102","2801","3001","3801","4001",
          "50010203","6001","6801","7001","7801","8001","9001","f801","0102","0506"]:
    CASES.append(["-a","jdh8","-d",h])
for h in ["00000000","ffffffff","003c0202","00fc0202","017c0202","00280202",
          "043c0202","083c0202","0c3c0202","103c0202","5c3c0202","5cfc0202",
          "5d7c0202","603c0202","803c0202","843c0202","a03c0202","cc3c0202",
          "e83c0202","ec3c0202","f03c0202","f43c0202","103c020200000000"]:
    CASES.append(["-a","propeller","-d",h])
for h in ["00","01","02","10","20","2a","30","40","4f","50","5e","5f","60",
          "70","80","c0","5e00","700102","800102","5f01","bf","ff"]:
    CASES.append(["-a","sm5xx","-d",h])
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
