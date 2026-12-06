#!/usr/bin/env python3
"""Round 69 measurement 3: order-sensitive jump-table case rule (R5).

Hypothesis (from bisect phase 2): a jump-table case target becomes a
reference function iff, at the moment the switch function is analyzed
(during `aa`, via call-following from its caller), the target already
lies inside a DIFFERENT registered function. Evidence:
- `af @ 0x21b42f0; af @ 0x21b402c` (performPurchase first): 9 case fns
- `af @ 0x21b402c; af @ 0x21b42f0` (caller first): 0 case fns
- `af @ 0x21b402c` alone: 0; `af @ 0x21b40f4` alone: 0.
The 9 = case targets inside performPurchase (symbol idx 2824);
full `aa` gives 24 = 9 + 15 inside forceUpdate (symbol idx 30791);
the caller is idx 31164. Targets in free space never become fns.

Model of `aa` registration time (offline, from our round-67 afl +
symbol table + call graph):
- every bin-symbol function has time = its symbol-table index
  (entry0 / sym.imp.* imports: time -1, analyzed before symbols);
- any other function has time = min time over symbols that can
  reach it through `bl` edges (call-following), else +inf;
- switchfn time = its registration time; a case target T fires iff
  T lies inside a function F (symbol sizes from `is`, fcn sizes
  from ref afl), F != switchfn, and time(F) < time(switchfn).

Ground truth: round-67 our afl vs saved round-26 ref afl.
Candidate T is GOOD if in ref afl and not in ours, BAD if in
neither, NEUTRAL if already in ours. Net = GOOD - BAD.
Usage: python3 docs/round69/measure3.py
"""
import bisect, heapq, json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "tests", "fixtures")
REFD = os.path.join(ROOT, "target/r26probe/diff-843ef07/differential-results")
OURD = os.path.join(ROOT, "target/round67/afl")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
OUT = os.path.join(ROOT, "target", "round69", "measure3.json")

def sections(path):
    out = subprocess.check_output(["readelf", "-S", path], text=True)
    secs = {}
    lines = out.splitlines()
    for i, ln in enumerate(lines):
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s*$", ln)
        if m and i + 1 < len(lines):
            m2 = re.match(r"\s*([0-9a-f]+)\s+", lines[i + 1])
            if m2:
                secs[m.group(1)] = (int(m.group(3), 16), int(m.group(4), 16), int(m2.group(1), 16))
    return secs

def parse_afl(path, rust):
    out = {}
    for ln in open(path, errors="replace"):
        ln = ANSI.sub("", ln).strip()
        if not ln:
            continue
        if rust:
            m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2), 16))
        else:
            m = re.match(r"0x([0-9a-f]+)\s+(\d+)\s+(\d+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(4), int(m.group(3)))
    return out

def parse_is(path):
    """symbol-table index + size per FUNC symbol address (ref `is`)."""
    idx, size = {}, {}
    for ln in open(path, errors="replace"):
        ln = ANSI.sub("", ln)
        m = re.match(r"(\d+)\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+\S+\s+FUNC\s+(\d+)\s+", ln)
        if m:
            idx[int(m.group(2), 16)] = int(m.group(1))
            size[int(m.group(2), 16)] = int(m.group(3))
    return idx, size

def load_insns(fpath):
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    md.skipdata = True
    data = open(fpath, "rb").read()
    secs = sections(fpath)
    taddr, toff, tsize = secs[".text"]
    text = data[toff:toff + tsize]
    addrs, texts = [], []
    for ins in md.disasm(text, taddr):
        addrs.append(ins.address)
        texts.append(ins.mnemonic + " " + ins.op_str)
    return addrs, texts, data, secs

def main():
    report = {}
    for arch, lib in [("arm64-v8a", "libcocos2dcpp.so"), ("arm64-v8a", "libgame.so")]:
        tag = f"{arch}-{lib}"
        fpath = os.path.join(FIX, arch, lib)
        print(f"== {tag}: disassembling ==", flush=True)
        addrs, texts, data, secs = load_insns(fpath)
        taddr, toff, tsize = secs[".text"]
        ours = parse_afl(os.path.join(OURD, tag + ".afl"), True)
        ref = parse_afl(os.path.join(REFD, tag + ".d", "ref-r2_aaa;afl.txt"), False)
        sym_idx, sym_size = parse_is(os.path.join(REFD, tag + ".d", "ref-r2_is.txt"))
        ours_addrs, ref_addrs = set(ours), set(ref)
        starts_sorted = sorted(ours)

        def our_container(a):
            i = bisect.bisect_right(starts_sorted, a) - 1
            if i < 0:
                return None
            s = starts_sorted[i]
            return s if a < s + ours[s][1] else None

        # ---- call graph over our functions (bl edges) + registration time
        callers = {}   # callee -> set of caller fn starts
        for n, t in enumerate(texts):
            m = re.match(r"bl #(0x[0-9a-f]+)", t)
            if not m:
                continue
            tgt = int(m.group(1), 16)
            src = our_container(addrs[n])
            if src is None:
                continue
            callers.setdefault(tgt, set()).add(src)
        INF = float("inf")
        tval = {}
        heap = []
        for a, (name, _sz) in ours.items():
            if a in sym_idx:
                tval[a] = sym_idx[a]
                heapq.heappush(heap, (sym_idx[a], a))
            elif name == "entry0" or name.startswith("sym.imp."):
                tval[a] = -1
                heapq.heappush(heap, (-1, a))
            else:
                tval[a] = INF
        # propagate min time forward along call edges (reverse BFS on callers
        # is not enough: time flows caller -> callee, so build callees map)
        callees = {}
        for tgt, srcs in callers.items():
            for s in srcs:
                callees.setdefault(s, set()).add(tgt)
        # Dijkstra with 0-cost edges, sources = symbols (cost = table index)
        seen = set()
        while heap:
            tv, a = heapq.heappop(heap)
            if a in seen or tv != tval.get(a, INF):
                continue
            seen.add(a)
            for c in callees.get(a, ()):
                if c in ours and tv < tval[c]:
                    tval[c] = tv
                    heapq.heappush(heap, (tv, c))
        print(f"   functions={len(ours)} timed={sum(1 for v in tval.values() if v != INF)} untimed={sum(1 for v in tval.values() if v == INF)}", flush=True)

        # containment at switch-analysis time: OUR functions (no case fns
        # yet) with symbol sizes from `is` for symbol functions, else our
        # size; a function starting exactly at T does not contain T.
        def ref_container(a):
            i = bisect.bisect_right(starts_sorted, a) - 1
            if i < 0:
                return None
            s = starts_sorted[i]
            if s >= a:
                return None
            import os as _os
            sz = ours[s][1] if _os.environ.get("R5_SIZE") == "ours" else sym_size.get(s, ours[s][1])
            return s if a < s + sz else None

        # ---- R3 site scan (copied from round-68 measure2.py) with site info
        sites = []
        for n, t in enumerate(texts):
            if not t.startswith("br "):
                continue
            m = re.match(r"br (x\d+)", t)
            if not m:
                continue
            base_reg = m.group(1)
            add_i = None
            for k in range(max(0, n - 12), n):
                mm = re.match(rf"add {base_reg}, {base_reg}, ([wx]\d+), lsl #2", texts[k])
                if mm:
                    add_i = (k, mm.group(1))
                    break
            if not add_i:
                continue
            k, idx_reg = add_i
            idx_num = re.sub(r"^[wx]", "", idx_reg)
            ldrb = None
            for j in range(max(0, k - 8), k):
                mm = re.match(rf"ldrb [wx]{idx_num}, \[(x\d+), (x\d+|w\d+)\]", texts[j])
                if mm:
                    ldrb = (j, mm.group(1), mm.group(2))
                    break
            if not ldrb:
                continue
            j, table_reg, index_reg = ldrb
            table = None
            for q in range(max(0, j - 40), j):
                pm = re.match(rf"adrp {table_reg}, #(0x[0-9a-f]+)", texts[q])
                if pm:
                    page = int(pm.group(1), 16)
                    for r in range(q + 1, min(j + 1, q + 4)):
                        am = re.match(rf"add {table_reg}, {table_reg}, #(0x[0-9a-f]+)", texts[r])
                        if am:
                            table = page + int(am.group(1), 16)
                            break
                    if table is None:
                        table = page
                    break
            disp = None
            for q in range(max(0, n - 12), n):
                pm = re.match(rf"adr {base_reg}, #(0x[0-9a-f]+)", texts[q])
                if pm:
                    disp = int(pm.group(1), 16)
                    break
            if table is None or disp is None:
                continue
            regs = {index_reg, "w" + re.sub(r"^[wx]", "", index_reg), "x" + re.sub(r"^[wx]", "", index_reg)}
            for q in range(max(0, n - 200), n):
                mm = re.match(r"mov ([wx]\d+), ([wx]\d+)", texts[q])
                if mm and re.sub(r"^[wx]", "", mm.group(1)) == re.sub(r"^[wx]", "", index_reg):
                    regs.add(mm.group(2))
                    regs.add("w" + re.sub(r"^[wx]", "", mm.group(2)))
                    regs.add("x" + re.sub(r"^[wx]", "", mm.group(2)))
            bound = None
            for q in range(max(0, n - 200), n):
                cm = re.match(r"cmp (\w+), #(0x[0-9a-f]+|\d+)", texts[q])
                if cm and cm.group(1) in regs:
                    bound = int(cm.group(2), 0)
            if bound is None:
                bound = 512
            toff2 = None
            for _sn, (_sa, _so, _ss) in secs.items():
                if _sa <= table < _sa + _ss:
                    toff2 = _so + (table - _sa)
                    break
            if toff2 is None or toff2 + bound > len(data):
                continue
            sw = our_container(addrs[n])
            if sw is None:
                # dispatch in a gap: switch fn starts where the previous
                # our-function ends (dense code; the switch fn is the
                # transient callee the caller bl's into, never registered)
                ends = [s2 + ours[s2][1] for s2 in starts_sorted if s2 < addrs[n] and s2 + ours[s2][1] <= addrs[n]]
                sw = max(ends) if ends else None
            # switch time = earliest analysis reaching the switch fn:
            # its own time if registered, else min over direct bl-callers
            st = tval.get(sw, INF) if sw is not None else INF
            if sw is not None:
                for src in callers.get(sw, ()):
                    st = min(st, tval.get(src, INF))
            targets = sorted(set(disp + b * 4 for b in data[toff2: toff2 + bound]))
            sites.append({"dispatch": addrs[n], "switchfn": sw,
                          "switch_time": st, "targets": targets})
        print(f"   sites={len(sites)}", flush=True)

        # ---- R5: order-sensitive case rule
        good, bad, neutral, fired = [], [], [], []
        fired_by_site = {}
        detail = []
        for s in sites:
            sw, st = s["switchfn"], s["switch_time"]
            for T in s["targets"]:
                if T in ours_addrs:
                    neutral.append(T)
                    continue
                F = ref_container(T)
                fire = False
                if F is not None and F != sw:
                    ft = tval.get(F, INF)
                    fire = ft < st
                if fire or T in ref_addrs:
                    # dispatch inside container? (r_core_anal_fcn: if the
                    # containing fn also contains `from`, no new function)
                    disp_in_F = False
                    if F is not None:
                        fsz = sym_size.get(F, ours[F][1])
                        disp_in_F = F <= s["dispatch"] < F + fsz
                    detail.append({"target": hex(T), "good": T in ref_addrs,
                                   "fired": fire, "dispatch": hex(s["dispatch"]),
                                   "switchfn": hex(sw) if sw is not None else None,
                                   "switch_time": st if st != INF else None,
                                   "container": hex(F) if F is not None else None,
                                   "container_kind": ("sym" if F in sym_idx else
                                                      ("fcn" if F is not None and ours[F][0].startswith("fcn.") else "other")) if F is not None else None,
                                   "container_time": tval.get(F, None) if F is not None and tval.get(F, INF) != INF else None,
                                   "dispatch_in_container": disp_in_F})
                if fire:
                    fired.append(T)
                    fired_by_site.setdefault(hex(s["dispatch"]), []).append(hex(T))
                    if T in ref_addrs:
                        good.append(T)
                    else:
                        bad.append(T)
        # container-kind breakdown for ALL ext targets (for the discriminator
        # question: how many BAD sit inside symbol vs fcn containers?)
        kind_good, kind_bad = {}, {}
        for s in sites:
            for T in s["targets"]:
                if T in ours_addrs:
                    continue
                F = ref_container(T)
                kind = "none" if F is None else (
                    "sym" if F in sym_idx else ("our-fcn" if ours[F][0].startswith("fcn.") else "our-other"))
                (kind_good if T in ref_addrs else kind_bad).setdefault(kind, []).append(hex(T))
        res = {
            "sites": len(sites),
            "R5_order_sensitive": {"good": [hex(x) for x in sorted(set(good))],
                                   "bad": [hex(x) for x in sorted(set(bad))],
                                   "neutral": len(set(neutral)),
                                   "net": len(set(good)) - len(set(bad))},
            "fired_by_site": fired_by_site,
            "detail": detail,
            "container_kind_good": {k: len(v) for k, v in kind_good.items()},
            "container_kind_bad": {k: len(v) for k, v in kind_bad.items()},
            "bad_by_kind_detail": {k: v[:20] for k, v in kind_bad.items()},
        }
        print(f"   R5: GOOD {len(set(good))} BAD {len(set(bad))} neutral {len(set(neutral))} net {len(set(good)) - len(set(bad))}", flush=True)
        print(f"   kind good {res['container_kind_good']} kind bad {res['container_kind_bad']}", flush=True)
        if good:
            print(f"   good: {[hex(x) for x in sorted(set(good))]}", flush=True)
        if bad:
            print(f"   bad: {[hex(x) for x in sorted(set(bad))[:20]]}", flush=True)
        report[tag] = res
        del addrs, texts, data
    json.dump(report, open(OUT, "w"), indent=1)
    print("MEASURE3 DONE", flush=True)

if __name__ == "__main__":
    main()
