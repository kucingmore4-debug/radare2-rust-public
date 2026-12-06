#!/usr/bin/env python3
"""Round 70: generate the r_core_anal_fcn instrumentation patch.

Reads the round-69 R5 target/dispatch lists (target/round69/measure3.json)
and patches ONLY the scratch copy at target/round70/ref-instr/libr/core/canal.c
(the reference tree at ~/workspace/reference/radare2 is never modified).
The patch adds R70_* logging, gated by the $R70_LOG env var, to
r_core_anal_fcn: entry (at/from/reftype/depth), the containing function
found by anal_fcn_find_existing + whether it contains `from`, the
function containing `from`, and the outcome (already / inner-suppress /
created). Usage: python3 docs/round70/gen_patch.py
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
M3 = os.path.join(ROOT, "target", "round69", "measure3.json")
CANAL = os.path.join(ROOT, "target", "round70", "ref-instr", "libr", "core", "canal.c")

def fmt_addrs(vals):
    vals = sorted(set(vals))
    lines = []
    for i in range(0, len(vals), 8):
        lines.append("\t" + ", ".join("0x%xULL" % v for v in vals[i:i + 8]) + ",")
    return "\n".join(lines)

def main():
    d = json.load(open(M3))
    k = d["arm64-v8a-libcocos2dcpp.so"]
    targets = [int(x, 16) for x in k["R5_order_sensitive"]["good"]] + \
              [int(x, 16) for x in k["R5_order_sensitive"]["bad"]]
    dispatch = [int(x, 16) for x in k["fired_by_site"]]
    switchfn = {}
    for row in k["detail"]:
        switchfn.setdefault(row["dispatch"], row["switchfn"])
    print(f"targets={len(set(targets))} dispatch={len(dispatch)}")
    for ds, sw in sorted(switchfn.items()):
        print(f"  site {ds} switchfn={sw}")
    src = open(CANAL).read()
    assert "R70 instrumentation" not in src, "patch already applied"
    assert src.count("R_API bool r_core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {") == 1

    helpers = """/* R70 instrumentation (patched COPY only, never in the reference tree):
 * trace r_core_anal_fcn decisions for the 16 fired jump-table sites
 * from round 69 (1 good site + 15 bad sites on arm64 libcocos).
 * Log goes to $R70_LOG, or stderr if unset. */
static const ut64 r70_targets[] = {
%s
};
static const ut64 r70_dispatch[] = {
%s
};
static bool r70_want(ut64 at, ut64 from) {
\tsize_t i;
\tfor (i = 0; i < sizeof (r70_dispatch) / sizeof (*r70_dispatch); i++) {
\t\tif (from == r70_dispatch[i]) {
\t\t\treturn true;
\t\t}
\t}
\tfor (i = 0; i < sizeof (r70_targets) / sizeof (*r70_targets); i++) {
\t\tif (at == r70_targets[i]) {
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}
static FILE *r70_log(void) {
\tstatic FILE *f = NULL;
\tstatic bool done = false;
\tif (!done) {
\t\tdone = true;
\t\tconst char *p = getenv ("R70_LOG");
\t\tf = p ? fopen (p, "w") : stderr;
\t\tif (!f) {
\t\t\tf = stderr;
\t\t}
\t}
\treturn f;
}
""" % (fmt_addrs(targets), fmt_addrs(dispatch))
    anchor = "R_API bool r_core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {"
    src = src.replace(anchor, helpers + anchor, 1)

    old = anchor + "\n\tif (depth < 0) {"
    new = anchor + """
\tif (r70_want (at, from)) {
\t\tfprintf (r70_log (), "R70 call at=0x%08"PFMT64x" from=0x%08"PFMT64x" rt=%d depth=%d\\n", at, from, reftype, depth);
\t}
\tif (depth < 0) {"""
    assert src.count(old) == 1
    src = src.replace(old, new, 1)

    old = "\tRAnalFunction *fcn = anal_fcn_find_existing (core->anal, at, from, reftype);\n\tif (fcn) {"
    new = """\tRAnalFunction *fcn = anal_fcn_find_existing (core->anal, at, from, reftype);
\tif (r70_want (at, from)) {
\t\tFILE *lf = r70_log ();
\t\tRAnalFunction *ef = anal_fcn_find_existing (core->anal, at, from, reftype);
\t\tRAnalFunction *ff = (from != UT64_MAX) ? r_anal_get_fcn_in (core->anal, from, 0) : NULL;
\t\tfprintf (lf, "R70 entry at=0x%08"PFMT64x" from=0x%08"PFMT64x" rt=%d depth=%d\\n", at, from, reftype, depth);
\t\tif (ef) {
\t\t\tfprintf (lf, "R70 fcn addr=0x%08"PFMT64x" name=%s size=%"PFMT64u" contains_from=%d\\n", ef->addr, ef->name ? ef->name : "?", (ut64)r_anal_function_linear_size (ef), (int)r_anal_function_contains (ef, from));
\t\t} else {
\t\t\tfprintf (lf, "R70 fcn -\\n");
\t\t}
\t\tif (ff) {
\t\t\tfprintf (lf, "R70 from_fcn addr=0x%08"PFMT64x" name=%s\\n", ff->addr, ff->name ? ff->name : "?");
\t\t} else {
\t\t\tfprintf (lf, "R70 from_fcn -\\n");
\t\t}
\t\tfflush (lf);
\t}
\tif (fcn) {"""
    assert src.count(old) == 1, src.count(old)
    src = src.replace(old, new, 1)

    old = "\t\tif (fcn->addr == at) {\n\t\t\t// if the function was already analyzed as a \"loc.\","
    new = """\t\tif (fcn->addr == at) {
\t\t\tif (r70_want (at, from)) {
\t\t\t\tfprintf (r70_log (), "R70 outcome already at=0x%08"PFMT64x" from=0x%08"PFMT64x"\\n", at, from);
\t\t\t}
\t\t\t// if the function was already analyzed as a "loc.","""
    assert src.count(old) == 1, src.count(old)
    src = src.replace(old, new, 1)

    old = "\t\tif (r_anal_function_contains (fcn, from)) { // inner function"
    new = """\t\tif (r_anal_function_contains (fcn, from)) { // inner function
\t\t\tif (r70_want (at, from)) {
\t\t\t\tfprintf (r70_log (), "R70 outcome inner-suppress at=0x%08"PFMT64x" from=0x%08"PFMT64x" from_has_xrefs=%d\\n", at, from, (int)r_anal_xrefs_has_xrefs_at (core->anal, from));
\t\t\t}"""
    assert src.count(old) == 1, src.count(old)
    src = src.replace(old, new, 1)

    old = "\tconst bool analyzed = __core_anal_fcn (core, at, from, reftype, depth - 1);"
    new = """\tconst bool analyzed = __core_anal_fcn (core, at, from, reftype, depth - 1);
\tif (r70_want (at, from)) {
\t\tfprintf (r70_log (), "R70 outcome created=%d now_at=%d at=0x%08"PFMT64x" from=0x%08"PFMT64x"\\n", (int)analyzed, r_anal_get_function_at (core->anal, at) != NULL, at, from);
\t}"""
    assert src.count(old) == 1, src.count(old)
    src = src.replace(old, new, 1)

    open(CANAL, "w").write(src)
    print("PATCHED", CANAL)

if __name__ == "__main__":
    main()
