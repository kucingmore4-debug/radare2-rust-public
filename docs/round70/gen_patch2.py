#!/usr/bin/env python3
"""Round 70 patch 2: log __core_anal_fcn ref-following outcomes.

Extends the round-70 instrumentation in the scratch copy at
target/round70/ref-instr/libr/core/canal.c (the reference tree is
never modified). Moves the patch-1 helper block above
__core_anal_fcn, then logs, for every function whose extent contains
one of the 16 fired jump-table dispatches:
- "R70 refs-followed" when its walk ends R_ANAL_RET_END (its CODE
  refs, incl. jump-table case targets, are followed), and
- "R70 refs-skipped" when its walk ends in error (refs are followed
  only with anal.brokenrefs=true).
This identifies WHY the 15 bad sites' case targets are never
followed by default: their containing function fails. Usage:
python3 docs/round70/gen_patch2.py
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CANAL = os.path.join(ROOT, "target", "round70", "ref-instr", "libr", "core", "canal.c")


def main():
    src = open(CANAL).read()
    assert "R70 refs-followed" not in src, "patch 2 already applied"
    start = src.index("/* R70 instrumentation (patched COPY only")
    end = src.index("R_API bool r_core_anal_fcn(")
    helpers = src[start:end]
    assert "r70_dispatch" in helpers and "r70_log" in helpers
    src = src[:start] + src[end:]
    anchor = "static bool __core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {"
    assert src.count(anchor) == 1
    extra = """static bool r70_contains_dispatch(ut64 addr, ut64 size) {
\tsize_t i;
\tfor (i = 0; i < sizeof (r70_dispatch) / sizeof (*r70_dispatch); i++) {
\t\tif (addr <= r70_dispatch[i] && r70_dispatch[i] < addr + size) {
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}
"""
    src = src.replace(anchor, helpers + extra + anchor, 1)

    old = "\t\t\tr_anal_analyze_fcn_refs (core, fcn, depth);\n\t\t}\n\t} while (fcnlen != R_ANAL_RET_END);"
    assert src.count(old) == 1, src.count(old)
    new = """\t\t\tr_anal_analyze_fcn_refs (core, fcn, depth);
\t\t\tif (r70_contains_dispatch (fcn->addr, r_anal_function_linear_size (fcn))) {
\t\t\t\tfprintf (r70_log (), "R70 refs-followed fcn=0x%08"PFMT64x" name=%s size=%"PFMT64u" depth=%d\\n", fcn->addr, fcn->name ? fcn->name : "?", (ut64)r_anal_function_linear_size (fcn), depth);
\t\t\t\tfflush (r70_log ());
\t\t\t}
\t\t}
\t} while (fcnlen != R_ANAL_RET_END);"""
    src = src.replace(old, new, 1)

    old = """\t\t\tif (core->anal->opt.followbrokenfcnsrefs) {
\t\t\t\tr_anal_analyze_fcn_refs (core, fcn, depth);
\t\t\t}
\t\t\tgoto error;"""
    assert src.count(old) == 1, src.count(old)
    new = """\t\t\tif (core->anal->opt.followbrokenfcnsrefs) {
\t\t\t\tr_anal_analyze_fcn_refs (core, fcn, depth);
\t\t\t}
\t\t\tif (r70_contains_dispatch (fcn->addr, r_anal_function_linear_size (fcn))) {
\t\t\t\tfprintf (r70_log (), "R70 refs-skipped fcn=0x%08"PFMT64x" name=%s size=%"PFMT64u" fcnlen=%d depth=%d\\n", fcn->addr, fcn->name ? fcn->name : "?", (ut64)r_anal_function_linear_size (fcn), fcnlen, depth);
\t\t\t\tfflush (r70_log ());
\t\t\t}
\t\t\tgoto error;"""
    src = src.replace(old, new, 1)
    open(CANAL, "w").write(src)
    print("PATCH2 APPLIED", CANAL)


if __name__ == "__main__":
    main()
