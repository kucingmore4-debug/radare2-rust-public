#!/usr/bin/env python3
"""Round 71 patch 3: log the walk-end reason for the 6 neither-line
jump-table sites from round 70.

Extends the round-70 instrumentation in the scratch copy at
target/round70/ref-instr/libr/core/canal.c (the reference tree is
never modified). Round 70 proved gate (a) for 10 of the 16 sites
(1 refs-followed, 9 refs-skipped) but 6 sites
(0x1aa74f0, 0x1bda620, 0x1c422d8, 0x20f27a8, 0x22d0c10, 0x23957fc)
produced neither line, so their dispatch-owning walk never reaches
either logged branch. Patch 2 only logs the two branches inside
the do-while loop, and only when the function's LINEAR size
contains the dispatch. The silent exits are:
- `fcnlen == 0` -> `goto error` (before the refs-skipped log),
- `!r_anal_add_function` -> `break` (leaves the loop silently),
- `r_cons_is_breaked` -> `break`,
- region lookup failures -> `goto error`,
- a walk that completes but whose function was clipped so the
  linear size no longer contains the dispatch at log time
  (the refs-followed/skipped checks would both miss it, while
  `r_anal_function_max_addr` still covers it).
This patch logs all of those, gated on the 6 neither dispatches,
plus an entry log for the 6 switchfn starts (and any function
starting within 0x4000 below a neither dispatch, i.e. a caller
that could swallow it). Log goes to $R71_LOG.
Usage: python3 docs/round71/gen_patch3.py
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CANAL = os.path.join(ROOT, "target", "round70", "ref-instr", "libr", "core", "canal.c")

HELPERS = """/* R71 instrumentation (patched COPY only, never in the reference tree):
 * walk-end reasons for the 6 neither-line jump-table sites of round 70.
 * Log goes to $R71_LOG, or stderr if unset. */
static const ut64 r71_dispatch[] = {
\t0x1aa74f0ULL, 0x1bda620ULL, 0x1c422d8ULL, 0x20f27a8ULL, 0x22d0c10ULL, 0x23957fcULL,
};
static const ut64 r71_switchfn[] = {
\t0x1aa7480ULL, 0x1bda608ULL, 0x1c4229cULL, 0x20f275cULL, 0x22d0bacULL, 0x23957a4ULL,
};
static bool r71_contains_neither(ut64 addr, ut64 size) {
\tsize_t i;
\tfor (i = 0; i < sizeof (r71_dispatch) / sizeof (*r71_dispatch); i++) {
\t\tif (addr <= r71_dispatch[i] && r71_dispatch[i] < addr + size) {
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}
static bool r71_want_entry(ut64 at) {
\tsize_t i;
\tfor (i = 0; i < sizeof (r71_switchfn) / sizeof (*r71_switchfn); i++) {
\t\tif (at == r71_switchfn[i]) {
\t\t\treturn true;
\t\t}
\t}
\tfor (i = 0; i < sizeof (r71_dispatch) / sizeof (*r71_dispatch); i++) {
\t\tif (at <= r71_dispatch[i] && r71_dispatch[i] < at + 0x4000) {
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}
static FILE *r71_log(void) {
\tstatic FILE *f = NULL;
\tstatic bool done = false;
\tif (!done) {
\t\tdone = true;
\t\tconst char *p = getenv ("R71_LOG");
\t\tf = p ? fopen (p, "w") : stderr;
\t\tif (!f) {
\t\t\tf = stderr;
\t\t}
\t}
\treturn f;
}
"""

LOG_LINE = (
    'fprintf (r71_log (), "R71 {kind} fcn=0x%08"PFMT64x" size=%"PFMT64u" max=0x%08"PFMT64x" '
    'fcnlen=%d depth=%d\\n", fcn->addr, (ut64)r_anal_function_linear_size (fcn), '
    '(ut64)r_anal_function_max_addr (fcn), fcnlen, depth);\n\t\t\t\tfflush (r71_log ());'
)


def log_if_contains(kind, indent="\t\t\t"):
    return (
        f"{indent}if (r71_contains_neither (fcn->addr, r_anal_function_linear_size (fcn)) ||\n"
        f"{indent}\tr71_contains_neither (fcn->addr, r_anal_function_max_addr (fcn) - fcn->addr)) {{\n"
        f"{indent}\t{LOG_LINE.replace('{kind}', kind)}\n"
        f"{indent}}}"
    )


def main():
    src = open(CANAL).read()
    assert "R71 instrumentation" not in src, "patch 3 already applied"
    assert "R70 refs-followed" in src, "patch 2 missing from the copy"
    anchor = "static bool __core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {"
    assert src.count(anchor) == 1
    src = src.replace(anchor, HELPERS + anchor, 1)

    # Entry log, right after the function address is set.
    old = "\tfcn->addr = at;\n"
    assert src.count(old) == 1
    new = (
        "\tfcn->addr = at;\n"
        "\tif (r71_want_entry (at)) {\n"
        "\t\tfprintf (r71_log (), \"R71 enter at=0x%08\"PFMT64x\" from=0x%08\"PFMT64x\" depth=%d\\n\", at, from, depth);\n"
        "\t\tfflush (r71_log ());\n"
        "\t}\n"
    )
    src = src.replace(old, new, 1)

    # Region lookup failure before the loop.
    old = (
        "\tRIORegion region;\n"
        "\tif (!r_io_get_region_at (core->io, &region, at + r_anal_function_linear_size (fcn))) {\n"
        "\t\tgoto error;\n"
        "\t}\n"
    )
    assert src.count(old) == 1
    new = (
        "\tRIORegion region;\n"
        "\tif (!r_io_get_region_at (core->io, &region, at + r_anal_function_linear_size (fcn))) {\n"
        "\t\tif (r71_want_entry (at)) {\n"
        "\t\t\tfprintf (r71_log (), \"R71 regionfail at=0x%08\"PFMT64x\" from=0x%08\"PFMT64x\" depth=%d\\n\", at, from, depth);\n"
        "\t\t\tfflush (r71_log ());\n"
        "\t\t}\n"
        "\t\tgoto error;\n"
        "\t}\n"
    )
    src = src.replace(old, new, 1)

    # fcnlen == 0 -> goto error (silent: before the refs-skipped log).
    old = (
        "\t\tif (fcnlen == 0) {\n"
        "\t\t\tR_LOG_DEBUG (\"Analyzed function size is 0 at 0x%08\"PFMT64x, at + delta);\n"
        "\t\t\tgoto error;\n"
        "\t\t}\n"
    )
    assert src.count(old) == 1
    new = (
        "\t\tif (fcnlen == 0) {\n"
        "\t\t\tR_LOG_DEBUG (\"Analyzed function size is 0 at 0x%08\"PFMT64x, at + delta);\n"
        + log_if_contains("zero", "\t\t\t")
        + "\n"
        "\t\t\tgoto error;\n"
        "\t\t}\n"
    )
    src = src.replace(old, new, 1)

    # r_cons_is_breaked -> break (silent loop exit). The block text
    # occurs twice in canal.c; anchor with the following line.
    old = (
        "\t\tif (r_cons_is_breaked (core->cons)) {\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tfcnlen = r_anal_function (core->anal, fcn, at + delta, reftype);\n"
    )
    assert src.count(old) == 1
    new = (
        "\t\tif (r_cons_is_breaked (core->cons)) {\n"
        + log_if_contains("consbreak", "\t\t\t")
        + "\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\tfcnlen = r_anal_function (core->anal, fcn, at + delta, reftype);\n"
    )
    src = src.replace(old, new, 1)

    # !r_anal_add_function -> break (silent loop exit).
    old = (
        "\t\t\tif (!r_anal_add_function (core->anal, fcn)) {\n"
        "\t\t\t\tr_anal_function_free (fcn);\n"
        "\t\t\t\tfcn = NULL;\n"
        "\t\t\t\tbreak;\n"
        "\t\t\t}\n"
    )
    assert src.count(old) == 1
    new = (
        "\t\t\tif (!r_anal_add_function (core->anal, fcn)) {\n"
        + log_if_contains("addfail", "\t\t\t\t")
        + "\n"
        "\t\t\t\tr_anal_function_free (fcn);\n"
        "\t\t\t\tfcn = NULL;\n"
        "\t\t\t\tbreak;\n"
        "\t\t\t}\n"
    )
    src = src.replace(old, new, 1)

    # Error branch: patch 2 logs refs-skipped on linear-size
    # containment; also log when only max_addr contains the dispatch
    # (function clipped below the dispatch at log time).
    old = (
        "\t\t\tif (r70_contains_dispatch (fcn->addr, r_anal_function_linear_size (fcn))) {\n"
        "\t\t\t\tfprintf (r70_log (), \"R70 refs-skipped fcn=0x%08\"PFMT64x\" name=%s size=%\"PFMT64u\" fcnlen=%d depth=%d\\n\", fcn->addr, fcn->name ? fcn->name : \"?\", (ut64)r_anal_function_linear_size (fcn), fcnlen, depth);\n"
        "\t\t\t\tfflush (r70_log ());\n"
        "\t\t\t}\n"
    )
    assert src.count(old) == 1
    new = old + (
        "\t\t\tif (!r70_contains_dispatch (fcn->addr, r_anal_function_linear_size (fcn)) &&\n"
        "\t\t\t\tr71_contains_neither (fcn->addr, r_anal_function_max_addr (fcn) - fcn->addr)) {\n"
        "\t\t\t\tfprintf (r71_log (), \"R71 error-max fcn=0x%08\"PFMT64x\" size=%\"PFMT64u\" max=0x%08\"PFMT64x\" fcnlen=%d depth=%d\\n\", fcn->addr, (ut64)r_anal_function_linear_size (fcn), (ut64)r_anal_function_max_addr (fcn), fcnlen, depth);\n"
        "\t\t\t\tfflush (r71_log ());\n"
        "\t\t\t}\n"
    )
    src = src.replace(old, new, 1)

    # Loop exit (normal completion path): log when either extent
    # contains a neither dispatch. This catches a walk that
    # completes but whose linear size was clipped below the dispatch
    # before the refs-followed check ran.
    old = "\t} while (fcnlen != R_ANAL_RET_END);\n"
    assert src.count(old) == 1
    new = (
        "\t} while (fcnlen != R_ANAL_RET_END);\n"
        "\n"
        "\tif (fcn && (r71_contains_neither (fcn->addr, r_anal_function_linear_size (fcn)) ||\n"
        "\t\tr71_contains_neither (fcn->addr, r_anal_function_max_addr (fcn) - fcn->addr))) {\n"
        "\t\tfprintf (r71_log (), \"R71 loop-exit fcn=0x%08\"PFMT64x\" size=%\"PFMT64u\" max=0x%08\"PFMT64x\" fcnlen=%d depth=%d\\n\", fcn->addr, (ut64)r_anal_function_linear_size (fcn), (ut64)r_anal_function_max_addr (fcn), fcnlen, depth);\n"
        "\t\tfflush (r71_log ());\n"
        "\t}\n"
    )
    src = src.replace(old, new, 1)

    open(CANAL, "w").write(src)
    print("PATCH3 APPLIED", CANAL)


if __name__ == "__main__":
    main()
