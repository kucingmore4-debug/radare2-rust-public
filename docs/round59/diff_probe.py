#!/usr/bin/env python3
"""Round 59 probe: demangle_swift (via reference r2 `iD swift`),
mdmp + xtac vs reference 6.2.7 (synthetic fixtures).

mdmp64: AMD64 minidump with SystemInfo, one module (a minimal
PE64 with one .text section, one export TestFunc and one import
ExitProcess from KERNEL32.dll), a Memory64 list holding the loaded
image and a MemoryInfo list (EXECUTE_READ). mdmp32: x86 dump with
a Memory list only (no Memory64), so the reference finds no PE
bins (its get_paddr only matches Memory64 ranges). xtac: header +
2 address pairs, UTF-16 names, one BLCK stub, one linked-list
terminator entry.
"""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round59"); os.makedirs(WORK, exist_ok=True)

def u16le(s): return s.encode("utf-16-le")
def mdmp_str(s):
    b = u16le(s)
    return struct.pack("<I", len(b)) + b

def pe64_image():
    img = bytearray(0x2000)
    # DOS header
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3c, 0x80)
    # PE signature + COFF (machine 0x8664, 1 section, opt size 240)
    img[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 0x98
    struct.pack_into("<H", img, opt, 0x20b)          # PE32+
    struct.pack_into("<I", img, opt + 16, 0x1000)    # AddressOfEntryPoint
    struct.pack_into("<Q", img, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<II", img, opt + 32, 0x1000, 0x200)  # Section/FileAlignment
    struct.pack_into("<I", img, opt + 56, 0x2000)    # SizeOfImage
    struct.pack_into("<I", img, opt + 60, 0x200)     # SizeOfHeaders
    struct.pack_into("<I", img, opt + 108, 16)       # NumberOfRvaAndSizes
    struct.pack_into("<II", img, opt + 112, 0x1000, 0x60)  # Export dir RVA/size
    struct.pack_into("<II", img, opt + 120, 0x1100, 0x60)  # Import dir RVA/size
    # .text section header at opt+240
    sh = opt + 240
    img[sh:sh+8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", img, sh + 8, 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # .text contents at RVA 0x1000: export dir + import dir + code
    struct.pack_into("<IIHHIIIIIII", img, 0x1000, 0, 0, 0, 0, 0x1028, 1, 1, 1, 0x1038, 0x103c, 0x1040)
    # NB: the exported function must NOT sit at the export directory
    # RVA (0x1000): both goblin and the reference treat an export RVA
    # inside the export directory range as a forwarder string.
    struct.pack_into("<I", img, 0x1038, 0x11f0)      # AddressOfFunctions[0]
    struct.pack_into("<I", img, 0x103c, 0x1044)      # AddressOfNames[0]
    struct.pack_into("<H", img, 0x1040, 0)           # AddressOfNameOrdinals[0]
    img[0x1028:0x1028+9] = b"test.exe\0"
    img[0x1044:0x1044+9] = b"TestFunc\0"
    # import descriptor at 0x1100, ILT 0x1128, name 0x1140, IAT 0x1150, hint/name 0x1160
    struct.pack_into("<IIIII", img, 0x1100, 0x1128, 0, 0, 0x1140, 0x1150)
    struct.pack_into("<Q", img, 0x1128, 0x1160)
    struct.pack_into("<Q", img, 0x1150, 0x1160)
    img[0x1140:0x1140+13] = b"KERNEL32.dll\0"
    struct.pack_into("<H", img, 0x1160, 0)
    img[0x1162:0x1162+12] = b"ExitProcess\0"
    img[0x1000 + 0x1f0:0x1000 + 0x1f4] = b"\x90\x90\x90\xc3"
    return bytes(img)

def module_struct(base, size, name_rva, sig=0, fms=0, fls=0):
    m = struct.pack("<QIIII", base, size, 0, 0, name_rva)
    m += struct.pack("<13I", sig, 0, fms, fls, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    m += struct.pack("<II", 0, 0) + struct.pack("<II", 0, 0)
    m += struct.pack("<QQ", 0, 0)
    assert len(m) == 108, len(m)
    return m

def build_mdmp64():
    img = pe64_image()
    sysinfo = struct.pack("<HHHBBIIIIIHH", 9, 0, 0, 1, 1, 10, 0, 19045, 2, 0, 0, 0)
    sysinfo += b"\0" * (56 - len(sysinfo))
    meminfo = struct.pack("<IIQ", 16, 48, 1)
    meminfo += struct.pack("<QQIIQIIII", 0x140000000, 0x140000000, 0x40, 0, 0x2000, 0x1000, 0x20, 0x1000000, 0)
    assert len(meminfo) == 16 + 48, len(meminfo)
    # layout: header 32 + directory 48, then streams in order
    hdr_size, dir_size = 32, 48
    off = hdr_size + dir_size
    sys_off, mod_off, mem64_off, meminfo_off = off, off + len(sysinfo), off + len(sysinfo) + 4 + 108, off + len(sysinfo) + 4 + 108 + 32
    modname_off = meminfo_off + len(meminfo)
    img_off = modname_off + len(mdmp_str("C:\\test\\test.exe"))
    module = module_struct(0x140000000, 0x2000, modname_off, 0xFEEF04BD, 0x000A0000, 0x4A5D0001)
    mem64 = struct.pack("<QQ", 1, img_off) + struct.pack("<QQ", 0x140000000, 0x2000)
    streams = [(7, sysinfo), (4, struct.pack("<I", 1) + module),
               (9, mem64), (16, meminfo)]
    entries = []
    blobs = b""
    off = hdr_size + dir_size
    for typ, payload in streams:
        entries.append((typ, len(payload), off))
        blobs += payload
        off += len(payload)
    blobs += mdmp_str("C:\\test\\test.exe")
    blobs += img
    hdr = struct.pack("<IIIIIIQ", 0x504D444D, 0xA793, len(streams), hdr_size, 0, 0, 0)
    assert len(hdr) == 32
    directory = b"".join(struct.pack("<III", t, s, o) for t, s, o in entries)
    return hdr + directory + blobs

def build_mdmp32():
    # x86 dump: Memory list only, one module, no Memory64 -> no PE bins.
    sysinfo = struct.pack("<HHHBBIIIIIHH", 0, 0, 0, 1, 1, 10, 0, 19045, 2, 0, 0, 0)
    sysinfo += b"\0" * (56 - len(sysinfo))
    meminfo = struct.pack("<IIQ", 16, 48, 1)
    meminfo += struct.pack("<QQIIQIIII", 0x400000, 0x400000, 0x04, 0, 0x1000, 0x1000, 0x04, 0x20000, 0)
    hdr_size, dir_size = 32, 48
    off = hdr_size + dir_size
    sys_off = off
    mod_off = off + len(sysinfo)
    mem_off = mod_off + 4 + 108
    meminfo_off = mem_off + 4 + 16
    modname_off = meminfo_off + len(meminfo)
    memdata_off = modname_off + len(mdmp_str("C:\\test\\app32.exe"))
    module = module_struct(0x400000, 0x1000, modname_off)
    mem = struct.pack("<I", 1) + struct.pack("<QII", 0x400000, 0x1000, memdata_off)
    streams = [(7, sysinfo), (4, struct.pack("<I", 1) + module), (5, mem), (16, meminfo)]
    entries = []
    blobs = b""
    off = hdr_size + dir_size
    for typ, payload in streams:
        entries.append((typ, len(payload), off))
        blobs += payload
        off += len(payload)
    blobs += mdmp_str("C:\\test\\app32.exe")
    blobs += b"\x90" * 0x1000
    hdr = struct.pack("<IIIIIIQ", 0x504D444D, 0xA793, len(streams), hdr_size, 0, 0, 0)
    directory = b"".join(struct.pack("<III", t, s, o) for t, s, o in entries)
    return hdr + directory + blobs

def build_xtac():
    mod = u16le("test.dll")
    nt = u16le("\\??\\C:\\test\\test.dll")
    # layout built sequentially: header, pairs, mod, nt, stub, list
    pairs_off = 56
    mod_off = pairs_off + 16
    nt_off = mod_off + len(mod)
    stub_off = nt_off + len(nt)
    list_off = stub_off + 16
    hdr = bytearray(56)
    hdr[0:4] = b"XTAC"
    struct.pack_into("<13I", hdr, 4, 1, 0, pairs_off, 2, mod_off, len(mod), nt_off, len(nt),
                     stub_off, stub_off, 0x20, list_off, list_off)
    pairs = struct.pack("<IIII", 0x1000, 0x2000, 0x1010, 0x2010)
    stub = b"BLCK" + struct.pack("<III", 0x40, 0, 0)
    lst = struct.pack("<I", 0x0FFFFFFF)
    data = bytes(hdr) + pairs + mod + nt + stub + lst
    assert len(data) == list_off + 4, len(data)
    return data

FIXTURES = {
    "game64.dmp": build_mdmp64(),
    "game32.dmp": build_mdmp32(),
    "game.xtac": build_xtac(),
    "bad.dmp": b"MDMP\x93\xa7" + b"\0" * 40,
}
for name, data in FIXTURES.items():
    open(os.path.join(WORK, name), "wb").write(data)

ok = total = 0
def check(label, ref, ours):
    global ok, total
    total += 1; ok += ref == ours
    if ref != ours: print(f"DIFF {label}: ref={ref!r} ours={ours!r}")
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env,
                       stdin=subprocess.DEVNULL, timeout=60)
    return r.returncode, re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
def ref_json(args, name):
    rc, out = run([os.path.join(REF, "rabin2")] + args + [os.path.join(WORK, name)], ENV)
    line = next((l for l in out.splitlines() if l.startswith("{")), None)
    return rc, json.loads(line) if rc == 0 and line else None
def our_json(args, name):
    rc, out = run([os.path.join(ROOT, "target/release/rabin2")] + args +
                  [os.path.join(WORK, name)])
    return rc, json.loads(out) if rc == 0 and out.strip().startswith("{") else None

ARGS = ["-j", "-I", "-S", "-s", "-e", "-i"]  # no -x: extraction writes to cwd and fails on re-run for both
for name in ["game64.dmp", "game32.dmp", "game.xtac"]:
    rc, rj = ref_json(ARGS, name)
    orc, oj = our_json(ARGS, name)
    check(f"{name} ref rc", 0, rc)
    check(f"{name} our rc", 0, orc)
    if rj is None or oj is None:
        print(f"SKIP {name}: ref={rj is not None} ours={oj is not None}")
        continue
    check(f"{name} arch/bits", (rj["info"]["arch"], rj["info"]["bits"]),
          (oj["info"]["arch"], oj["info"]["bits"]))
    rsecs = [(s["name"], s["paddr"], s["size"], s["vaddr"], s["vsize"]) for s in rj["sections"]]
    osecs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"]) for s in oj["sections"]]
    check(f"{name} sections", rsecs, osecs)
    rent = [(e["paddr"], e["vaddr"], e["baddr"], e["haddr"], e["type"]) for e in rj["entries"]]
    oent = [(e["paddr"], e["vaddr"], e["baddr"], e["haddr"], e["type"]) for e in oj["entries"]]
    check(f"{name} entries", rent, oent)
    # Reference prefixes imported symbols "imp." in rabin2 JSON and
    # uses SCREAMING kind/bind; ours uses the bare name and Rust
    # variant casing — normalize both before comparing.
    def norm_sym(nm, kind, bind):
        nm = nm[4:] if nm.startswith("imp.") else nm
        return (nm, kind.upper(), "NONE" if bind.upper() == "UNKNOWN" else bind.upper())
    rsyms = [norm_sym(s["name"], s["type"], s["bind"]) + (s["vaddr"],) for s in rj["symbols"]]
    osyms = [norm_sym(s["name"], s["kind"], s["bind"]) + (s["addr"],) for s in oj["symbols"]]
    check(f"{name} symbols", rsyms, osyms)
    # Import libs: the reference JSON carries libname; ours does not
    # expose it in the symbol-shaped import list (BinFile.imports
    # carries it), so compare names only here.
    rimps = sorted(i["name"] for i in rj["imports"])
    oimps = sorted(i["name"] for i in oj["imports"])
    check(f"{name} imports", rimps, oimps)
    rexps = [(e["name"], e["vaddr"]) for e in rj.get("exports", [])]
    oexps = [(e["name"], e["addr"]) for e in oj.get("exports", [])]
    check(f"{name} exports", rexps, oexps)

# bad.dmp: reference cannot open (no streams); ours must not claim mdmp
rc, _ = ref_json(["-j", "-I"], "bad.dmp")
check("bad ref fails", True, rc != 0)
orc, oj = our_json(["-j", "-I"], "bad.dmp")
check("bad not mdmp", True, oj is None or oj["info"]["format"] != "mdmp")

# swift demangling: the unit test in crates/bin/tests/demangle.rs
# compares OUR demangler against EXPECTED; here the LIVE reference
# (`iD swift`, trylib=false) is compared against the same EXPECTED,
# so the two together are a transitive differential check.
EXPECTED = {
    "$sSi": "Swift.Int",
    "$sSd": "Swift.Double",
    "$sSf": "Swift.Float",
    "$sSb": "Swift.Bool",
    "$sSu": "Swift.UInt",
    "$sSS": "Swift.String",
    "$sSa": "Swift.Array",
    "$sSq": "Swift.Optional",
    "$sSD": "Swift.Dictionary",
    "$sSH": "Swift.Set",
    "_$sSo8UIButtonC": "__C.UIButton",
    "_$sSo11UITableViewC": "__C.UITableView",
    "_TtCs12_SwiftObject": "Swift._SwiftObject",
    "_TtCs7_NSZone": "Swift._NSZone",
    "_$s10HomeWallet0A13DeeplinkModelV10launchIDFASSSgvM": "HomeWallet.DeeplinkModel.launchIDFA(...SgvM)",
    "_$s10HomeWallet0A12FileProviderC013getContentsOfC04with4type10Foundation4DataVSgSS_SStF": "HomeWallet.FileProvider.getContentsOf.with.type__String(...tF)",
    "_$s10HomeWallet0A13DeeplinkModelV6pageIdSSSgvpfi": "HomeWallet.DeeplinkModel.pageId(...Sgvpfi)",
    "_$s10CartFacade0aB13ModalItemViewC14moreItemsLabelSo7UILabelCSgvgTq": "CartFacade.'.ModalItemView.moreItemsLabel.UILabel(...gvgTq)",
    "$s9CryptoKit4P384O12KeyAgreementO07PrivateD0V20compactRepresentableAGSb_tcfC": "CryptoKit.P384.KeyAgreement.Private(...cfC)",
    "$s9CryptoKit8Curve448O7SigningO9PublicKeyV17rawRepresentationAGx_tKc10Foundation15ContiguousBytesRzlufC": "CryptoKit.Curve448.Signing.PublicKey.rawRepresentation.Foundation.ContiguousBytes(...lufC)",
    "s9CryptoKit8Curve448O7SigningO9PublicKeyV16isValidSignature_3forSbx_q_t10Foundation12DataProtocolRzAjKR_r0_lF": "CryptoKit.Curve448.Signing.PublicKey.isValidSignature.for.Foundation.DataProtocol...r0_lF",
    "$s9CryptoKit8Curve448O7SigningO9PublicKeyV17rawRepresentation10Foundation4DataVvg": "CryptoKit.Curve448.Signing.PublicKey.rawRepresentation.Foundation.Data...Vvg",
    "s16IOSSecuritySuite11FailedCheckO30restrictedDirectoriesWriteableyA2CmFWC": "IOSSecuritySuite.FailedCheck.restrictedDirectoriesWriteable(...A2CmFWC)",
    "s16IOSSecuritySuiteAAC14denySymbolHook_2at10imageSlideySS_SPySo11mach_headerVGSitFZ": "IOSSecuritySuite..denySymbolHook.at.imageSlide(...eaderVGSitFZ)",
    "s16IOSSecuritySuiteAAC16amIRuntimeHooked13dyldAllowList14detectionClass8selector02isJ6MethodSbSaySSG_yXlXp10ObjectiveC8SelectorVSbtFZ": "IOSSecuritySuite..amIRuntimeHooked.dyldAllowList(...XlXp10ObjectiveC8SelectorVSbtFZ)",
    "_$s13PasswordCheck11ContentViewV4bodyQrvg7SwiftUI05TupleD0VyAE0D0PAEE7paddingyQrAE4EdgeO3SetV_12CoreGraphics7CGFloatVSgtFQOyAE4TextV_Qo__AiEEAJyQrAN_ARtFQOyAiEE14textFieldStyleyQrqd__AE0oqR0Rd__lFQOyAE06SecureQ0VyATG_AE013RoundedBorderoqR0VQo__Qo_AiEE5alert11isPresented7contentQrAE7BindingVySbG_AE5AlertVyXEtFQOyAE6ButtonVyAiEE12cornerRadius_11antialiasedQrAQ_SbtFQOyAiEE15foregroundColoryQrAE5ColorVSgFQOyAiEE10background_20ignoresSafeAreaEdgesQrqd___ANtAE05ShapeR0Rd__lFQOyAU_A17_Qo__Qo__Qo_G_Qo_tGyXEfU_yycfU_": "PasswordCheck.ContentView.body.SwiftUI.Tuple...D0VyAE0D0PAEE7paddingyQrAE4EdgeO3SetV_12CoreGraphics7CGFloatVSgtFQOyAE4TextV_Qo__AiEEAJyQrAN_ARtFQOyAiEE14textFieldStyleyQrqd__AE0oqR0Rd__lFQOyAE06SecureQ0VyATG_AE013RoundedBorderoqR0VQo__Qo_AiEE5alert11isPresented7contentQrAE7BindingVySbG_AE5AlertVyXEtFQOyAE6ButtonVyAiEE12cornerRadius_11antialiasedQrAQ_SbtFQOyAiEE15foregroundColoryQrAE5ColorVSgFQOyAiEE10background_20ignoresSafeAreaEdgesQrqd___ANtAE05ShapeR0Rd__lFQOyAU_A17_Qo__Qo__Qo_G_Qo_tGyXEfU_yycfU_",
}
cmds = "\n".join(f"iD swift {s}" for s in EXPECTED)
rc, out = run([os.path.join(REF, "r2"), "-q", "-e", "bin.demangle.trylib=false",
               "-c", cmds, "--"], ENV)
ref_lines = [l for l in out.splitlines() if l.strip()]
check("swift ref count", len(EXPECTED), len(ref_lines))
for sym, line in zip(EXPECTED, ref_lines):
    check(f"swift ref {sym[:30]}", EXPECTED[sym], line)

print(f"{ok}/{total} checks passed")
