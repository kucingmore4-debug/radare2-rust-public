use crate::Arch;

pub fn registers(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86 => &[
            "eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp", "eip", "eflags",
        ],
        Arch::X86_64 => &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip", "eflags",
        ],
        Arch::Arm | Arch::ArmThumb => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp",
            "lr", "pc", "cpsr",
        ],
        Arch::Aarch64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
            "x26", "x27", "x28", "x29", "x30", "sp", "pc", "nzcv",
        ],
        Arch::Riscv32 | Arch::Riscv64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
            "x26", "x27", "x28", "x29", "x30", "x31", "pc",
        ],
        Arch::Mips | Arch::Mips64 | Arch::MipsGnu => &[
            "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5",
            "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1",
            "gp", "sp", "fp", "ra", "pc",
        ],
        Arch::Sparc | Arch::Sparc64 => &[
            "g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "o0", "o1", "o2", "o3", "o4", "o5",
            "sp", "o7", "l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "i0", "i1", "i2", "i3",
            "i4", "i5", "fp", "i7", "pc",
        ],
        Arch::PowerPc | Arch::PowerPc64 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "lr", "ctr", "pc", "cr",
        ],
        // Wasm reg profile (libr/arch/p/wasm/plugin.c): sp/pc/bp,
        // r0-r15 argument bank (the l[1024] locals bank is not
        // expanded here, like Java's l0-l15 cap).
        Arch::Wasm => &[
            "sp", "pc", "bp", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10",
            "r11", "r12", "r13", "r14", "r15",
        ],
        Arch::Avr => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "sp", "pc", "sreg",
        ],
        Arch::M6502 | Arch::M6502Cs => &["a", "x", "y", "sp", "pc", "p"],
        // m68k.gnu has no regs callback; the m68k profile applies.
        Arch::M68000 | Arch::M68kGnu => &[
            "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "a0", "a1", "a2", "a3", "a4", "a5",
            "a6", "a7", "pc", "sr",
        ],
        Arch::Xtensa => &[
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13",
            "a14", "a15", "pc", "sp",
        ],
        Arch::Bpf => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "pc",
        ],
        Arch::S390 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "pc",
        ],
        Arch::XCore => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sp", "lr",
            "pc",
        ],
        Arch::M680x => &["a", "b", "x", "y", "u", "s", "pc", "cc"],
        Arch::Tms320 => &[
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13",
            "a14", "a15", "a16", "a17", "a18", "a19", "a20", "a21", "a22", "a23", "a24", "a25",
            "a26", "a27", "a28", "a29", "a30", "a31", "b0", "b1", "b2", "b3", "b4", "b5", "b6",
            "b7", "b8", "b9", "b10", "b11", "b12", "b13", "b14", "b15", "b16", "b17", "b18", "b19",
            "b20", "b21", "b22", "b23", "b24", "b25", "b26", "b27", "b28", "b29", "b30", "b31",
            "pc",
        ],
        // The EVM has a stack, not registers; only the program
        // counter is meaningful here.
        Arch::Evm => &["pc"],
        Arch::Chip8 => &[
            "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "va", "vb", "vc", "vd",
            "ve", "vf", "i", "dt", "st", "pc", "sp",
        ],
        Arch::Bf => &["ptr", "brk", "pc", "scr", "kbd"],
        // i8080 reg profile (libr/arch/p/i8080/plugin.c): a, b, c,
        // d, e, h, l, psw (flags) plus sp/pc.
        Arch::I8080 => &["a", "b", "c", "d", "e", "h", "l", "psw", "sp", "pc"],
        // gb reg profile (libr/arch/p/gb/plugin.c): af/f/a, bc/b/c,
        // de/d/e, hl/h/l, sp, pc, flags Z/N/H/C.
        Arch::Gb => &[
            "af", "f", "a", "bc", "b", "c", "de", "d", "e", "hl", "h", "l", "sp", "pc", "Z", "N",
            "H", "C",
        ],
        // Z80: af/f/a, bc/b/c, de/d/e, hl/h/l, ix/ixh/ixl, iy/iyh/iyl,
        // sp, pc, i, r, flags Z/N/H/C (reference plugin register set).
        Arch::Z80 => &[
            "af", "f", "a", "bc", "b", "c", "de", "d", "e", "hl", "h", "l", "ix", "ixh", "ixl",
            "iy", "iyh", "iyl", "sp", "pc", "i", "r", "Z", "N", "H", "C",
        ],
        Arch::Sh | Arch::ShCs => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "gbr", "vbr", "mach", "macl", "pr", "pc", "sr",
        ],
        Arch::TriCore => &[
            "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13",
            "d14", "d15", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11",
            "a12", "a13", "a14", "a15", "pc", "psw",
        ],
        // tricore (GNU) plugin regs: a0-a15 (sp=a10), e/d pairs, pc
        // and the special-purpose registers from tricore.c.
        Arch::TriCoreGnu => &[
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "sp", "a10", "a11", "a12",
            "a13", "a14", "a15", "e0", "d0", "d1", "e2", "d2", "d3", "e4", "d4", "d5", "e6", "d6",
            "d7", "e8", "d8", "d9", "e10", "d10", "d11", "e12", "d12", "d13", "e14", "d14", "d15",
            "PSW", "PCXI", "FCX", "LCX", "ISP", "ICR", "PIPN", "BIV", "BTV", "pc", "SYSCON",
            "DCON2", "CSP", "MMUCON", "CPU_ID", "PSWEN", "CCUDR", "IECON", "TRAPV", "BBR", "DBGSR",
            "PCON",
        ],
        // Java bytecode (libr/arch/p/java/plugin.c regs): pc, sp, bp,
        // r0 and the sixteen locals l0-l15.
        Arch::Java => &[
            "pc", "sp", "bp", "r0", "l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8", "l9",
            "l10", "l11", "l12", "l13", "l14", "l15",
        ],
        // The null arch plugin's regs callback is compiled out.
        Arch::Null
        | Arch::Uxn
        | Arch::Ws
        | Arch::Malbolge
        | Arch::Jdh8
        | Arch::Propeller
        | Arch::Fslsp => &[],
        // mcs96/mcore plugin regs callbacks.
        Arch::Mcs96 => &["pc", "psw", "int_mask", "int_mask1"],
        Arch::Mcore => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "psr", "vbr", "epsr", "fpsr", "epc", "fpc", "ss0", "ss1", "ss2", "ss3",
            "ss4", "gcr", "gsr", "cpidr", "dcsr", "cwr", "cr16", "cfr", "ccr", "capr", "pacr",
            "prsr", "cr22", "cr23", "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
            "pc",
        ],
        Arch::E0c62 => &[
            "pc", "x", "xl", "xh", "xp", "y", "yl", "yh", "yp", "a", "b", "f", "C", "Z", "D", "I",
            "sp", "spl", "sph", "np", "halted", "sleeping", "pn", "t",
        ],
        Arch::Cosmac => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "ra", "rb", "rc", "rd",
            "re", "rf",
        ],
        // xap plugin has no regs callback.
        Arch::Xap => &[],
        // pdp11 plugin regs: r0-r7 (r30 in the profile is a
        // reference typo for the SP alias; not a real register).
        Arch::Pdp11 => &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"],
        // lm32 plugin regs: r0-r29 plus pc/sp/fp aliases.
        Arch::Lm32 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "pc", "sp", "fp",
        ],
        // or1k/snes plugins have no regs callback.
        Arch::Or1k | Arch::Snes => &[],
        // msp430 plugin regs: r0-r15 plus pc/sp/sr aliases and flags.
        Arch::Msp430 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "pc", "sp", "sr", "c", "z", "n", "v",
        ],
        // i4004 plugin regs (regs.h): r0-r15, pair regs, PC + stack PCs.
        Arch::I4004 => &[
            "r0", "r1", "r0r1", "r2", "r3", "r2r3", "r4", "r5", "r4r5", "r6", "r7", "r6r7", "r8",
            "r9", "r8r9", "r10", "r11", "r10r11", "r12", "r13", "r12r13", "r14", "r15", "r14r15",
            "PC", "PC1", "PC2", "PC3", "PC4", "PC5", "PC6", "PC7",
        ],
        // v810 plugin regs: r0-r31, pc, psw and flag bits.
        Arch::V810 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "pc", "psw", "np", "ep", "ae", "id", "cy",
            "ov", "s", "z",
        ],
        // nios2 plugin regs: pc plus r0-r31.
        Arch::Nios2 => &[
            "pc", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
            "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
            "r25", "r26", "r27", "r28", "r29", "r30", "r31",
        ],
        // lh5801 plugin regs.
        Arch::Lh5801 => &[
            "PC", "A", "F", "H", "V", "Z", "C", "U", "UH", "UL", "X", "XH", "XL", "Y", "YH", "YL",
        ],
        // dis plugin regs: pc/sp/fp/mp/r0.
        Arch::Dis => &["pc", "sp", "fp", "mp", "r0"],
        // cil plugin regs: pc/sp/r0/tmp plus a0-a31 and l0-l31.
        Arch::Cil => &[
            "pc", "sp", "r0", "tmp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9",
            "a10", "a11", "a12", "a13", "a14", "a15", "a16", "a17", "a18", "a19", "a20", "a21",
            "a22", "a23", "a24", "a25", "a26", "a27", "a28", "a29", "a30", "a31", "l0", "l1", "l2",
            "l3", "l4", "l5", "l6", "l7", "l8", "l9", "l10", "l11", "l12", "l13", "l14", "l15",
            "l16", "l17", "l18", "l19", "l20", "l21", "l22", "l23", "l24", "l25", "l26", "l27",
            "l28", "l29", "l30", "l31",
        ],
        // pickle plugin has no regs callback.
        Arch::Pickle => &[],
        // amd29k plugin regs (regs.h): pc, gp0-gp127, lr1-lr128.
        Arch::Amd29k => &[
            "pc", "gp0", "gp1", "gp2", "gp3", "gp4", "gp5", "gp6", "gp7", "gp8", "gp9", "gp10",
            "gp11", "gp12", "gp13", "gp14", "gp15", "gp16", "gp17", "gp18", "gp19", "gp20", "gp21",
            "gp22", "gp23", "gp24", "gp25", "gp26", "gp27", "gp28", "gp29", "gp30", "gp31", "gp32",
            "gp33", "gp34", "gp35", "gp36", "gp37", "gp38", "gp39", "gp40", "gp41", "gp42", "gp43",
            "gp44", "gp45", "gp46", "gp47", "gp48", "gp49", "gp50", "gp51", "gp52", "gp53", "gp54",
            "gp55", "gp56", "gp57", "gp58", "gp59", "gp60", "gp61", "gp62", "gp63", "gp64", "gp65",
            "gp66", "gp67", "gp68", "gp69", "gp70", "gp71", "gp72", "gp73", "gp74", "gp75", "gp76",
            "gp77", "gp78", "gp79", "gp80", "gp81", "gp82", "gp83", "gp84", "gp85", "gp86", "gp87",
            "gp88", "gp89", "gp90", "gp91", "gp92", "gp93", "gp94", "gp95", "gp96", "gp97", "gp98",
            "gp99", "gp100", "gp101", "gp102", "gp103", "gp104", "gp105", "gp106", "gp107",
            "gp108", "gp109", "gp110", "gp111", "gp112", "gp113", "gp114", "gp115", "gp116",
            "gp117", "gp118", "gp119", "gp120", "gp121", "gp122", "gp123", "gp124", "gp125",
            "gp126", "gp127", "lr1", "lr2", "lr3", "lr4", "lr5", "lr6", "lr7", "lr8", "lr9",
            "lr10", "lr11", "lr12", "lr13", "lr14", "lr15", "lr16", "lr17", "lr18", "lr19", "lr20",
            "lr21", "lr22", "lr23", "lr24", "lr25", "lr26", "lr27", "lr28", "lr29", "lr30", "lr31",
            "lr32", "lr33", "lr34", "lr35", "lr36", "lr37", "lr38", "lr39", "lr40", "lr41", "lr42",
            "lr43", "lr44", "lr45", "lr46", "lr47", "lr48", "lr49", "lr50", "lr51", "lr52", "lr53",
            "lr54", "lr55", "lr56", "lr57", "lr58", "lr59", "lr60", "lr61", "lr62", "lr63", "lr64",
            "lr65", "lr66", "lr67", "lr68", "lr69", "lr70", "lr71", "lr72", "lr73", "lr74", "lr75",
            "lr76", "lr77", "lr78", "lr79", "lr80", "lr81", "lr82", "lr83", "lr84", "lr85", "lr86",
            "lr87", "lr88", "lr89", "lr90", "lr91", "lr92", "lr93", "lr94", "lr95", "lr96", "lr97",
            "lr98", "lr99", "lr100", "lr101", "lr102", "lr103", "lr104", "lr105", "lr106", "lr107",
            "lr108", "lr109", "lr110", "lr111", "lr112", "lr113", "lr114", "lr115", "lr116",
            "lr117", "lr118", "lr119", "lr120", "lr121", "lr122", "lr123", "lr124", "lr125",
            "lr126", "lr127", "lr128",
        ],
        // ebc/cr16 plugins have no regs callback.
        Arch::Ebc | Arch::Cr16 => &[],
        // ptx regs callback (sass.inc.c): pc, r0-r254, ur0-ur63,
        // p0-p7, rz/urz/pt.
        Arch::Ptx => &[
            "pc", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
            "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24",
            "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r36",
            "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47", "r48",
            "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59", "r60",
            "r61", "r62", "r63", "r64", "r65", "r66", "r67", "r68", "r69", "r70", "r71", "r72",
            "r73", "r74", "r75", "r76", "r77", "r78", "r79", "r80", "r81", "r82", "r83", "r84",
            "r85", "r86", "r87", "r88", "r89", "r90", "r91", "r92", "r93", "r94", "r95", "r96",
            "r97", "r98", "r99", "r100", "r101", "r102", "r103", "r104", "r105", "r106", "r107",
            "r108", "r109", "r110", "r111", "r112", "r113", "r114", "r115", "r116", "r117", "r118",
            "r119", "r120", "r121", "r122", "r123", "r124", "r125", "r126", "r127", "r128", "r129",
            "r130", "r131", "r132", "r133", "r134", "r135", "r136", "r137", "r138", "r139", "r140",
            "r141", "r142", "r143", "r144", "r145", "r146", "r147", "r148", "r149", "r150", "r151",
            "r152", "r153", "r154", "r155", "r156", "r157", "r158", "r159", "r160", "r161", "r162",
            "r163", "r164", "r165", "r166", "r167", "r168", "r169", "r170", "r171", "r172", "r173",
            "r174", "r175", "r176", "r177", "r178", "r179", "r180", "r181", "r182", "r183", "r184",
            "r185", "r186", "r187", "r188", "r189", "r190", "r191", "r192", "r193", "r194", "r195",
            "r196", "r197", "r198", "r199", "r200", "r201", "r202", "r203", "r204", "r205", "r206",
            "r207", "r208", "r209", "r210", "r211", "r212", "r213", "r214", "r215", "r216", "r217",
            "r218", "r219", "r220", "r221", "r222", "r223", "r224", "r225", "r226", "r227", "r228",
            "r229", "r230", "r231", "r232", "r233", "r234", "r235", "r236", "r237", "r238", "r239",
            "r240", "r241", "r242", "r243", "r244", "r245", "r246", "r247", "r248", "r249", "r250",
            "r251", "r252", "r253", "r254", "ur0", "ur1", "ur2", "ur3", "ur4", "ur5", "ur6", "ur7",
            "ur8", "ur9", "ur10", "ur11", "ur12", "ur13", "ur14", "ur15", "ur16", "ur17", "ur18",
            "ur19", "ur20", "ur21", "ur22", "ur23", "ur24", "ur25", "ur26", "ur27", "ur28", "ur29",
            "ur30", "ur31", "ur32", "ur33", "ur34", "ur35", "ur36", "ur37", "ur38", "ur39", "ur40",
            "ur41", "ur42", "ur43", "ur44", "ur45", "ur46", "ur47", "ur48", "ur49", "ur50", "ur51",
            "ur52", "ur53", "ur54", "ur55", "ur56", "ur57", "ur58", "ur59", "ur60", "ur61", "ur62",
            "ur63", "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "rz", "urz", "pt",
        ],
        // lua regs callback: pc/sp plus r0-r255.
        Arch::Lua => &[
            "pc", "sp", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
            "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35",
            "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47",
            "r48", "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59",
            "r60", "r61", "r62", "r63", "r64", "r65", "r66", "r67", "r68", "r69", "r70", "r71",
            "r72", "r73", "r74", "r75", "r76", "r77", "r78", "r79", "r80", "r81", "r82", "r83",
            "r84", "r85", "r86", "r87", "r88", "r89", "r90", "r91", "r92", "r93", "r94", "r95",
            "r96", "r97", "r98", "r99", "r100", "r101", "r102", "r103", "r104", "r105", "r106",
            "r107", "r108", "r109", "r110", "r111", "r112", "r113", "r114", "r115", "r116", "r117",
            "r118", "r119", "r120", "r121", "r122", "r123", "r124", "r125", "r126", "r127", "r128",
            "r129", "r130", "r131", "r132", "r133", "r134", "r135", "r136", "r137", "r138", "r139",
            "r140", "r141", "r142", "r143", "r144", "r145", "r146", "r147", "r148", "r149", "r150",
            "r151", "r152", "r153", "r154", "r155", "r156", "r157", "r158", "r159", "r160", "r161",
            "r162", "r163", "r164", "r165", "r166", "r167", "r168", "r169", "r170", "r171", "r172",
            "r173", "r174", "r175", "r176", "r177", "r178", "r179", "r180", "r181", "r182", "r183",
            "r184", "r185", "r186", "r187", "r188", "r189", "r190", "r191", "r192", "r193", "r194",
            "r195", "r196", "r197", "r198", "r199", "r200", "r201", "r202", "r203", "r204", "r205",
            "r206", "r207", "r208", "r209", "r210", "r211", "r212", "r213", "r214", "r215", "r216",
            "r217", "r218", "r219", "r220", "r221", "r222", "r223", "r224", "r225", "r226", "r227",
            "r228", "r229", "r230", "r231", "r232", "r233", "r234", "r235", "r236", "r237", "r238",
            "r239", "r240", "r241", "r242", "r243", "r244", "r245", "r246", "r247", "r248", "r249",
            "r250", "r251", "r252", "r253", "r254", "r255",
        ],
        Arch::S1c88 => &[
            "ba", "a", "b", "hl", "l", "h", "ix", "iy", "sp", "pc", "pcl", "cb", "nb", "br", "ep",
            "xp", "yp", "sc", "z", "c", "v", "n", "d", "u", "i0", "i1", "cc", "f0", "f1", "f2",
            "f3",
        ],
        Arch::I8051 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "a", "b", "dptr", "dpl", "dph", "psw",
            "p", "ov", "ac", "c", "sp", "pc", "_code", "_idata", "_sfr", "_xdata", "_pdata",
        ],
        // Default (midrange) reg profile from pic/plugin.c.
        Arch::Pic => &[
            "indf0", "indf1", "pcl", "status", "c", "dc", "z", "pd", "to", "fsr0l", "fsr0h",
            "fsr1l", "fsr1h", "bsr", "wreg", "pclath", "intcon", "pc", "stkptr", "_sram", "_stack",
        ],
        Arch::Rsp => &[
            "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5",
            "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1",
            "gp", "sp", "s8", "ra", "pc", "$c0", "$c1", "$c2", "$c3", "$c4", "$c5", "$c6", "$c7",
            "$c8", "$c9", "$c10", "$c11", "$c12", "$c13", "$c14", "$c15", "$v0", "$v1", "$v2",
            "$v3", "$v4", "$v5", "$v6", "$v7", "$v8", "$v9", "$v10", "$v11", "$v12", "$v13",
            "$v14", "$v15", "$v16", "$v17", "$v18", "$v19", "$v20", "$v21", "$v22", "$v23", "$v24",
            "$v25", "$v26", "$v27", "$v28", "$v29", "$v30", "$v31", "$vco", "$vcc", "$vce",
        ],
        // dalvik plugin regs: v0-v255, ip/sp/bp/result/result_hi/exception.
        Arch::Dalvik => &[
            "v0",
            "v1",
            "v2",
            "v3",
            "v4",
            "v5",
            "v6",
            "v7",
            "v8",
            "v9",
            "v10",
            "v11",
            "v12",
            "v13",
            "v14",
            "v15",
            "v16",
            "v17",
            "v18",
            "v19",
            "v20",
            "v21",
            "v22",
            "v23",
            "v24",
            "v25",
            "v26",
            "v27",
            "v28",
            "v29",
            "v30",
            "v31",
            "v32",
            "v33",
            "v34",
            "v35",
            "v36",
            "v37",
            "v38",
            "v39",
            "v40",
            "v41",
            "v42",
            "v43",
            "v44",
            "v45",
            "v46",
            "v47",
            "v48",
            "v49",
            "v50",
            "v51",
            "v52",
            "v53",
            "v54",
            "v55",
            "v56",
            "v57",
            "v58",
            "v59",
            "v60",
            "v61",
            "v62",
            "v63",
            "v64",
            "v65",
            "v66",
            "v67",
            "v68",
            "v69",
            "v70",
            "v71",
            "v72",
            "v73",
            "v74",
            "v75",
            "v76",
            "v77",
            "v78",
            "v79",
            "v80",
            "v81",
            "v82",
            "v83",
            "v84",
            "v85",
            "v86",
            "v87",
            "v88",
            "v89",
            "v90",
            "v91",
            "v92",
            "v93",
            "v94",
            "v95",
            "v96",
            "v97",
            "v98",
            "v99",
            "v100",
            "v101",
            "v102",
            "v103",
            "v104",
            "v105",
            "v106",
            "v107",
            "v108",
            "v109",
            "v110",
            "v111",
            "v112",
            "v113",
            "v114",
            "v115",
            "v116",
            "v117",
            "v118",
            "v119",
            "v120",
            "v121",
            "v122",
            "v123",
            "v124",
            "v125",
            "v126",
            "v127",
            "v128",
            "v129",
            "v130",
            "v131",
            "v132",
            "v133",
            "v134",
            "v135",
            "v136",
            "v137",
            "v138",
            "v139",
            "v140",
            "v141",
            "v142",
            "v143",
            "v144",
            "v145",
            "v146",
            "v147",
            "v148",
            "v149",
            "v150",
            "v151",
            "v152",
            "v153",
            "v154",
            "v155",
            "v156",
            "v157",
            "v158",
            "v159",
            "v160",
            "v161",
            "v162",
            "v163",
            "v164",
            "v165",
            "v166",
            "v167",
            "v168",
            "v169",
            "v170",
            "v171",
            "v172",
            "v173",
            "v174",
            "v175",
            "v176",
            "v177",
            "v178",
            "v179",
            "v180",
            "v181",
            "v182",
            "v183",
            "v184",
            "v185",
            "v186",
            "v187",
            "v188",
            "v189",
            "v190",
            "v191",
            "v192",
            "v193",
            "v194",
            "v195",
            "v196",
            "v197",
            "v198",
            "v199",
            "v200",
            "v201",
            "v202",
            "v203",
            "v204",
            "v205",
            "v206",
            "v207",
            "v208",
            "v209",
            "v210",
            "v211",
            "v212",
            "v213",
            "v214",
            "v215",
            "v216",
            "v217",
            "v218",
            "v219",
            "v220",
            "v221",
            "v222",
            "v223",
            "v224",
            "v225",
            "v226",
            "v227",
            "v228",
            "v229",
            "v230",
            "v231",
            "v232",
            "v233",
            "v234",
            "v235",
            "v236",
            "v237",
            "v238",
            "v239",
            "v240",
            "v241",
            "v242",
            "v243",
            "v244",
            "v245",
            "v246",
            "v247",
            "v248",
            "v249",
            "v250",
            "v251",
            "v252",
            "v253",
            "v254",
            "v255",
            "ip",
            "sp",
            "bp",
            "result",
            "result_hi",
            "exception",
        ],
        Arch::Stm8 => &["pc", "sp", "x", "y", "a", "xh", "xl", "yh", "yl", "cc"],
        // bpf.mr plugin regs: z/a/x, m[0..15], pc/len, r0-r5, gp.
        Arch::BpfMr => &[
            "z", "a", "x", "m[0]", "m[1]", "m[2]", "m[3]", "m[4]", "m[5]", "m[6]", "m[7]", "m[8]",
            "m[9]", "m[10]", "m[11]", "m[12]", "m[13]", "m[14]", "m[15]", "pc", "len", "r0", "r1",
            "r2", "r3", "r4", "r5", "gp",
        ],
        // dalvik.ns plugin regs: ip/sp/bp and v0-v31.
        Arch::DalvikNs => &[
            "ip", "sp", "bp", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10",
            "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22",
            "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
        ],
        Arch::H8300 => &[
            "r0", "r0h", "r0l", "r1", "r1h", "r1l", "r2", "r2h", "r2l", "r3", "r3h", "r3l", "r4",
            "r4h", "r4l", "r5", "r5h", "r5l", "r6", "r6h", "r6l", "r7", "r7h", "r7l", "pc", "ccr",
            "I", "U1", "H", "U2", "N", "Z", "V", "C",
        ],
        // lanai plugin regs: r0-r19 (the profile stops there).
        Arch::Lanai => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "sp",
        ],
        // vax plugin regs, aliases included as listed.
        Arch::Vax => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "ap",
            "r13", "fp", "r14", "sp", "r15", "pc", "ps",
        ],
        // s390.gnu plugin regs: sb/sl/fp/ip/sp/lr/pc aliases, r0-r15.
        Arch::S390Gnu => &[
            "sb", "sl", "fp", "ip", "sp", "lr", "pc", "r0", "r1", "r2", "r3", "r4", "r5", "r6",
            "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        ],
        // alpha plugin regs: r0-r31, pc, lr0/lr1, fpcr.
        Arch::Alpha => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "pc", "lr0", "lr1", "fpcr",
        ],
        // hppa plugin regs, aliases included as listed.
        Arch::Hppa => &[
            "r0", "r1", "r2", "sp", "r3", "gp", "r4", "r5", "tp", "r6", "r7", "r8", "r9", "r10",
            "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
            "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "ep", "r31", "lp", "pc", "psw",
        ],
        // ppc.nz has no regs callback; the ppc profile applies.
        Arch::PpcNz => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "lr", "ctr", "pc", "cr",
        ],
        // any.as/any.vasm have no regs callback.
        Arch::AnyAs | Arch::AnyVasm => &[],
        // x86.nasm has no regs callback; the x86 profile applies.
        Arch::X86Nasm | Arch::X86Nz => &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip", "eflags",
        ],
        // loongarch plugin regs: lp64 names plus pc.
        Arch::LoongArch => &[
            "zero", "ra", "tp", "sp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1",
            "t2", "t3", "t4", "t5", "t6", "t7", "t8", "x", "fp", "s0", "s1", "s2", "s3", "s4",
            "s5", "s6", "s7", "s8", "pc",
        ],
        // sbpf plugin regs: r0-r10, sp alias of r10, pc.
        Arch::Sbpf => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "sp", "pc",
        ],
        // cris plugin regs: sp/acr/pc/srp aliases plus r0-r15.
        Arch::Cris => &[
            "sp", "acr", "pc", "srp", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9",
            "r10", "r11", "r12", "r13", "r14", "r15",
        ],
        // v850 plugin regs: r0-r29 with sp/gp/tp/ep/lp aliases, pc.
        Arch::V850 => &[
            "r0", "r1", "r2", "sp", "r3", "gp", "r4", "tp", "r5", "r6", "r7", "r8", "r9", "r10",
            "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
            "r23", "r24", "r25", "r26", "r27", "r28", "r29", "ep", "lp", "pc",
        ],
        // nds32 plugin regs: r0-r31 with a/s/t/p/fp/gp/lp/sp aliases, pc.
        Arch::Nds32 => &[
            "r0", "a0", "r1", "a1", "r2", "a2", "r3", "a3", "r4", "a4", "r5", "a5", "r6", "s0",
            "r7", "s1", "r8", "s2", "r9", "s3", "r10", "s4", "r11", "s5", "r12", "s6", "r13", "s7",
            "r14", "s8", "r15", "ta", "r16", "t0", "r17", "t1", "r18", "t2", "r19", "t3", "r20",
            "t4", "r21", "t5", "r22", "t6", "r23", "t7", "r24", "t8", "r25", "t9", "r26", "p0",
            "r27", "p1", "r28", "s9", "fp", "r29", "gp", "r30", "lp", "lr", "r31", "sp", "pc",
        ],
        // kvx plugin regs: r0-r63 (sp=r12, ra) plus pc.
        Arch::Kvx => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "r30", "r31", "r32", "r33", "r34", "r35", "r36", "r37",
            "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47", "r48", "r49",
            "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59", "r60", "r61",
            "r62", "r63", "ra", "pc",
        ],
        // pyc plugin regs: a0-a3, r0, sp, pc, bp.
        Arch::Pyc => &["a0", "a1", "a2", "a3", "r0", "sp", "pc", "bp"],
        // sm5xx plugin regs callback (libr/arch/p/sm5xx/plugin.c).
        Arch::Sm5xx => &[
            "acc", "bl", "bm", "bmask", "c", "skip", "w", "r", "sp", "pc",
        ],
        // The arc plugin's regs callback returns NULL for bits != 16;
        // the 16-bit (ARCompact) profile lists r0-r25, gp, fp, sp,
        // ilink1, ilink2, blink, lp_count and pcl.
        Arch::Arc | Arch::Arc600 | Arch::Arc700 => &[],
        Arch::ArcCompact | Arch::ArcCompact700 => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "gp", "fp", "sp", "ilink1", "ilink2", "blink", "lp_count", "pcl",
        ],
    }
}

pub fn program_counter(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "eip",
        Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz => "rip",
        Arch::Arm | Arch::ArmThumb | Arch::Aarch64 => "pc",
        Arch::Riscv32 | Arch::Riscv64 => "pc",
        Arch::Mips | Arch::Mips64 | Arch::MipsGnu => "pc",
        Arch::Sparc | Arch::Sparc64 => "pc",
        Arch::PowerPc | Arch::PowerPc64 => "pc",
        Arch::Wasm => "pc",
        Arch::Avr => "pc",
        Arch::M6502 | Arch::M6502Cs => "pc",
        Arch::M68000 | Arch::M68kGnu => "pc",
        Arch::Xtensa => "pc",
        Arch::Bpf => "pc",
        Arch::S390 | Arch::XCore | Arch::M680x | Arch::Tms320 | Arch::Evm => "pc",
        Arch::Chip8 => "pc",
        Arch::Bf => "pc",
        Arch::I8080 | Arch::Gb | Arch::Z80 => "pc",
        Arch::Sh
        | Arch::ShCs
        | Arch::TriCore
        | Arch::TriCoreGnu
        | Arch::LoongArch
        | Arch::Sbpf
        | Arch::Cris
        | Arch::V850
        | Arch::Nds32
        | Arch::Kvx
        | Arch::Pyc => "pc",
        Arch::Java
        | Arch::Null
        | Arch::Uxn
        | Arch::Ws
        | Arch::Malbolge
        | Arch::Jdh8
        | Arch::Propeller
        | Arch::Sm5xx
        | Arch::Fslsp
        | Arch::Mcs96
        | Arch::Mcore
        | Arch::E0c62
        | Arch::Xap
        | Arch::Pdp11
        | Arch::Lm32
        | Arch::Or1k
        | Arch::Msp430
        | Arch::Snes
        | Arch::V810
        | Arch::Nios2
        | Arch::Dis
        | Arch::Cil
        | Arch::Pickle
        | Arch::Ebc
        | Arch::Amd29k
        | Arch::Cr16
        | Arch::Ptx
        | Arch::Lua
        | Arch::S1c88
        | Arch::I8051
        | Arch::Pic
        | Arch::Stm8
        | Arch::H8300
        | Arch::Rsp => "pc",
        Arch::Dalvik | Arch::DalvikNs => "ip",
        Arch::Lanai => "r2",
        Arch::Vax
        | Arch::S390Gnu
        | Arch::Alpha
        | Arch::Hppa
        | Arch::PpcNz
        | Arch::AnyAs
        | Arch::AnyVasm => "pc",
        Arch::BpfMr => "pc",
        Arch::I4004 | Arch::Lh5801 => "PC",
        Arch::Cosmac => "r0",
        Arch::Arc | Arch::Arc600 | Arch::Arc700 | Arch::ArcCompact | Arch::ArcCompact700 => "pcl",
    }
}

pub fn stack_pointer(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 | Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz => "rsp",
        Arch::Arm | Arch::ArmThumb | Arch::Aarch64 => "sp",
        Arch::Riscv32 | Arch::Riscv64 => "sp",
        Arch::Mips | Arch::Mips64 | Arch::MipsGnu => "sp",
        Arch::Sparc | Arch::Sparc64 => "sp",
        Arch::PowerPc | Arch::PowerPc64 => "r1",
        Arch::Wasm => "sp",
        Arch::Avr => "sp",
        Arch::M6502 | Arch::M6502Cs => "sp",
        Arch::M68000 | Arch::M68kGnu => "a7",
        Arch::Xtensa => "a1",
        Arch::Bpf => "r10",
        Arch::S390 => "r15",
        Arch::XCore => "sp",
        Arch::M680x => "s",
        Arch::Tms320 => "b15",
        Arch::Evm => "sp",
        Arch::Chip8 => "sp",
        Arch::Bf => "brk",
        Arch::I8080 | Arch::Gb | Arch::Z80 => "sp",
        Arch::Sh | Arch::ShCs => "r15",
        Arch::LoongArch => "sp",
        Arch::Sbpf => "sp",
        Arch::Cris => "r14",
        Arch::V850 => "sp",
        Arch::Nds32 => "sp",
        Arch::Kvx => "r12",
        Arch::Pyc => "sp",
        Arch::TriCore | Arch::TriCoreGnu => "a10",
        Arch::Java
        | Arch::Null
        | Arch::Uxn
        | Arch::Ws
        | Arch::Malbolge
        | Arch::Jdh8
        | Arch::Propeller
        | Arch::Sm5xx
        | Arch::Fslsp
        | Arch::E0c62
        | Arch::Xap
        | Arch::Lm32
        | Arch::Or1k
        | Arch::Msp430
        | Arch::Snes
        | Arch::Dis
        | Arch::Cil
        | Arch::Pickle
        | Arch::Ebc
        | Arch::Cr16
        | Arch::Lua
        | Arch::S1c88
        | Arch::I8051
        | Arch::Dalvik
        | Arch::DalvikNs
        | Arch::Stm8
        | Arch::Rsp
        | Arch::Lh5801 => "sp",
        Arch::BpfMr => "gp",
        Arch::Lanai
        | Arch::Vax
        | Arch::S390Gnu
        | Arch::Alpha
        | Arch::Hppa
        | Arch::AnyAs
        | Arch::AnyVasm => "sp",
        Arch::PpcNz => "r1",
        Arch::H8300 => "r7",
        Arch::Pic => "stkptr",
        Arch::Amd29k => "gp1",
        Arch::Ptx => "r1",
        Arch::V810 => "r3",
        Arch::Nios2 => "r30",
        Arch::I4004 => "PC1",
        Arch::Pdp11 => "r6",
        Arch::Cosmac => "r1",
        Arch::Mcs96 => "r3",
        Arch::Mcore => "r1",
        Arch::Arc | Arch::Arc600 | Arch::Arc700 | Arch::ArcCompact | Arch::ArcCompact700 => "sp",
    }
}
