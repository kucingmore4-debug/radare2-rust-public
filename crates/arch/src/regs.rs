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
        Arch::Mips | Arch::Mips64 => &[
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
        Arch::M68000 => &[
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
        Arch::Sh => &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "gbr", "vbr", "mach", "macl", "pr", "pc", "sr",
        ],
        Arch::TriCore => &[
            "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13",
            "d14", "d15", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11",
            "a12", "a13", "a14", "a15", "pc", "psw",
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
        // sm5xx plugin regs callback (libr/arch/p/sm5xx/plugin.c).
        Arch::Sm5xx => &[
            "acc", "bl", "bm", "bmask", "c", "skip", "w", "r", "sp", "pc",
        ],
    }
}

pub fn program_counter(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "eip",
        Arch::X86_64 => "rip",
        Arch::Arm | Arch::ArmThumb | Arch::Aarch64 => "pc",
        Arch::Riscv32 | Arch::Riscv64 => "pc",
        Arch::Mips | Arch::Mips64 => "pc",
        Arch::Sparc | Arch::Sparc64 => "pc",
        Arch::PowerPc | Arch::PowerPc64 => "pc",
        Arch::Wasm => "pc",
        Arch::Avr => "pc",
        Arch::M6502 | Arch::M6502Cs => "pc",
        Arch::M68000 => "pc",
        Arch::Xtensa => "pc",
        Arch::Bpf => "pc",
        Arch::S390 | Arch::XCore | Arch::M680x | Arch::Tms320 | Arch::Evm => "pc",
        Arch::Chip8 => "pc",
        Arch::Bf => "pc",
        Arch::I8080 | Arch::Gb | Arch::Z80 => "pc",
        Arch::Sh | Arch::TriCore => "pc",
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
        | Arch::Pickle => "pc",
        Arch::I4004 | Arch::Lh5801 => "PC",
        Arch::Cosmac => "r0",
    }
}

pub fn stack_pointer(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 | Arch::X86_64 => "rsp",
        Arch::Arm | Arch::ArmThumb | Arch::Aarch64 => "sp",
        Arch::Riscv32 | Arch::Riscv64 => "sp",
        Arch::Mips | Arch::Mips64 => "sp",
        Arch::Sparc | Arch::Sparc64 => "sp",
        Arch::PowerPc | Arch::PowerPc64 => "r1",
        Arch::Wasm => "sp",
        Arch::Avr => "sp",
        Arch::M6502 | Arch::M6502Cs => "sp",
        Arch::M68000 => "a7",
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
        Arch::Sh => "r15",
        Arch::TriCore => "a10",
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
        | Arch::Lh5801 => "sp",
        Arch::V810 => "r3",
        Arch::Nios2 => "r30",
        Arch::I4004 => "PC1",
        Arch::Pdp11 => "r6",
        Arch::Cosmac => "r1",
        Arch::Mcs96 => "r3",
        Arch::Mcore => "r1",
    }
}
