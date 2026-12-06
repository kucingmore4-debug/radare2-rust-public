//! Architecture definitions, disassembly and assembly.
//!
//! Disassembly uses capstone when it supports the target; x86-64 and
//! AArch64 also have a hand-written decoder used as a fallback. Assembly
//! covers common x86-64 and AArch64 encodings with numeric branch targets.

pub mod arc;
pub mod arc_compact;
mod arc_gen;
pub mod arch;
pub mod asm;
pub mod disasm;
pub mod error;
pub mod fallback;
pub mod insn;
mod java_ops;
pub mod mips_gnu;
mod mips_gnu_gen;
pub mod regs;
pub mod wasm;
mod wasm_ops;
pub mod xtensa;
mod xtensa_gen;

pub use arch::Arch;
pub use asm::{Assembler, assemble};
pub use disasm::{Disassembler, FlowInsn, FlowStream, ShortInsn, disassemble, prologue_flags};
pub use error::{Error, Result};
pub use insn::{InsnType, Instruction, classify, classify_with_operands};
pub use r2util::Endian;
pub use regs::{program_counter, registers, stack_pointer};
