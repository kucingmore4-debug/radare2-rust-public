//! Decompiler interface: lift disassembly to an IR and emit C-like pseudocode.
//!
//! The pipeline is `AsmInsn` -> [`lifter::lift_function`] -> [`ir::FunctionIr`]
//! -> [`decompile::decompile`] -> C-like text. It handles small x86-64 and
//! AArch64 functions: straight-line code, if/else, counted loops, calls and
//! returns. It does not do type recovery, alias analysis, or switch
//! reconstruction.

pub mod decompile;
pub mod ir;
pub mod lifter;

pub use decompile::{Decompiled, decompile, summarize};
pub use ir::{Arch, Block, Expr, FunctionIr, Stmt};
pub use lifter::{AsmInsn, Lifter, lift_function};
