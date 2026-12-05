//! Disassembly micro-benches: decode x86-64 and AArch64 code.
//!
//! Run with `cargo bench -p r2arch --bench disasm`.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use r2arch::{Arch, disassemble};

/// A repeated block of simple x86-64 instructions (`mov rax, rdi; add rax, rsi; ret`).
fn x86_code() -> Vec<u8> {
    let block: [u8; 7] = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3];
    block.repeat(1024)
}

/// A repeated block of AArch64 instructions (`add x0, x0, x1; ret`).
fn arm64_code() -> Vec<u8> {
    let block: [u8; 8] = [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
    block.repeat(1024)
}

fn bench_disasm(c: &mut Criterion) {
    let mut group = c.benchmark_group("disasm");
    for (name, arch, code) in [
        ("x86-64", Arch::X86_64, x86_code()),
        ("aarch64", Arch::Aarch64, arm64_code()),
    ] {
        group.throughput(Throughput::Bytes(code.len() as u64));
        group.bench_with_input(BenchmarkId::new("decode", name), &code, |b, d| {
            b.iter(|| disassemble(arch, d, 0x1000).unwrap())
        });
    }
    group.finish();
}

criterion_group!(benches, bench_disasm);
criterion_main!(benches);
