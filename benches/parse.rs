//! Binary-format parsing micro-benches: ELF, PE and Mach-O headers.
//!
//! Run with `cargo bench -p r2bin --bench parse`. The inputs are minimal
//! valid headers built in-memory.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use r2bin::parse;

fn elf_minimal() -> Vec<u8> {
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(b"\x7fELF");
    v[4] = 2; // 64-bit
    v[5] = 1; // little-endian
    v[6] = 1; // version
    v[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    v[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // x86-64
    v[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
    v[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    v
}

fn pe_minimal() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes()); // e_lfanew
    b[128..132].copy_from_slice(b"PE\0\0");
    b[132..134].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    b[134..136].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    b[148..150].copy_from_slice(&240u16.to_le_bytes()); // opt header size
    b[150..152].copy_from_slice(&0x2022u16.to_le_bytes()); // characteristics
    b[152..154].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+ magic
    b[168..172].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    b[172..176].copy_from_slice(&0x1000u32.to_le_bytes()); // base of code
    b[176..184].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
    b[184..188].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    b[188..192].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    b[208..212].copy_from_slice(&0x2000u32.to_le_bytes()); // size of headers
    // section table at 152 + 240 = 392
    b[392..400].copy_from_slice(b".text\0\0\0");
    b[400..404].copy_from_slice(&0x100u32.to_le_bytes()); // virtual size
    b[404..408].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
    b[408..412].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
    b[412..416].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
    b[428..432].copy_from_slice(&0x60000020u32.to_le_bytes()); // code | exec | read
    b
}

fn macho_minimal() -> Vec<u8> {
    let mut v = vec![0u8; 32];
    v[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes()); // MH_MAGIC_64
    v[4..8].copy_from_slice(&0x01000007u32.to_le_bytes()); // x86-64
    v[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    v
}

fn bench_parse(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse");
    let (elf, pe, macho) = (elf_minimal(), pe_minimal(), macho_minimal());
    group.bench_with_input(BenchmarkId::new("elf", "header"), &elf, |b, d| {
        b.iter(|| parse(d).unwrap())
    });
    group.bench_with_input(BenchmarkId::new("pe", "header"), &pe, |b, d| {
        b.iter(|| parse(d).unwrap())
    });
    group.bench_with_input(BenchmarkId::new("macho", "header"), &macho, |b, d| {
        b.iter(|| parse(d).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench_parse);
criterion_main!(benches);
