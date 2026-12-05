//! Hash micro-benches: md5, sha1, sha256, crc32 over 1 KiB and 1 MiB inputs.
//!
//! Run with `cargo bench -p r2hash --bench hash`.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use r2hash::{HashKind, crc32, hash_hex};

fn inputs() -> Vec<(String, Vec<u8>)> {
    vec![
        ("1k".into(), vec![0xabu8; 1024]),
        ("1m".into(), vec![0xabu8; 1024 * 1024]),
    ]
}

fn bench_hash(c: &mut Criterion) {
    let mut group = c.benchmark_group("hash");
    for (name, data) in inputs() {
        group.throughput(Throughput::Bytes(data.len() as u64));
        group.bench_with_input(BenchmarkId::new("md5", &name), &data, |b, d| {
            b.iter(|| hash_hex(HashKind::Md5, d))
        });
        group.bench_with_input(BenchmarkId::new("sha1", &name), &data, |b, d| {
            b.iter(|| hash_hex(HashKind::Sha1, d))
        });
        group.bench_with_input(BenchmarkId::new("sha256", &name), &data, |b, d| {
            b.iter(|| hash_hex(HashKind::Sha256, d))
        });
        group.bench_with_input(BenchmarkId::new("crc32", &name), &data, |b, d| {
            b.iter(|| crc32(d))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_hash);
criterion_main!(benches);
