//! Search micro-benches: byte-pattern search over 1 MiB buffers.
//!
//! Run with `cargo bench -p r2search --bench search`.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use r2search::Pattern;

fn haystack(size: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    // Plant the needle near the end so the scan does real work.
    v[size - 18..].copy_from_slice(b"needle-in-haystack");
    v
}

fn bench_search(c: &mut Criterion) {
    let mut group = c.benchmark_group("search");
    let needle = Pattern::exact(b"needle-in-haystack").unwrap();
    let short = Pattern::exact(b"needle").unwrap();
    for size in [64 * 1024, 1024 * 1024] {
        let data = haystack(size);
        group.throughput(Throughput::Bytes(data.len() as u64));
        group.bench_with_input(BenchmarkId::new("find_first", size), &data, |b, d| {
            b.iter(|| needle.find_first(d))
        });
        group.bench_with_input(BenchmarkId::new("find_all", size), &data, |b, d| {
            b.iter(|| short.find_all(d))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_search);
criterion_main!(benches);
