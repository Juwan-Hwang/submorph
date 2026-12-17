//! Long-running mutation fuzzer (ignored by default).
//!
//! ```text
//! FUZZ_SECS=1200 FUZZ_SEED=1 FUZZ_OUT=/tmp/fuzz-out \
//!   cargo test --release --test fuzz -- --ignored --nocapture
//! ```
//!
//! Every generated input is converted for every target. Panics, conversions
//! slower than 2 s and outputs larger than 50x the input + 1 MB are reported;
//! the first input of each distinct finding is written to `FUZZ_OUT`, and the
//! input being converted is kept in `FUZZ_OUT/current.bin` so a crash that
//! aborts the process (stack overflow) or a hang can be recovered.

mod fuzz_support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fuzz_support::{Limits, Rng, check, corpus, generate, install_hook, minimise, target_ids};

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

#[test]
#[ignore = "long-running fuzzer; run with --ignored"]
fn fuzz_all_targets() {
    let secs = env_u64("FUZZ_SECS", 1200);
    let seed = env_u64("FUZZ_SEED", 0x5eed_f00d_dead_beef).max(1);
    let out = std::env::var("FUZZ_OUT").unwrap_or_else(|_| {
        std::env::temp_dir()
            .join("submorph-fuzz")
            .to_string_lossy()
            .into_owned()
    });
    std::fs::create_dir_all(&out).unwrap();
    install_hook();
    let corpus = corpus();
    let ids = target_ids();
    let limits = Limits {
        slow: Duration::from_secs(2),
    };

    // Watchdog: a single conversion pass stuck for 60 s is a hang.
    let epoch = Instant::now();
    let busy_since = Arc::new(AtomicU64::new(0));
    {
        let busy = busy_since.clone();
        let out = out.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let b = busy.load(Ordering::Relaxed);
                if b != 0 && epoch.elapsed().as_millis() as u64 - b > 60_000 {
                    eprintln!("HANG: input kept in {out}/current.bin");
                    std::process::exit(3);
                }
            }
        });
    }

    let mut rng = Rng(seed);
    let started = Instant::now();
    let mut iterations = 0u64;
    let mut bytes = 0u64;
    let mut seen: BTreeMap<String, (usize, Vec<u8>, String)> = BTreeMap::new();
    let mut last_report = Instant::now();
    while started.elapsed() < Duration::from_secs(secs) {
        let input = generate(&mut rng, &corpus);
        std::fs::write(format!("{out}/current.bin"), &input).unwrap();
        busy_since.store(epoch.elapsed().as_millis() as u64 + 1, Ordering::Relaxed);
        let findings = check(&input, &ids, &limits);
        busy_since.store(0, Ordering::Relaxed);
        iterations += 1;
        bytes += input.len() as u64;
        for f in findings {
            let key = match f.kind {
                "panic" => format!("panic {}", f.detail.split(": ").next().unwrap_or("")),
                k => format!("{k} {}", f.target),
            };
            let e = seen.entry(key.clone()).or_insert_with(|| {
                let n = std::fs::read_dir(&out).map(|d| d.count()).unwrap_or(0);
                let path = format!("{out}/finding-{n}.bin");
                std::fs::write(&path, &f.input).unwrap();
                eprintln!(
                    "NEW {key} [{}] {} -> {path} ({} bytes)",
                    f.target,
                    f.detail,
                    f.input.len()
                );
                (0, f.input.clone(), f.target.clone())
            });
            e.0 += 1;
        }
        if last_report.elapsed() > Duration::from_secs(60) {
            last_report = Instant::now();
            eprintln!(
                "[{:>5}s] {iterations} inputs, {} conversions, {} MB, {} distinct findings",
                started.elapsed().as_secs(),
                iterations * ids.len() as u64,
                bytes / 1_000_000,
                seen.len()
            );
        }
    }
    let _ = std::fs::remove_file(format!("{out}/current.bin"));

    // Minimise each distinct finding for its target.
    for (key, (count, input, target)) in &seen {
        let kind = key.split(' ').next().unwrap_or("");
        let id: &'static str = ids.iter().copied().find(|i| i == target).unwrap();
        let fails = |b: &[u8]| check(b, &[id], &limits).iter().any(|f| f.kind == kind);
        let small = if kind == "panic" {
            minimise(input, &fails)
        } else {
            input.clone()
        };
        let path = format!("{out}/min-{}.bin", key.replace(['/', ' ', ':'], "_"));
        std::fs::write(&path, &small).unwrap();
        eprintln!(
            "FINDING {key} x{count} [{target}] minimised {} -> {} bytes: {path}",
            input.len(),
            small.len()
        );
    }
    eprintln!(
        "DONE: {iterations} inputs, {} conversions in {}s (seed {seed}), {} distinct findings",
        iterations * ids.len() as u64,
        started.elapsed().as_secs(),
        seen.len()
    );
    assert!(seen.is_empty(), "fuzzer found {} problems", seen.len());
}
