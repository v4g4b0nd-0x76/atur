//! Measure Tokio cooperative scheduling vs multi-thread work-stealing.
//!
//! Usage:
//!   cargo run -p atur-proxy --release --example bench_tokio_sched -- [ITERS] [TASKS]
//!
//! What it reports:
//! - ns/yield and ns/spawn-hop on current_thread vs multi_thread
//! - whether tasks migrate across OS threads (stealing signal)
//! - saturated yield throughput under many concurrent tasks

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use tokio::runtime::Builder;
use tokio::task::yield_now;

fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(200_000);
    let tasks: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(256);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 8);

    println!("=== tokio scheduling / work-stealing probe ===");
    println!("iters_per_task={iters} concurrent_tasks={tasks} mt_workers={workers}");
    println!();

    run_current_thread(iters, tasks);
    println!();
    run_multi_thread(workers, iters, tasks);
    println!();
    println!("notes:");
    println!("- atur-proxy uses pinned current_thread per worker → no cross-worker steal");
    println!("- multi_thread migration_rate > 0 means the steal pool moved tasks");
    println!("- compare ns/yield to ~13µs/req at 75k RPS (budget); if yield << that, not the ceiling");
}

fn run_current_thread(iters: u64, tasks: usize) {
    let rt = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread rt");

    println!("--- current_thread (atur worker model) ---");
    rt.block_on(async {
        let serial = bench_serial_yields(iters).await;
        let hop = bench_spawn_hops(iters.min(50_000)).await;
        let sat = bench_saturated(tasks, iters / 10.max(1)).await;
        let mig = measure_migrations(tasks, 2_000).await;
        print_block("current_thread", serial, hop, sat, mig);
    });
}

fn run_multi_thread(workers: usize, iters: u64, tasks: usize) {
    let rt = Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("multi_thread rt");

    println!("--- multi_thread workers={workers} (work-stealing enabled) ---");
    rt.block_on(async {
        let serial = bench_serial_yields(iters).await;
        let hop = bench_spawn_hops(iters.min(50_000)).await;
        let sat = bench_saturated(tasks, iters / 10.max(1)).await;
        let mig = measure_migrations(tasks, 2_000).await;
        print_block("multi_thread", serial, hop, sat, mig);
    });
}

fn print_block(
    label: &str,
    serial_ns: f64,
    hop_ns: f64,
    sat: SatResult,
    mig: MigResult,
) {
    println!("{label}:");
    println!("  serial_yield_ns:     {serial_ns:.1}");
    println!("  spawn_hop_ns:        {hop_ns:.1}");
    println!(
        "  saturated_yields/s:  {:.0}  ({} tasks × {} yields)",
        sat.yields_per_sec, sat.tasks, sat.yields_per_task
    );
    println!(
        "  task_migrations:     {} / {} samples  ({:.1}%)",
        mig.migrated,
        mig.samples,
        100.0 * mig.migrated as f64 / mig.samples.max(1) as f64
    );
    println!("  distinct_os_threads: {}", mig.threads);
}

async fn bench_serial_yields(iters: u64) -> f64 {
    // Warmup
    for _ in 0..1_000 {
        yield_now().await;
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        yield_now().await;
    }
    t0.elapsed().as_secs_f64() * 1e9 / iters as f64
}

async fn bench_spawn_hops(iters: u64) -> f64 {
    for _ in 0..100 {
        tokio::spawn(async {}).await.unwrap();
    }
    let t0 = Instant::now();
    for _ in 0..iters {
        tokio::spawn(async {}).await.unwrap();
    }
    t0.elapsed().as_secs_f64() * 1e9 / iters as f64
}

struct SatResult {
    tasks: usize,
    yields_per_task: u64,
    yields_per_sec: f64,
}

async fn bench_saturated(tasks: usize, yields_per_task: u64) -> SatResult {
    let done = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let mut joins = Vec::with_capacity(tasks);
    for _ in 0..tasks {
        let done = Arc::clone(&done);
        joins.push(tokio::spawn(async move {
            for _ in 0..yields_per_task {
                yield_now().await;
            }
            done.fetch_add(yields_per_task, Ordering::Relaxed);
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    let elapsed = t0.elapsed().as_secs_f64().max(1e-9);
    let total = done.load(Ordering::Relaxed);
    SatResult {
        tasks,
        yields_per_task,
        yields_per_sec: total as f64 / elapsed,
    }
}

struct MigResult {
    samples: u64,
    migrated: u64,
    threads: usize,
}

async fn measure_migrations(tasks: usize, yields_per_task: u64) -> MigResult {
    let global = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let mut joins = Vec::with_capacity(tasks);
    for _ in 0..tasks {
        let global = Arc::clone(&global);
        joins.push(tokio::spawn(async move {
            let start = thread::current().id();
            {
                let mut g = global.lock().unwrap();
                g.insert(format!("{start:?}"));
            }
            let mut migrated = 0u64;
            let mut samples = 0u64;
            let mut local = HashSet::new();
            local.insert(format!("{start:?}"));
            for _ in 0..yields_per_task {
                yield_now().await;
                let id = thread::current().id();
                let key = format!("{id:?}");
                samples += 1;
                if id != start {
                    migrated += 1;
                }
                local.insert(key.clone());
                global.lock().unwrap().insert(key);
            }
            (migrated, samples, local.len())
        }));
    }

    let mut migrated = 0u64;
    let mut samples = 0u64;
    let mut max_local_threads = 0usize;
    for j in joins {
        let (m, s, t) = j.await.unwrap();
        migrated += m;
        samples += s;
        max_local_threads = max_local_threads.max(t);
    }
    let global_n = global.lock().unwrap().len();
    MigResult {
        samples,
        migrated,
        // Prefer global OS threads observed; fall back to per-task max.
        threads: global_n.max(max_local_threads),
    }
}
