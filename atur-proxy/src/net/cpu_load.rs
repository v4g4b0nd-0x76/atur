//! Rank CPU cores by idle time using `/proc/stat`-style samples.

/// Per-CPU counters: `(core_id, idle_jiffies, total_jiffies)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuCounters {
    pub core_id: usize,
    pub idle: u64,
    pub total: u64,
}

/// Parse `cpuN ...` lines from a `/proc/stat` snapshot (ignores the aggregate `cpu` line).
pub fn parse_proc_stat_cpus(stat: &str) -> Vec<CpuCounters> {
    let mut out = Vec::new();

    for line in stat.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if !label.starts_with("cpu") || label == "cpu" {
            continue;
        }
        let Ok(core_id) = label[3..].parse::<usize>() else {
            continue;
        };

        let mut fields = [0u64; 10];
        let mut n = 0;
        for (slot, tok) in fields.iter_mut().zip(parts) {
            if let Ok(v) = tok.parse::<u64>() {
                *slot = v;
                n += 1;
            }
        }
        if n < 4 {
            continue;
        }

        // user nice system idle iowait irq softirq steal guest guest_nice
        let idle = fields[3].saturating_add(fields[4]); // idle + iowait
        let total: u64 = fields.iter().take(n.min(8)).sum(); // exclude guest* (already in user/nice)
        out.push(CpuCounters {
            core_id,
            idle,
            total,
        });
    }

    out.sort_by_key(|c| c.core_id);
    out
}

/// Rank cores from least busy (highest idle delta share) to busiest.
///
/// Returns core ids sorted by descending idle ratio between two samples.
pub fn rank_cores_by_idle(before: &[CpuCounters], after: &[CpuCounters]) -> Vec<usize> {
    let mut scored: Vec<(usize, f64)> = Vec::new();

    for a in after {
        let Some(b) = before.iter().find(|b| b.core_id == a.core_id) else {
            continue;
        };
        let idle_delta = a.idle.saturating_sub(b.idle) as f64;
        let total_delta = a.total.saturating_sub(b.total) as f64;
        let idle_ratio = if total_delta <= 0.0 {
            1.0
        } else {
            idle_delta / total_delta
        };
        scored.push((a.core_id, idle_ratio));
    }

    scored.sort_by(|x, y| {
        y.1
            .partial_cmp(&x.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.0.cmp(&y.0))
    });
    scored.into_iter().map(|(id, _)| id).collect()
}

/// Take the `count` least-busy cores from a ranked list.
pub fn pick_least_busy_cores(ranked: &[usize], count: usize) -> Vec<usize> {
    ranked.iter().copied().take(count.max(1)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_A: &str = "\
cpu  100 0 50 800 20 0 0 0 0 0
cpu0 10 0 5 90 2 0 0 0 0 0
cpu1 40 0 20 40 1 0 0 0 0 0
cpu2 5 0 2 100 0 0 0 0 0 0
";

    const SAMPLE_B: &str = "\
cpu  200 0 100 1600 40 0 0 0 0 0
cpu0 20 0 10 180 4 0 0 0 0 0
cpu1 80 0 40 50 2 0 0 0 0 0
cpu2 10 0 4 200 0 0 0 0 0 0
";

    #[test]
    fn parse_skips_aggregate_cpu_line() {
        let cpus = parse_proc_stat_cpus(SAMPLE_A);
        assert_eq!(cpus.len(), 3);
        assert_eq!(cpus[0].core_id, 0);
        assert_eq!(cpus[1].core_id, 1);
        assert_eq!(cpus[2].core_id, 2);
    }

    #[test]
    fn rank_prefers_idle_cores() {
        let before = parse_proc_stat_cpus(SAMPLE_A);
        let after = parse_proc_stat_cpus(SAMPLE_B);
        let ranked = rank_cores_by_idle(&before, &after);
        // cpu2 idlest, then cpu0; cpu1 busiest.
        assert_eq!(ranked, vec![2, 0, 1]);
    }

    #[test]
    fn pick_least_busy_respects_count() {
        let ranked = vec![2, 0, 1];
        assert_eq!(pick_least_busy_cores(&ranked, 1), vec![2]);
        assert_eq!(pick_least_busy_cores(&ranked, 2), vec![2, 0]);
        assert_eq!(pick_least_busy_cores(&ranked, 0), vec![2]); // max(1)
    }
}
