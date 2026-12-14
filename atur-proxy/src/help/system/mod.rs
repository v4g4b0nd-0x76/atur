//! Host / process helpers: CPU pick, thread pin, outbound egress.

pub mod cpu_load;
pub mod egress;
pub mod runtime;

pub use cpu_load::{CpuCounters, parse_proc_stat_cpus, pick_least_busy_cores, rank_cores_by_idle};
pub use egress::{EgressPlan, ParentProxy};
pub use runtime::{core_for_worker, pin_handler_to_core, spawn_pinned_current_thread};
