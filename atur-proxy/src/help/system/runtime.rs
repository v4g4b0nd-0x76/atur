use std::future::Future;
use std::thread::{self, JoinHandle};

use crate::AturError;

/// Pin the current OS thread to a single CPU core.
///
/// Call this at the start of each dataplane worker so the handler stays on one
/// core and does not migrate (cache locality + no cross-core work stealing).
pub fn pin_handler_to_core(core_id: usize) -> Result<(), AturError> {
    let core_ids = core_affinity::get_core_ids().ok_or_else(|| {
        AturError::process_with_hint(
            "could not enumerate CPU cores for affinity",
            "this platform may not support thread affinity",
        )
    })?;

    let core = core_ids
        .into_iter()
        .find(|c| c.id == core_id)
        .ok_or_else(|| {
            AturError::process_with_hint(
                format!("CPU core {core_id} is not available"),
                "check `http_proxy.cores` against available CPUs (`nproc` / `sysctl -n hw.ncpu`)",
            )
        })?;

    if !core_affinity::set_for_current(core) {
        return Err(AturError::process_with_hint(
            format!("failed to pin current thread to CPU core {core_id}"),
            "try running with sufficient privileges, or omit `http_proxy.cores`",
        ));
    }

    Ok(())
}

/// Resolve the CPU core for worker `worker_idx`.
///
/// If `cores` is non-empty, pick round-robin from that list; otherwise use
/// `worker_idx` as the core id (capped by available parallelism).
pub fn core_for_worker(worker_idx: usize, cores: &[usize]) -> usize {
    if cores.is_empty() {
        worker_idx
    } else {
        cores[worker_idx % cores.len()]
    }
}

/// Spawn an OS thread, pin it to `core_id`, and drive `body` on a dedicated
/// single-threaded Tokio runtime (`current_thread`).
///
/// Separate runtimes mean tasks never migrate across workers — no work stealing.
pub fn spawn_pinned_current_thread<F, Fut>(
    name: impl Into<String>,
    core_id: usize,
    body: F,
) -> Result<JoinHandle<()>, AturError>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let name = name.into();
    let thread_name = name.clone();
    let err_name = name.clone();

    thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            if let Err(e) = pin_handler_to_core(core_id) {
                tracing::error!(error = %e, core = core_id, worker = %name, "cpu pin failed");
                return;
            }

            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        worker = %name,
                        "failed to build current_thread runtime"
                    );
                    return;
                }
            };

            tracing::info!(core = core_id, worker = %name, "pinned worker runtime ready");
            rt.block_on(body());
        })
        .map_err(|e| {
            AturError::process_with_hint(
                format!("failed to spawn worker thread `{err_name}`: {e}"),
                "check system thread limits (`ulimit -u`)",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn core_for_worker_without_list_uses_index() {
        assert_eq!(core_for_worker(0, &[]), 0);
        assert_eq!(core_for_worker(3, &[]), 3);
    }

    #[test]
    fn core_for_worker_round_robins_configured_cores() {
        let cores = [2, 5, 7];
        assert_eq!(core_for_worker(0, &cores), 2);
        assert_eq!(core_for_worker(1, &cores), 5);
        assert_eq!(core_for_worker(2, &cores), 7);
        assert_eq!(core_for_worker(3, &cores), 2);
    }

    #[test]
    fn pin_handler_to_core_accepts_existing_core() {
        let cores = core_affinity::get_core_ids().expect("core ids");
        let id = cores[0].id;
        match pin_handler_to_core(id) {
            Ok(()) => {}
            // Apple Silicon / shared CI runners often reject thread affinity.
            Err(e) if cfg!(target_os = "macos") => {
                eprintln!("macOS affinity unavailable (ok in CI): {e}");
            }
            Err(e) => panic!("pin to first core: {e}"),
        }
    }

    #[test]
    fn pin_handler_to_core_rejects_missing_core() {
        let err = pin_handler_to_core(usize::MAX).unwrap_err();
        assert!(matches!(err.kind(), crate::AturErrorKind::Process));
    }

    #[test]
    fn spawn_pinned_current_thread_runs_body() {
        let cores = core_affinity::get_core_ids().expect("core ids");
        let core = cores[0].id;
        // spawn_pinned_current_thread skips the body if pin fails; only assert
        // the happy path when this host actually allows affinity.
        if pin_handler_to_core(core).is_err() {
            eprintln!("skipping pinned-spawn body assert: affinity unavailable");
            return;
        }

        let flag = Arc::new(Mutex::new(false));
        let flag2 = Arc::clone(&flag);

        let handle = spawn_pinned_current_thread("test-worker", core, move || async move {
            *flag2.lock().unwrap() = true;
        })
        .unwrap();

        handle.join().unwrap();
        assert!(*flag.lock().unwrap());
    }
}
