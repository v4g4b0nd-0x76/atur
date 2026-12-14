//! Build a publishable detector pack from `assets/` (+ optional upstream fetch).

use std::path::PathBuf;
use std::process::ExitCode;

use atur_detector::update::pack_builder;

fn usage() -> ! {
    eprintln!(
        "Usage: pack-assets --assets <dir> --out <dir> [--version YYYY-MM-DD.N]\n\n\
         Builds categories/, brands/, browser/, manifest.json and\n\
         ../atur-detector-pack.tar.gz (+ .sha256)."
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut assets = PathBuf::from("atur-detector/assets");
    let mut out = PathBuf::from("target/detector-pack");
    let mut version = None::<String>;

    while let Some(a) = args.next() {
        match a.as_str() {
            "--assets" => {
                assets = PathBuf::from(args.next().unwrap_or_else(|| usage()));
            }
            "--out" => {
                out = PathBuf::from(args.next().unwrap_or_else(|| usage()));
            }
            "--version" => {
                version = Some(args.next().unwrap_or_else(|| usage()));
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown arg: {other}");
                usage();
            }
        }
    }

    let version = version.unwrap_or_else(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let days = secs / 86400;
        // rough date from epoch days
        let (y, m, d) = {
            let z = days as i64 + 719468;
            let era = if z >= 0 { z } else { z - 146096 } / 146097;
            let doe = (z - era * 146097) as u64;
            let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
            let y = yoe as i64 + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let y = if m <= 2 { y + 1 } else { y };
            (y as i32, m as u32, d as u32)
        };
        format!("{y:04}-{m:02}-{d:02}.1")
    });

    match pack_builder::build_pack(&assets, &out, &version) {
        Ok(r) => {
            println!("pack_version={}", r.manifest.pack_version);
            println!("sha256={}", r.sha256);
            println!("tarball={}", r.tarball.display());
            println!("out_dir={}", r.out_dir.display());
            for (k, v) in &r.counts {
                println!("count_{k}={v}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pack-assets failed: {e}");
            ExitCode::FAILURE
        }
    }
}
