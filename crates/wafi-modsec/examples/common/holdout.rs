//! The holdout rule for the examples that read wafi-datasets
//! (docs/benchmarks/evaluation.md, "Holdout rule"): `locked_holdout` gives
//! a release's final numbers once, totals only. The two commands that do
//! that, `scripts/waf/regression.sh --totals locked_holdout` and
//! `scripts/waf/semantic-eval.sh --holdout`, pass `--holdout` to the
//! example; every other run stops (exit 2) on a file under a
//! `locked_holdout` directory or named for a holdout, and on any record
//! whose `eval_split` is `locked_holdout` (a file can mix splits, as
//! `api_security/cves_api_security` does).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const SPLIT: &str = "locked_holdout";

static ALLOWED: AtomicBool = AtomicBool::new(false);

/// `--holdout`: this run is a release's totals-only holdout measurement.
#[allow(dead_code)]
pub fn allow() {
    ALLOWED.store(true, Ordering::Relaxed);
}

/// Whether `--holdout` was given (an example keeps no sample record then).
#[allow(dead_code)]
pub fn allowed() -> bool {
    ALLOWED.load(Ordering::Relaxed)
}

/// Whether `path` names holdout data: under a `locked_holdout` directory,
/// or a file named for a holdout.
pub fn is_holdout_path(path: &Path) -> bool {
    path.to_string_lossy().contains("holdout")
}

/// Whether a record's `eval_split` puts it in `locked_holdout`.
pub fn is_holdout_record(eval_split: Option<&str>) -> bool {
    eval_split == Some(SPLIT)
}

/// Stops on a holdout file, unless allowed.
pub fn check_path(path: &Path) {
    if !allowed() && is_holdout_path(path) {
        refuse(&path.display().to_string());
    }
}

/// Stops on a record of `locked_holdout`, unless allowed.
pub fn check_record(eval_split: Option<&str>, path: &Path) {
    if !allowed() && is_holdout_record(eval_split) {
        refuse(&format!("{}: a record", path.display()));
    }
}

fn refuse(what: &str) -> ! {
    eprintln!(
        "{what}: locked_holdout is read only for a release's totals \
         (--holdout; docs/benchmarks/evaluation.md, \"Holdout rule\"). \
         Use val or eval_temporal (for the API CVEs, cves_api_security_temporal)."
    );
    std::process::exit(2);
}
