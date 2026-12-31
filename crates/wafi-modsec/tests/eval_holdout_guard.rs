//! The holdout guard of the dataset examples (`examples/common/holdout.rs`):
//! a routine run stops on `locked_holdout` files and records
//! (docs/benchmarks/evaluation.md, "Holdout rule").

#[allow(dead_code)]
#[path = "../examples/common/holdout.rs"]
mod holdout;

use std::path::Path;

#[test]
fn holdout_files_and_records_are_recognised() {
    for p in [
        "/data/02_splits/locked_holdout/benign_full.jsonl.zst",
        "02_splits/api_security/cves_api_security_holdout.jsonl.zst",
    ] {
        assert!(holdout::is_holdout_path(Path::new(p)), "{p}");
    }
    for p in [
        "/data/02_splits/val/benign_full.jsonl.zst",
        "/data/02_splits/eval_temporal/attacks_in_scope.jsonl.zst",
        "02_splits/api_security/cves_api_security_temporal.jsonl.zst",
        "-",
    ] {
        assert!(!holdout::is_holdout_path(Path::new(p)), "{p}");
    }
    // A file can mix splits (api_security/cves_api_security does): each
    // record says where it belongs.
    assert!(holdout::is_holdout_record(Some("locked_holdout")));
    for s in [
        Some("val"),
        Some("eval_temporal"),
        Some("train"),
        Some(""),
        None,
    ] {
        assert!(!holdout::is_holdout_record(s), "{s:?}");
    }
}

#[test]
fn routine_runs_are_not_allowed_by_default() {
    // Only --holdout (a release's totals) allows the split.
    assert!(!holdout::allowed());
}
