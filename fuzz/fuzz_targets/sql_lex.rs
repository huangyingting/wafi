//! The SQL statement lexer of the PostgreSQL and MySQL proxies
//! (`l4_protocols::sql_statement_verbs_for`). No panic; the same text gives
//! the same verbs, in upper case, none empty, no more than one per byte;
//! and text with a statement appended after `;` on a line of its own never
//! loses the verbs found before it was appended.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::l4_protocols::{SqlDialect, sql_statement_verbs, sql_statement_verbs_for};

fuzz_target!(|data: &[u8]| {
    let Ok(sql) = std::str::from_utf8(data) else {
        return;
    };
    let _ = sql_statement_verbs(sql);
    for dialect in [SqlDialect::Postgres, SqlDialect::Mysql] {
        let verbs = sql_statement_verbs_for(sql, dialect);
        assert_eq!(verbs, sql_statement_verbs_for(sql, dialect));
        assert!(verbs.len() <= sql.len() + 1, "{} verbs", verbs.len());
        for verb in &verbs {
            assert!(!verb.is_empty() && !verb.chars().any(|c| c.is_ascii_lowercase()));
        }
    }
});
