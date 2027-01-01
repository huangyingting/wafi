// ============================================================================
// SQL Helpers (dialect-aware, comment-aware multi-statement verb extraction)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlDialect {
    Postgres,
    Mysql,
}

fn is_sql_mutating(verb: &str) -> bool {
    matches!(
        verb,
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "TRUNCATE"
            | "CREATE"
            | "GRANT"
            | "REVOKE"
            | "MERGE"
            | "REPLACE"
            | "COPY"
            | "VACUUM"
            | "REINDEX"
            | "LOCK"
            | "CALL"
            | "DO"
            | "LOAD"
            | "RENAME"
            | "PREPARE"
            | "EXECUTE"
            | "SET"
            | "SHUTDOWN"
            | "RESTART"
            | "KILL"
            | "FLUSH"
            | "PURGE"
            | "RESET"
            | "INSTALL"
            | "UNINSTALL"
            | "HANDLER"
            | "OPTIMIZE"
            | "REPAIR"
            | "BINLOG"
            | "XA"
            | "INTO"
            | "REFRESH"
    )
}

/// Explicit read-only SQL allowlist used when `read_only = true` so newly
/// introduced, administrative, or dynamic-execution SQL verbs fail closed.
pub(super) fn is_sql_read_only(verb: &str) -> bool {
    matches!(
        verb,
        "SELECT"
            | "WITH"
            | "TABLE"
            | "VALUES"
            | "SHOW"
            | "EXPLAIN"
            | "DESCRIBE"
            | "DESC"
            | "HELP"
            | "CHECKSUM"
            | "USE"
            | "BEGIN"
            | "START"
            | "COMMIT"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "RELEASE"
            | "FETCH"
            | "MOVE"
            | "DECLARE"
            | "CLOSE"
    )
}

pub(super) fn sql_verb_bucket(verb: &str) -> &'static str {
    match verb {
        "SELECT" | "WITH" | "TABLE" | "VALUES" | "SHOW" | "EXPLAIN" | "DESCRIBE" | "DESC" => {
            "select"
        }
        "INSERT" | "REPLACE" | "COPY" => "insert",
        "UPDATE" | "MERGE" => "update",
        "DELETE" => "delete",
        "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "GRANT" | "REVOKE" => "ddl",
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "SET" | "RESET" => {
            "tx"
        }
        _ => "other",
    }
}

/// Extract leading uppercase SQL verbs across `;`-separated statements using
/// PostgreSQL string-quoting rules by default.
pub fn sql_statement_verbs(sql: &str) -> Vec<String> {
    sql_statement_verbs_for(sql, SqlDialect::Postgres)
}

/// Dialect-aware extraction of leading uppercase SQL verbs across every
/// `;`-separated statement in `sql`, plus embedded mutating verbs inside
/// writable CTEs (`WITH ... AS (DELETE ...)`), `EXPLAIN ANALYZE <mutating>`,
/// and `PREPARE ... AS <mutating>`.
///
/// Handles:
/// - `--` line comments (requiring trailing whitespace/control in MySQL, plus `#`),
/// - `/* ... */` block comments (nested in PostgreSQL; inspects executable
///   MySQL `/*!50000 ... */` and MariaDB `/*M! ... */` conditional comments),
/// - standard PostgreSQL `'...'` strings (where `\'` closes the string unless
///   written as `E'...'` escape strings), MySQL `'...'` strings (inspected
///   under both default backslash-escape and `NO_BACKSLASH_ESCAPES` modes when
///   `\` is present), double-quoted `"..."`, MySQL backtick `` `...` ``, and
///   PostgreSQL `$tag$...$tag$` dollar-quoted literals (respecting `$` inside
///   unquoted identifiers like `a$$`).
#[inline]
fn has_mysql_conditional_comment(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w == b"/*!" || w == b"/*M" || w == b"/*m")
}

/// Monotonic version thresholds for MySQL (`/*!VER ... */`) and MariaDB
/// (`/*M!VER ... */`) conditional comments. `None` skips all comments of that
/// dialect; `Some(max)` expands comments with version `<= max` (unversioned
/// comments have version `0`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct MysqlCondConfig {
    mysql_max: Option<u32>,
    mariadb_max: Option<u32>,
}

const MAX_MYSQL_COND_COMBINATIONS: usize = 16;

/// Parse a MySQL/MariaDB conditional comment opener at `bytes[i..]` into
/// `(is_mariadb, version, body_start)`. Returns `Err` if a conditional comment
/// uses an ambiguous non-standard digit length (1..=4 or >= 7 digits).
#[inline]
fn parse_mysql_cond_opener(
    bytes: &[u8],
    i: usize,
) -> Result<Option<(bool, u32, usize)>, &'static str> {
    if i + 2 >= bytes.len() || bytes[i] != b'/' || bytes[i + 1] != b'*' {
        return Ok(None);
    }
    let (is_mariadb, dig_start) = if bytes[i + 2] == b'!' {
        (false, i + 3)
    } else if i + 3 < bytes.len() && matches!(bytes[i + 2], b'M' | b'm') && bytes[i + 3] == b'!' {
        (true, i + 4)
    } else {
        return Ok(None);
    };
    let mut j = dig_start;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    let dig_len = j - dig_start;
    let ver = match dig_len {
        0 => 0u32,
        5 | 6 => {
            let mut v = 0u32;
            for &b in &bytes[dig_start..j] {
                v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
            }
            v
        }
        // 1..=4 or >= 7 digits behave inconsistently across MySQL/MariaDB versions.
        _ => return Err("MALFORMED_CONDITIONAL_COMMENT"),
    };
    Ok(Some((is_mariadb, ver, j)))
}

/// Enumerate every distinct monotonic `(mysql_max, mariadb_max)` execution
/// threshold combination possible for the conditional comments in `sql`.
/// Rejects queries with malformed version digits or > 16 distinct combinations.
fn collect_mysql_cond_configs(sql: &str) -> Result<Vec<MysqlCondConfig>, &'static str> {
    let bytes = sql.as_bytes();
    if !has_mysql_conditional_comment(bytes) {
        return Ok(vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]);
    }
    let mut mysql_vers: Vec<u32> = Vec::new();
    let mut mariadb_vers: Vec<u32> = Vec::new();
    let mut saw_mysql = false;
    let mut saw_mariadb = false;
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && let Some((is_mariadb, ver, next_i)) = parse_mysql_cond_opener(bytes, i)?
        {
            if is_mariadb {
                saw_mariadb = true;
                if !mariadb_vers.contains(&ver) {
                    mariadb_vers.push(ver);
                }
            } else {
                saw_mysql = true;
                if !mysql_vers.contains(&ver) {
                    mysql_vers.push(ver);
                }
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    mysql_vers.sort_unstable();
    mariadb_vers.sort_unstable();

    let mut mysql_opts: Vec<Option<u32>> = vec![None];
    if saw_mysql {
        if !mysql_vers.contains(&0) {
            mysql_opts.push(Some(0));
        }
        mysql_opts.extend(mysql_vers.into_iter().map(Some));
    }
    let mut mariadb_opts: Vec<Option<u32>> = vec![None];
    if saw_mariadb {
        if !mariadb_vers.contains(&0) {
            mariadb_opts.push(Some(0));
        }
        mariadb_opts.extend(mariadb_vers.into_iter().map(Some));
    }
    if mysql_opts.len().saturating_mul(mariadb_opts.len()) > MAX_MYSQL_COND_COMBINATIONS {
        return Err("EXCESSIVE_CONDITIONAL_COMMENTS");
    }
    let mut configs = Vec::with_capacity(mysql_opts.len() * mariadb_opts.len());
    for &m in &mysql_opts {
        for &mb in &mariadb_opts {
            configs.push(MysqlCondConfig {
                mysql_max: m,
                mariadb_max: mb,
            });
        }
    }
    Ok(configs)
}

#[derive(Clone, Copy)]
struct QuoteEscapeMode {
    single_bs: bool,
    double_bs: bool,
}

/// Check if `bytes[pos..]` matches PostgreSQL's `<xqs>{quotecontinue}` rule:
/// horizontal whitespace and `--` line comments containing at least one
/// newline (`\n` or `\r`), immediately followed by `'`.
fn pg_quote_continuation_at(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut saw_newline = false;
    while pos < len {
        match bytes[pos] {
            b' ' | b'\t' | 0x0b | 0x0c => pos += 1,
            b'\n' | b'\r' => {
                saw_newline = true;
                pos += 1;
            }
            b'-' if pos + 1 < len && bytes[pos + 1] == b'-' => {
                pos += 2;
                while pos < len && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
                    pos += 1;
                }
            }
            b'\'' if saw_newline => return Some(pos),
            _ => return None,
        }
    }
    None
}

/// Run SQL lexing across every ambiguous server-mode interpretation:
/// - Both backslash-escape modes when `\` appears (MySQL `NO_BACKSLASH_ESCAPES`
///   and PostgreSQL `standard_conforming_strings=off`), plus MySQL `ANSI_QUOTES`
///   asymmetric quoting (`'` escapes on, `"` escapes off) when `\` and `"` appear.
/// - Every monotonic `(mysql_version, mariadb_version)` conditional-comment
///   threshold combination so mixed-version payloads like
///   `/*!99999 ' */ /*!50000 DROP TABLE users */ /*!99999 ' */` are caught.
fn sql_lex_verbs_multi(
    sql: &str,
    dialect: SqlDialect,
) -> Result<(Vec<String>, bool), &'static str> {
    let primary_mode = if dialect == SqlDialect::Mysql {
        QuoteEscapeMode {
            single_bs: true,
            double_bs: true,
        }
    } else {
        QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        }
    };
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = if dialect == SqlDialect::Mysql {
        collect_mysql_cond_configs(sql)?
    } else {
        vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]
    };

    let mut verbs = Vec::new();
    let mut primary_unterminated = false;

    for &cfg in &cond_configs {
        let (v, unterm) = sql_lex_verbs(sql, dialect, primary_mode, cfg);
        if unterm {
            primary_unterminated = true;
        }
        for verb in v {
            if !verbs.contains(&verb) {
                verbs.push(verb);
            }
        }
        if has_bs {
            // Do not propagate `unterminated` from alternate server modes so
            // legitimate escaped literals (e.g., MySQL `'O\'Brien'` or Postgres
            // `'C:\'`) stay accepted while any breakout verb is still captured.
            let alt_mode = if dialect == SqlDialect::Mysql {
                QuoteEscapeMode {
                    single_bs: false,
                    double_bs: false,
                }
            } else {
                QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                }
            };
            let (alt_v, _) = sql_lex_verbs(sql, dialect, alt_mode, cfg);
            for verb in alt_v {
                if !verbs.contains(&verb) {
                    verbs.push(verb);
                }
            }
            if dialect == SqlDialect::Mysql && has_dq {
                // MySQL `ANSI_QUOTES`: `'` interprets `\`, `"` is an identifier
                // without backslash escaping.
                let ansi_mode = QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                };
                let (ansi_v, _) = sql_lex_verbs(sql, dialect, ansi_mode, cfg);
                for verb in ansi_v {
                    if !verbs.contains(&verb) {
                        verbs.push(verb);
                    }
                }
            }
        }
    }

    Ok((verbs, primary_unterminated))
}

pub fn sql_statement_verbs_for(sql: &str, dialect: SqlDialect) -> Vec<String> {
    sql_lex_verbs_multi(sql, dialect)
        .map(|(verbs, _)| verbs)
        .unwrap_or_default()
}

/// Inspect SQL verbs for policy enforcement, failing closed on unterminated
/// string/dollar-quote/comment literals and malformed/excessive conditional
/// comments when `strict` is set.
pub(super) fn inspect_sql_verbs(
    sql: &str,
    dialect: SqlDialect,
    strict: bool,
) -> Result<Vec<String>, &'static str> {
    match sql_lex_verbs_multi(sql, dialect) {
        Ok((verbs, unterminated)) => {
            if strict && unterminated {
                return Err("UNTERMINATED_SQL_LITERAL");
            }
            Ok(verbs)
        }
        Err(reason) => {
            if strict {
                Err(reason)
            } else {
                Ok(Vec::new())
            }
        }
    }
}

#[inline]
fn is_mysql_dash_comment(bytes: &[u8], i: usize) -> bool {
    i + 1 < bytes.len()
        && bytes[i] == b'-'
        && bytes[i + 1] == b'-'
        && bytes
            .get(i + 2)
            .is_none_or(|&b| is_c_space(b) || b.is_ascii_control())
}

#[inline]
fn mysql_conditional_comment_skip(bytes: &[u8], i: usize, cfg: MysqlCondConfig) -> Option<usize> {
    let Ok(Some((is_mariadb, ver, next_i))) = parse_mysql_cond_opener(bytes, i) else {
        return None;
    };
    let expand = if is_mariadb {
        cfg.mariadb_max.is_some_and(|max| ver <= max)
    } else {
        cfg.mysql_max.is_some_and(|max| ver <= max)
    };
    expand.then_some(next_i)
}

fn sql_lex_verbs(
    sql: &str,
    dialect: SqlDialect,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> (Vec<String>, bool) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut verbs = Vec::new();
    let mut want_verb = true;
    let mut unterminated = false;
    // When a statement begins with WITH / EXPLAIN / PREPARE, also inspect
    // clause-starting keywords (after `(`, `)`, `AS`, `EXPLAIN`, `ANALYZE`,
    // `VERBOSE`) and track top-level CTE exits (`in_with` + `paren_depth == 0`)
    // so writable CTEs, SEARCH/CYCLE clauses, EXPLAIN ANALYZE, and PREPARE
    // cannot smuggle mutating DML/DDL past read-only or blocked-command policies.
    let mut inspect_nested = false;
    let mut nested_clause_ready = false;
    let mut in_explain = false;
    let mut explain_seeking_stmt = false;
    let mut in_with = false;
    let mut paren_depth = 0usize;
    let mut with_awaiting_main_query = false;
    let mut in_select_or_with = false;
    let mut check_start_target = false;
    let mut in_mysql_cond_comment = false;

    while i < len {
        if is_c_space(bytes[i]) {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_control() {
            // Unexpected non-whitespace ASCII control byte outside strings or
            // comments (e.g. NUL, 0x01..0x08, 0x0E..0x1F, 0x7F): fail closed
            // so lexer differentials cannot smuggle statements past policy.
            unterminated = true;
            i += 1;
            continue;
        }
        if in_mysql_cond_comment && i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            in_mysql_cond_comment = false;
            i += 2;
            continue;
        }
        if dialect == SqlDialect::Postgres
            && i + 1 < len
            && bytes[i] == b'-'
            && bytes[i + 1] == b'-'
        {
            i += 2;
            // PostgreSQL `scan.l`: `newline [\n\r]` terminates `--` comments.
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && is_mysql_dash_comment(bytes, i) {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && bytes[i] == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if dialect == SqlDialect::Mysql
                && let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg)
            {
                i = next_i;
                in_mysql_cond_comment = true;
                continue;
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if dialect == SqlDialect::Postgres && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                unterminated = true;
                break;
            }
            continue;
        }
        if bytes[i] == b';' {
            want_verb = true;
            inspect_nested = false;
            nested_clause_ready = false;
            in_explain = false;
            explain_seeking_stmt = false;
            in_with = false;
            paren_depth = 0;
            with_awaiting_main_query = false;
            in_select_or_with = false;
            check_start_target = false;
            i += 1;
            continue;
        }
        // PostgreSQL Unicode delimited identifiers (`U&"..."`) and Unicode
        // string literals (`U&'...'`): skip the `U&` prefix so the quote
        // scanner consumes the entire literal/identifier as a single token.
        // Inside PostgreSQL `EXPLAIN (...)`, any `U&"..."` option identifier
        // can spell `"analyze"` with arbitrary Unicode escapes/UESCAPE, so
        // conservatively flag `"ANALYZE"`.
        if dialect == SqlDialect::Postgres
            && matches!(bytes[i], b'U' | b'u')
            && i + 2 < len
            && bytes[i + 1] == b'&'
            && matches!(bytes[i + 2], b'"' | b'\'')
        {
            if bytes[i + 2] == b'"'
                && in_explain
                && explain_seeking_stmt
                && paren_depth > 0
                && !verbs.iter().any(|v| v == "ANALYZE")
            {
                verbs.push("ANALYZE".to_string());
            }
            i += 2;
            continue;
        }
        // Single-quoted string literal.
        if bytes[i] == b'\'' {
            let backslash_escapes = match dialect {
                SqlDialect::Mysql => quote_mode.single_bs,
                SqlDialect::Postgres => {
                    // PostgreSQL `E'...'` / `e'...'` always interprets backslash
                    // escapes; `quote_mode.single_bs = true` additionally checks
                    // `standard_conforming_strings=off` mode.
                    quote_mode.single_bs
                        || (i > 0
                            && matches!(bytes[i - 1], b'E' | b'e')
                            && (i == 1
                                || !(bytes[i - 2].is_ascii_alphanumeric()
                                    || bytes[i - 2] == b'_'
                                    || bytes[i - 2] == b'$'
                                    || bytes[i - 2] >= 0x80)))
                }
            };
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            loop {
                i += 1;
                let mut closed = false;
                while i < len {
                    if backslash_escapes && bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        if i < len && bytes[i] == b'\'' {
                            i += 1;
                            continue;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    unterminated = true;
                    break;
                }
                // PostgreSQL `<xqs>{quotecontinue}` keeps `<xe>` backslash
                // escaping active across newline-separated literal segments
                // continuing an `E'...'` string.
                if dialect == SqlDialect::Postgres
                    && backslash_escapes
                    && let Some(next_q) = pg_quote_continuation_at(bytes, i)
                {
                    i = next_q;
                    continue;
                }
                break;
            }
            continue;
        }
        // Double-quoted identifier / string.
        if bytes[i] == b'"' {
            let check_pg_explain_opt = dialect == SqlDialect::Postgres
                && in_explain
                && explain_seeking_stmt
                && paren_depth > 0;
            let mut quoted_opt = if check_pg_explain_opt {
                Some(Vec::new())
            } else {
                None
            };
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            i += 1;
            let mut closed = false;
            while i < len {
                if dialect == SqlDialect::Mysql
                    && quote_mode.double_bs
                    && bytes[i] == b'\\'
                    && i + 1 < len
                {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    if i < len && bytes[i] == b'"' {
                        if let Some(buf) = quoted_opt.as_mut()
                            && buf.len() < 32
                        {
                            buf.push(b'"');
                        }
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                if let Some(buf) = quoted_opt.as_mut()
                    && buf.len() < 32
                {
                    buf.push(bytes[i]);
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            } else if let Some(buf) = quoted_opt
                && (buf.eq_ignore_ascii_case(b"analyze") || buf.eq_ignore_ascii_case(b"analyse"))
                && !verbs.iter().any(|v| v == "ANALYZE")
            {
                verbs.push("ANALYZE".to_string());
            }
            continue;
        }
        // MySQL backtick-quoted identifier.
        if dialect == SqlDialect::Mysql && bytes[i] == b'`' {
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'`' {
                    i += 1;
                    if i < len && bytes[i] == b'`' {
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        // Postgres dollar-quoted literal `$tag$...$tag$`.
        if dialect == SqlDialect::Postgres
            && bytes[i] == b'$'
            && let Some(tag_end) = find_dollar_tag(bytes, i)
        {
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            let tag = &bytes[i..=tag_end];
            i = tag_end + 1;
            let mut closed = false;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
                break;
            }
            continue;
        }

        if bytes[i] == b'(' || bytes[i] == b')' {
            if bytes[i] == b'(' {
                paren_depth = paren_depth.saturating_add(1);
            } else {
                paren_depth = paren_depth.saturating_sub(1);
                if in_with && paren_depth == 0 {
                    with_awaiting_main_query = true;
                }
            }
            if inspect_nested {
                nested_clause_ready = true;
            }
            check_start_target = false;
            if want_verb && bytes[i] == b'(' {
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }

        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] >= 0x80 {
            let start = i;
            // Both PostgreSQL (`ident_cont`) and MySQL permit `$` and UTF-8
            // non-ASCII bytes inside unquoted identifiers (`a$$`, `col$1`), so
            // consuming them as one identifier prevents `a$$` from triggering
            // PostgreSQL dollar-quote scanning.
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            let word = sql[start..i].to_ascii_uppercase();
            if want_verb {
                // MariaDB `ANALYZE [FORMAT=JSON] <DML>` executes the wrapped
                // statement (like `EXPLAIN ANALYZE`), so treat leading
                // `ANALYZE` in MySQL/MariaDB as an explain-style wrapper
                // (while `ANALYZE [LOCAL|NO_WRITE_TO_BINLOG] TABLE ...`
                // cleanly exits `explain_seeking_stmt` on `TABLE`).
                let is_explain = matches!(word.as_str(), "EXPLAIN" | "DESCRIBE" | "DESC")
                    || (dialect == SqlDialect::Mysql && word == "ANALYZE");
                if is_explain || matches!(word.as_str(), "WITH" | "PREPARE") {
                    inspect_nested = true;
                    nested_clause_ready = is_explain;
                }
                in_explain = is_explain;
                explain_seeking_stmt = is_explain;
                in_with = word == "WITH";
                in_select_or_with = matches!(
                    word.as_str(),
                    "SELECT"
                        | "WITH"
                        | "EXPLAIN"
                        | "DESCRIBE"
                        | "DESC"
                        | "ANALYZE"
                        | "PREPARE"
                        | "TABLE"
                        | "VALUES"
                );
                check_start_target = word == "START";
                verbs.push(word);
                want_verb = false;
            } else if check_start_target {
                check_start_target = false;
                if word != "TRANSACTION" {
                    verbs.push(word);
                }
            } else {
                // `SELECT/TABLE/VALUES ... INTO` creates tables in PostgreSQL
                // and writes server files (`INTO OUTFILE` / `INTO DUMPFILE`) or
                // session variables in MySQL; flag it so `read_only` blocks it.
                if in_select_or_with && word == "INTO" && !verbs.iter().any(|v| v == "INTO") {
                    verbs.push("INTO".to_string());
                }
                if inspect_nested {
                    // `EXPLAIN`/`DESCRIBE`/`DESC` may carry options (`FORMAT = TREE`,
                    // `FOR SCHEMA db`, `(ANALYZE, BUFFERS)`) before the inner verb.
                    // `ANALYZE`/`ANALYSE` actually executes the target statement,
                    // so record `"ANALYZE"` (blocked under `read_only = true`) and
                    // keep scanning until the inner statement verb is extracted.
                    if in_explain && explain_seeking_stmt {
                        if matches!(word.as_str(), "ANALYZE" | "ANALYSE") {
                            if !verbs.iter().any(|v| v == "ANALYZE") {
                                verbs.push("ANALYZE".to_string());
                            }
                            nested_clause_ready = true;
                            continue;
                        }
                        if paren_depth == 0 {
                            if word == "WITH" {
                                in_with = true;
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                            if matches!(word.as_str(), "SELECT" | "TABLE" | "VALUES") {
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                            if is_sql_mutating(&word) {
                                verbs.push(word);
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                        }
                    }
                    // `EXPLAIN ANALYZE WITH ...` / `EXPLAIN (ANALYZE) WITH ...` /
                    // `PREPARE p AS WITH ...` start a top-level CTE after the
                    // leading verb; enable `in_with` so SEARCH/CYCLE clauses
                    // cannot mask an outer DML/DDL verb.
                    if word == "WITH" && paren_depth == 0 {
                        in_with = true;
                    }
                    // After closing a top-level CTE body (`paren_depth == 0`),
                    // any CTE SEARCH/CYCLE clauses precede the main statement.
                    // Because `SELECT`/`TABLE` are reserved keywords in
                    // PostgreSQL while DML verbs (`DELETE`/`UPDATE`/`INSERT`/
                    // `MERGE`) are never syntax keywords inside SEARCH/CYCLE,
                    // scanning until `SELECT`/`TABLE` catches every mutating
                    // outer statement regardless of column names (`SET`) or
                    // Unicode identifiers (`U&"..." UESCAPE '...'`).
                    if in_with && with_awaiting_main_query && paren_depth == 0 {
                        if matches!(word.as_str(), "SELECT" | "TABLE") {
                            with_awaiting_main_query = false;
                            nested_clause_ready = false;
                            continue;
                        }
                        if matches!(
                            word.as_str(),
                            "INSERT"
                                | "UPDATE"
                                | "DELETE"
                                | "MERGE"
                                | "DROP"
                                | "ALTER"
                                | "TRUNCATE"
                                | "CREATE"
                                | "GRANT"
                                | "REVOKE"
                                | "COPY"
                                | "CALL"
                                | "DO"
                                | "EXECUTE"
                        ) {
                            verbs.push(word);
                            with_awaiting_main_query = false;
                            nested_clause_ready = false;
                            continue;
                        }
                    }
                    if nested_clause_ready && is_sql_mutating(&word) {
                        verbs.push(word);
                        nested_clause_ready = false;
                    } else {
                        nested_clause_ready = matches!(
                            word.as_str(),
                            "AS" | "ANALYZE" | "ANALYSE" | "VERBOSE" | "EXPLAIN" | "RECURSIVE"
                        );
                    }
                }
            }
            continue;
        }

        if want_verb {
            want_verb = false;
        }
        nested_clause_ready = false;
        check_start_target = false;
        i += 1;
    }
    (verbs, unterminated)
}

/// Extract target database names referenced by any `USE <db>` statement inside
/// a MySQL `COM_QUERY` payload so `allowed_databases` cannot be bypassed via
/// SQL `USE`. Evaluates both backslash-escape modes when `\` appears and every
/// monotonic `(mysql_version, mariadb_version)` conditional-comment threshold,
/// failing closed on malformed or excessive conditional comments.
pub(super) fn extract_mysql_use_databases_checked(sql: &str) -> Result<Vec<String>, &'static str> {
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = collect_mysql_cond_configs(sql)?;
    let mut dbs = Vec::new();
    let mut modes = vec![QuoteEscapeMode {
        single_bs: true,
        double_bs: true,
    }];
    if has_bs {
        modes.push(QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        });
    }
    if has_dq {
        modes.push(QuoteEscapeMode {
            single_bs: true,
            double_bs: false,
        });
    }
    for &cfg in &cond_configs {
        for &mode in &modes {
            for db in extract_mysql_use_databases_inner(sql, mode, cfg)? {
                if !dbs.contains(&db) {
                    dbs.push(db);
                }
            }
        }
    }
    Ok(dbs)
}

#[cfg(test)]
pub(super) fn extract_mysql_use_databases(sql: &str) -> Vec<String> {
    extract_mysql_use_databases_checked(sql).unwrap_or_default()
}

fn extract_mysql_use_databases_inner(
    sql: &str,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> Result<Vec<String>, &'static str> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut at_stmt_start = true;
    let mut expect_db = false;
    let mut dbs = Vec::new();
    let mut in_cond = false;

    while i < len {
        if is_c_space(bytes[i]) {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_control() {
            return Err("UNEXPECTED_SQL_CONTROL_BYTE");
        }
        if in_cond && i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            in_cond = false;
            i += 2;
            continue;
        }
        if is_mysql_dash_comment(bytes, i) || bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg) {
                i = next_i;
                in_cond = true;
                continue;
            }
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b';' {
            at_stmt_start = true;
            expect_db = false;
            i += 1;
            continue;
        }
        if expect_db {
            let db = if bytes[i] == b'`' || (bytes[i] == b'"' && !quote_mode.double_bs) {
                let delim = bytes[i];
                i += 1;
                let mut raw = Vec::new();
                while i < len {
                    if bytes[i] == delim {
                        i += 1;
                        if i < len && bytes[i] == delim {
                            raw.push(delim);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    raw.push(bytes[i]);
                    i += 1;
                }
                String::from_utf8_lossy(&raw).into_owned()
            } else {
                let start = i;
                while i < len
                    && !is_c_space(bytes[i])
                    && !bytes[i].is_ascii_control()
                    && bytes[i] != b';'
                    && bytes[i] != b'*'
                {
                    i += 1;
                }
                sql[start..i].to_string()
            };
            if !db.is_empty() {
                dbs.push(db);
            }
            expect_db = false;
            at_stmt_start = false;
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' || bytes[i] == b'`' {
            let q = bytes[i];
            let q_bs = match q {
                b'\'' => quote_mode.single_bs,
                b'"' => quote_mode.double_bs,
                _ => false,
            };
            at_stmt_start = false;
            i += 1;
            while i < len {
                if q_bs && bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    if i < len && bytes[i] == q {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if at_stmt_start && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            if sql[start..i].eq_ignore_ascii_case("USE") {
                expect_db = true;
            }
            at_stmt_start = false;
            continue;
        }
        at_stmt_start = false;
        i += 1;
    }
    Ok(dbs)
}

fn find_dollar_tag(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if j >= bytes.len() {
        return None;
    }
    if bytes[j] == b'$' {
        return Some(j);
    }
    // PostgreSQL `dolq_start`: first tag character must be ASCII letter, `_`,
    // or non-ASCII byte >= 0x80 (never a digit, so `$1` parameters are excluded).
    if !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'$' {
            return Some(j);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80) {
            return None;
        }
        j += 1;
    }
    None
}

/// Match C `isspace()` used by PostgreSQL's `pg_split_opts()` (unlike Rust's
/// `u8::is_ascii_whitespace()`, C `isspace()` includes vertical tab `0x0B`).
#[inline]
pub(super) fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Extract lowercase bare and delimited SQL identifiers outside string literals
/// and comments across all dialect backslash-escape and MySQL conditional
/// comment modes (matching [`sql_lex_verbs_multi`]). Returns `Err(())` if the
/// primary lexical pass encounters unterminated quotes, dollar-quotes, or
/// comments so callers fail closed.
pub(super) fn extract_sql_identifiers(sql: &str, dialect: SqlDialect) -> Result<Vec<String>, ()> {
    let primary_mode = if dialect == SqlDialect::Mysql {
        QuoteEscapeMode {
            single_bs: true,
            double_bs: true,
        }
    } else {
        QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        }
    };
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = if dialect == SqlDialect::Mysql {
        collect_mysql_cond_configs(sql).map_err(|_| ())?
    } else {
        vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]
    };
    let mut out = Vec::new();
    for &cfg in &cond_configs {
        let primary = extract_sql_identifiers_pass(sql, dialect, primary_mode, cfg)?;
        for id in primary {
            if !out.contains(&id) {
                out.push(id);
            }
        }
        if has_bs {
            // Also scan the alternate backslash-escape interpretation (Postgres
            // `standard_conforming_strings=off` or MySQL `NO_BACKSLASH_ESCAPES`)
            // without failing closed on valid literals whose escapes only balance
            // in the primary mode.
            let alt_mode = if dialect == SqlDialect::Mysql {
                QuoteEscapeMode {
                    single_bs: false,
                    double_bs: false,
                }
            } else {
                QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                }
            };
            if let Ok(alt) = extract_sql_identifiers_pass(sql, dialect, alt_mode, cfg) {
                for id in alt {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
        }
        if dialect == SqlDialect::Mysql && has_dq {
            // MySQL `ANSI_QUOTES`: `"` is an identifier delimiter without
            // backslash escapes, so capture double-quoted system variable names
            // (e.g. `SET "character_set_client" = 'gbk'`).
            let ansi_mode = QuoteEscapeMode {
                single_bs: true,
                double_bs: false,
            };
            if let Ok(ansi) = extract_sql_identifiers_pass(sql, dialect, ansi_mode, cfg) {
                for id in ansi {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn extract_sql_identifiers_pass(
    sql: &str,
    dialect: SqlDialect,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> Result<Vec<String>, ()> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();
    let mut in_mysql_cond_comment = false;
    while i < len {
        let b = bytes[i];
        if in_mysql_cond_comment && i + 1 < len && b == b'*' && bytes[i + 1] == b'/' {
            in_mysql_cond_comment = false;
            i += 2;
            continue;
        }
        if dialect == SqlDialect::Postgres && i + 1 < len && b == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && is_mysql_dash_comment(bytes, i) {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            if dialect == SqlDialect::Mysql
                && let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg)
            {
                i = next_i;
                in_mysql_cond_comment = true;
                continue;
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if dialect == SqlDialect::Postgres && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err(());
            }
            continue;
        }
        if dialect == SqlDialect::Postgres
            && matches!(b, b'U' | b'u')
            && i + 2 < len
            && bytes[i + 1] == b'&'
            && matches!(bytes[i + 2], b'"' | b'\'')
        {
            i += 2;
            continue;
        }
        if b == b'\'' || (dialect == SqlDialect::Mysql && b == b'"' && quote_mode.double_bs) {
            let quote = b;
            let backslash_escapes = match dialect {
                SqlDialect::Mysql => {
                    if quote == b'\'' {
                        quote_mode.single_bs
                    } else {
                        quote_mode.double_bs
                    }
                }
                SqlDialect::Postgres => {
                    quote_mode.single_bs
                        || (i > 0
                            && matches!(bytes[i - 1], b'E' | b'e')
                            && (i == 1
                                || !(bytes[i - 2].is_ascii_alphanumeric()
                                    || bytes[i - 2] == b'_'
                                    || bytes[i - 2] == b'$'
                                    || bytes[i - 2] >= 0x80)))
                }
            };
            loop {
                i += 1;
                let mut closed = false;
                while i < len {
                    if backslash_escapes && bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        if i < len && bytes[i] == quote {
                            i += 1;
                            continue;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(());
                }
                if dialect == SqlDialect::Postgres
                    && quote == b'\''
                    && backslash_escapes
                    && let Some(next_q) = pg_quote_continuation_at(bytes, i)
                {
                    i = next_q;
                    continue;
                }
                break;
            }
            continue;
        }
        if dialect == SqlDialect::Postgres
            && b == b'$'
            && let Some(tag_end) = find_dollar_tag(bytes, i)
        {
            let tag = &bytes[i..=tag_end];
            i = tag_end + 1;
            let mut closed = false;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            continue;
        }
        if (dialect == SqlDialect::Mysql && (b == b'`' || (b == b'"' && !quote_mode.double_bs)))
            || (dialect == SqlDialect::Postgres && b == b'"')
        {
            let delim = b;
            i += 1;
            let mut raw = Vec::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == delim {
                    i += 1;
                    if i < len && bytes[i] == delim {
                        raw.push(delim);
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                raw.push(bytes[i]);
                i += 1;
            }
            if !closed {
                return Err(());
            }
            let ident = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            if !ident.is_empty() {
                out.push(ident);
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            out.push(sql[start..i].to_ascii_lowercase());
            continue;
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_statement_verbs_handles_comments_quotes_and_multi_statements() {
        assert_eq!(sql_statement_verbs("  SELECT 1"), vec!["SELECT"]);
        assert_eq!(
            sql_statement_verbs("/* nested /* comment */ */ -- line\n  drop TABLE users"),
            vec!["DROP"]
        );
        assert_eq!(
            sql_statement_verbs("SELECT 'a; DROP TABLE x'; UPDATE t SET v = $$ ; DELETE $$"),
            vec!["SELECT", "UPDATE"]
        );
        assert_eq!(
            sql_statement_verbs("SELECT 1; TRUNCATE audit"),
            vec!["SELECT", "TRUNCATE"]
        );
        assert_eq!(sql_statement_verbs("(SELECT 42)"), vec!["SELECT"]);
    }

    #[test]
    fn sql_dialect_closes_pg_backslash_mysql_conditional_comment_and_cte_bypasses() {
        // Postgres standard_conforming_strings=on: `\'` ends the literal, so DROP is a statement!
        let pg_verbs =
            sql_statement_verbs_for("SELECT '\\'; DROP TABLE users;--'", SqlDialect::Postgres);
        assert!(pg_verbs.contains(&"DROP".to_string()), "got {pg_verbs:?}");
        // Postgres E'...' DOES treat `\'` as escaped, so DROP stays inside the string.
        let pg_e_verbs =
            sql_statement_verbs_for("SELECT E'\\'; DROP TABLE users'", SqlDialect::Postgres);
        assert_eq!(pg_e_verbs, vec!["SELECT"]);

        // MySQL executable conditional comments must be inspected, not skipped.
        let mysql_verbs =
            sql_statement_verbs_for("/*!50000 DROP TABLE users */", SqlDialect::Mysql);
        assert!(
            mysql_verbs.contains(&"DROP".to_string()),
            "got {mysql_verbs:?}"
        );

        // Embedded mutating verbs in CTE / EXPLAIN ANALYZE / PREPARE.
        assert!(
            sql_statement_verbs_for(
                "WITH dead AS (DELETE FROM users RETURNING *) SELECT * FROM dead",
                SqlDialect::Postgres
            )
            .contains(&"DELETE".to_string())
        );
        assert!(
            sql_statement_verbs_for("EXPLAIN ANALYZE DELETE FROM sessions", SqlDialect::Postgres)
                .contains(&"DELETE".to_string())
        );
        assert!(
            sql_statement_verbs_for("PREPARE p AS DROP TABLE secrets", SqlDialect::Postgres)
                .contains(&"DROP".to_string())
        );

        // MySQL USE database extraction.
        assert_eq!(
            extract_mysql_use_databases("SELECT 1; USE `secret_db`; SELECT 2"),
            vec!["secret_db"]
        );
    }

    #[test]
    fn mysql_conditional_comment_quote_desync_caught() {
        // High-version MySQL / MariaDB conditional comments containing an
        // unmatched quote are skipped by the server; dual-mode lexing must
        // still extract the following DROP/DELETE verb and USE database.
        let v1 = sql_statement_verbs_for("/*!99999 ' */ DROP TABLE users -- '", SqlDialect::Mysql);
        assert!(v1.contains(&"DROP".to_string()), "got {v1:?}");

        let v2 =
            sql_statement_verbs_for("/*M!999999 ' */ DELETE FROM users -- '", SqlDialect::Mysql);
        assert!(v2.contains(&"DELETE".to_string()), "got {v2:?}");

        let dbs = extract_mysql_use_databases("/*!99999 ' */ USE secret_db -- '");
        assert!(dbs.contains(&"secret_db".to_string()), "got {dbs:?}");

        // Executed low-version conditional comments are STILL inspected.
        let v3 = sql_statement_verbs_for("/*!50000 DROP TABLE users */", SqlDialect::Mysql);
        assert!(v3.contains(&"DROP".to_string()), "got {v3:?}");

        // Legitimate safe conditional comment query stays allowed.
        let v4 = inspect_sql_verbs("/*!50000 SELECT 1 */", SqlDialect::Mysql, true).unwrap();
        assert_eq!(v4, vec!["SELECT"]);
    }
}
