//! A backtracking matcher for the patterns ModSecurity v3 compiles with
//! PCRE2 that the linear-time engine (`regex-automata`) cannot run (#106):
//! look-around, back-references, atomic groups and possessive quantifiers,
//! `\K`, `\G`, `\Z`, `\h`, `\R`, `\Q...\E` and `(*UTF)`. Every other
//! pattern keeps the linear-time engine; a rule only gets this one when the
//! other refuses its pattern.
//!
//! It reads PCRE2's syntax and matches as PCRE2 10.4x does without UTF (a
//! byte a character, ASCII case folding, `\n` the newline), with the
//! options `Utils::Regex` compiles a rule's pattern with (DOTALL, and
//! MULTILINE or DOLLAR_ENDONLY): checked against libpcre2 match for match
//! and group for group (`tests`, `WAFI_PCRE_REF`).
//!
//! Hostile input meets a pattern written for backtracking, so the work is
//! bounded as PCRE2's is: a search that takes more than [`match_limit`]
//! steps, or keeps more than [`MAX_STACK`] backtracking points, stops with
//! [`MatchError::Limit`]; the rule then neither matches nor fails to, and
//! the transaction sets MSC_PCRE_LIMITS_EXCEEDED and MSC_PCRE_ERROR (v3's
//! `reportRegexSearchError`), which the recommended rule 200005 denies on.
//! The matcher keeps its backtracking points on the heap, never on the
//! thread's stack; it recurses only into look-around and atomic groups, as
//! deep as the pattern nests them ([`MAX_NESTING`]).
//!
//! Not supported (the pattern is refused when the rules load, as before):
//! recursion and subroutine calls, conditionals, callouts, `\p`/`\X`,
//! branch reset groups, and the backtracking control verbs but `(*FAIL)`.

use std::cell::Cell;

mod compile;
mod parse;
mod vm;

pub(crate) use compile::Regex;
pub(crate) use parse::{count_groups, posix_class_end, scan_inline_x_flag, ClassState};

/// How deep groups may nest (PCRE2's default parenthesis limit).
pub(crate) const MAX_NESTING: usize = 250;
/// The most instructions a compiled pattern may have.
const MAX_PROGRAM: usize = 1 << 19;
/// Total character-class ranges allowed across one compiled pattern.
const MAX_CLASS_RANGES: usize = 65_536;
/// Maximum compile-time AST/repetition operations per pattern.
const MAX_COMPILE_WORK: usize = MAX_PROGRAM * 4;
/// The most backtracking points a search may keep (PCRE2's default heap
/// limit, 20 MB, holds about as many of its larger frames).
pub(crate) const MAX_STACK: usize = 1 << 18;
/// The steps a search may take when the rules set no `SecPcreMatchLimit`.
/// PCRE2's own default is ten times this; a pattern that needs more on a
/// request is one an attacker can make expensive.
pub(crate) const DEFAULT_MATCH_LIMIT: u64 = 1_000_000;

thread_local! {
    static LIMIT: Cell<u64> = const { Cell::new(DEFAULT_MATCH_LIMIT) };
    static ERROR: Cell<Option<MatchError>> = const { Cell::new(None) };
    static ERRORS: Cell<u64> = const { Cell::new(0) };
}

/// How many searches on this thread have stopped without an answer: an
/// operator compares it before and after its search to know whether its
/// own did.
pub(crate) fn error_count() -> u64 {
    ERRORS.with(Cell::get)
}

/// The match limit searches on this thread use: `SecPcreMatchLimit`, set by
/// the transaction before it runs its rules.
pub(crate) fn set_match_limit(limit: Option<u64>) {
    LIMIT.with(|l| l.set(limit.filter(|&n| n > 0).unwrap_or(DEFAULT_MATCH_LIMIT)));
}

/// The match limit in use.
pub(crate) fn match_limit() -> u64 {
    LIMIT.with(Cell::get)
}

/// [`error_pending`], cleared.
pub(crate) fn take_error() -> Option<MatchError> {
    ERROR.with(|e| e.take())
}

fn report(error: MatchError) {
    ERRORS.with(|n| n.set(n.get() + 1));
    ERROR.with(|e| {
        if e.get() != Some(MatchError::Limit) {
            e.set(Some(error));
        }
    });
}

/// Why a search gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchError {
    /// The match limit or the backtracking stack limit was reached.
    Limit,
    /// A `(*UTF)` pattern met a subject that is not UTF-8.
    BadUtf8,
}

/// How a pattern is compiled, as v3's `Utils::Regex` sets PCRE2's options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) caseless: bool,
    pub(crate) multiline: bool,
    pub(crate) dotall: bool,
    pub(crate) dollar_endonly: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const RX: Options = Options {
        caseless: false,
        multiline: true,
        dotall: true,
        dollar_endonly: false,
    };

    fn find(pattern: &str, hay: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
        Regex::new(pattern, RX).unwrap().search(hay, 0).unwrap()
    }

    fn whole(pattern: &str, hay: &[u8]) -> Option<(usize, usize)> {
        find(pattern, hay).map(|c| c[0].unwrap())
    }

    #[test]
    fn look_around() {
        assert_eq!(whole("<\\?(?!xml)", b"<?php"), Some((0, 2)));
        assert_eq!(whole("<\\?(?!xml)", b"<?xml"), None);
        assert_eq!(whole("(?<=a)b", b"xab"), Some((2, 3)));
        assert_eq!(whole("(?<![0-9])[0-9]{3}", b"x1234 567"), Some((1, 4)));
        assert_eq!(whole("foo(?=bar)", b"foobaz foobar"), Some((7, 10)));
    }

    #[test]
    fn backrefs_atomic_possessive_keep() {
        assert_eq!(whole("(a+)b\\1", b"aaabaa"), Some((1, 6)));
        assert_eq!(whole("(?i)(ab)\\1", b"abAB"), Some((0, 4)));
        assert_eq!(whole("(?>a+)ab", b"aaab"), None);
        assert_eq!(whole("a++b", b"aaab"), Some((0, 4)));
        assert_eq!(whole("a++a", b"aaa"), None);
        assert_eq!(whole("\\d\\K\\d{3}", b"x12345"), Some((2, 5)));
        assert_eq!(whole("(?<n>x)\\k<n>", b"axx"), Some((1, 3)));
        // Numbered and relative references in braces, as without them.
        assert_eq!(whole("(a)\\g{1}", b"xaa"), Some((1, 3)));
        assert_eq!(whole("(a)(b)\\g{-2}", b"aba"), Some((0, 3)));
    }

    #[test]
    fn anchors_and_newlines() {
        assert_eq!(whole("^b", b"a\nb"), Some((2, 3)));
        assert_eq!(whole("^", b"a\n"), Some((0, 0)));
        assert_eq!(find("^$", b"a\n").map(|c| c[0]), None);
        assert_eq!(whole("a\\Z", b"a\n"), Some((0, 1)));
        assert_eq!(whole("a\\z", b"a\n"), None);
    }

    #[test]
    fn empty_loops_end() {
        assert_eq!(whole("(a|)*b", b"b"), Some((0, 1)));
        assert_eq!(whole("(?:a*)*c", b"aac"), Some((0, 3)));
    }

    #[test]
    fn limits_stop_a_runaway_search() {
        let re = Regex::new("(a+)+$", RX).unwrap();
        let mut hay = vec![b'a'; 40];
        hay.push(b'!');
        assert_eq!(re.search(&hay, 0), Err(MatchError::Limit));
        set_match_limit(Some(50));
        assert_eq!(
            Regex::new("(x|y)*z", RX)
                .unwrap()
                .search(b"xyxyxyxyxyxyxyxyxyxyxyxyxyxyxyxyxy", 0),
            Err(MatchError::Limit)
        );
        set_match_limit(None);
    }

    #[test]
    fn refused_constructs() {
        for pattern in [
            "(?R)",
            "(?1)",
            "(*COMMIT)a",
            "\\p{L}",
            "(?(1)a|b)",
            "(?J)a",
            "(?|(a)|(b))",
            "\\X",
            "(",
            "a)",
            "a{2,1}",
        ] {
            assert!(Regex::new(pattern, RX).is_err(), "{pattern}");
        }
    }

    /// Against libpcre2, where it is at hand: `WAFI_PCRE_REF` names a
    /// program reading `flags<TAB>pattern hex<TAB>subject hex` lines and
    /// printing PCRE2's match (`ERR`, `NOMATCH`, `LIMIT` or the groups).
    #[test]
    fn same_as_pcre2() {
        let Some(reference) = wafi_common::test_env::require("WAFI_PCRE_REF") else {
            return;
        };
        let cases = generated_cases();
        let input: String = cases
            .iter()
            .map(|(flags, p, s)| format!("{flags}\t{}\t{}\n", hex(p.as_bytes()), hex(s)))
            .collect();
        let mut child = std::process::Command::new(reference)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        let lines: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), cases.len());
        let (mut compared, mut differ, mut accepted_more, mut limited) =
            (0, Vec::new(), Vec::new(), 0);
        for ((flags, pattern, subject), theirs) in cases.iter().zip(&lines) {
            let options = Options {
                caseless: flags.contains('i'),
                multiline: flags.contains('m'),
                dotall: flags.contains('s'),
                dollar_endonly: flags.contains('e'),
            };
            let ours = match Regex::new(pattern, options) {
                Err(_) => "ERR".to_string(),
                Ok(re) => match re.search(subject, 0) {
                    Err(MatchError::Limit) => "LIMIT".to_string(),
                    Err(MatchError::BadUtf8) => "MERR".to_string(),
                    Ok(None) => "NOMATCH".to_string(),
                    Ok(Some(groups)) => groups
                        .iter()
                        .map(|g| g.map_or("-1,-1".to_string(), |(s, e)| format!("{s},{e}")))
                        .collect::<Vec<_>>()
                        .join(" "),
                },
            };
            // Patterns PCRE2 refuses that this matcher takes (variable
            // look-behind) are not compared.
            if theirs == "ERR" || theirs == "LIMIT" {
                if ours != "ERR" && theirs == "ERR" {
                    accepted_more.push(pattern.clone());
                }
                continue;
            }
            // This matcher counts its steps finer than PCRE2 counts its
            // match limit: past its own limit on a search PCRE2 finishes,
            // it stops (a rule then neither matches nor fails).
            if ours == "LIMIT" {
                limited += 1;
                continue;
            }
            compared += 1;
            if ours != *theirs {
                differ.push(format!(
                    "{flags} /{pattern}/ {:?}: ours {ours}, pcre2 {theirs}",
                    String::from_utf8_lossy(subject)
                ));
            }
        }
        assert!(
            differ.is_empty(),
            "{} of {compared} differ:\n{}",
            differ.len(),
            differ[..differ.len().min(40)].join("\n")
        );
        assert!(compared > 1000, "only {compared} compared");
        accepted_more.dedup();
        eprintln!(
            "PCRE2 reference: {compared} compared, {limited} past the match limit here, {} refused by PCRE2 ({} of them taken here: {:?})",
            cases.len() - compared - limited,
            accepted_more.len(),
            &accepted_more[..accepted_more.len().min(60)]
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Patterns made of the constructs this matcher supports, nested, and
    /// subjects over a small alphabet, so that they match in many ways.
    fn generated_cases() -> Vec<(String, String, Vec<u8>)> {
        // More, or others, with WAFI_PCRE_CASES and WAFI_PCRE_SEED.
        let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        let mut seed = env("WAFI_PCRE_SEED").unwrap_or(0x2545_f491_4f6c_dd1d) | 1;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        let count = env("WAFI_PCRE_CASES").unwrap_or(1500);
        let subjects: [&[u8]; 17] = [
            b"",
            b"a",
            b"ab",
            b"aab",
            b"abab",
            b"ba",
            b"a\nb",
            b"ab\n",
            b"xaby",
            b"aaa",
            b"bbb",
            b"a1 b2\n",
            b"abba\nbaab",
            b"Ab aB",
            "a\u{e9}b".as_bytes(),
            "\u{c9}\u{e9}a".as_bytes(),
            b"a\xe9b",
        ];
        let mut cases = Vec::new();
        for _ in 0..count {
            let mut groups = 0;
            let mut pattern = gen_seq(&mut next, 3, &mut groups);
            let flags = ["ms", "s", "", "i", "ime", "e", "mi"][next() % 7];
            if next() % 4 == 0 {
                pattern = format!("(*UTF){pattern}");
            }
            for subject in subjects {
                cases.push((flags.to_string(), pattern.clone(), subject.to_vec()));
            }
        }
        cases.extend(syntax_cases());
        cases
    }

    /// The escapes, classes and options the random patterns leave out, each
    /// against subjects holding the bytes they name.
    fn syntax_cases() -> Vec<(String, String, Vec<u8>)> {
        let patterns = [
            // Characters.
            r"\a",
            r"\e",
            r"\f",
            r"\t",
            r"\r",
            r"\x41",
            r"\x4",
            r"\x",
            r"\x{41}",
            r"\x{100}",
            r"\o{101}",
            r"\101",
            r"\0",
            r"\011",
            r"\11",
            r"\cA",
            r"\cz",
            r"\c1",
            r"\.",
            r"\-",
            // References.
            r"(a)\g1",
            r"(a)\g{1}",
            r"(a)\g{-1}",
            r"(a)(b)\g{-2}",
            r"(a)(b)\g-2",
            r"(?<n>a)\g{n}",
            r"(?<n>a)\k{n}",
            r"(?<n>a)\k'n'",
            r"(?P<n>a)(?P=n)",
            r"(?'n'b)\k<n>",
            r"(a)\2",
            r"(a)\g{2}",
            r"(a)\g{-2}",
            r"\g",
            r"\g{",
            r"\g{1",
            r"\g0",
            r"\g{0}",
            r"\k<m>",
            // Classes.
            r"[[:alpha:]]+",
            r"[[:^digit:]]+",
            r"[[:upper:][:digit:]]+",
            r"[^[:space:]]+",
            r"[[:punct:]]+",
            r"[[:xdigit:]]{2}",
            r"[[:alnum:]]+",
            r"[[:blank:]]+",
            r"[[:cntrl:]]+",
            r"[[:graph:]]+",
            r"[[:print:]]+",
            r"[[:lower:]]+",
            r"[[:word:]]+",
            r"[[:ascii:]]+",
            r"[^[:^alpha:]]+",
            r"[[:nope:]]",
            r"[:alpha:]",
            r"[\d-z]+",
            r"[\b]",
            r"[]a]+",
            r"[^]a]+",
            r"[\x41-\x43]+",
            r"[a\-z]+",
            r"[\Qa-z\E]+",
            r"[z-a]",
            r"[a-\d]",
            r"[\e\t\n]+",
            r"[\101-\103]+",
            r"[\h\v]+",
            r"[\H]+",
            r"[\V]+",
            r"[\D\W]+",
            r"[[=a=]]",
            r"[[.a.]]",
            // Escapes with a meaning of their own.
            r"\Qa+b\E",
            r"\Qa.",
            r"a\Eb",
            r"\h+",
            r"\H+",
            r"\v+",
            r"\V+",
            r"\D\W\S",
            r"\N+",
            r"\R",
            r"a\Rb",
            r"\G",
            r"\C",
            r"\y",
            r"\",
            // Options and comments.
            "(?x) a  b # comment\n c",
            r"(?x)[ a]+",
            r"(?x)a\ b",
            "(?x)a {2} # x",
            r"(?s)a.b",
            r"(?m)^b",
            r"(?i)A(?-i)b",
            r"(?i-s:A.)",
            r"(?^i)a",
            r"a(?i)b|c",
            r"(?#comment)a",
            r"(?U)a+",
            r"(?z)a",
            r"a{,2}",
            r"a{",
            r"a{1,}+",
            r"x{2,1}",
            r"a**",
            r"(?i)\x41",
            r"(?i)[^a]+",
            r"(?i)[[:upper:]]+",
        ];
        let subjects: [&[u8]; 14] = [
            b"",
            b"a",
            b"aa",
            b"ab",
            b"aab",
            b"AbcD 019 -]_",
            b"a+b a.b",
            b"a b\tc\r\nd",
            b"\x07\x1b\x0c\x01\x1a",
            b"a\nb\r\nb",
            b"abc",
            b"q~!{}[:]",
            b"\xa0\x85\x0b \x00",
            b"ba\n",
        ];
        let mut cases = Vec::new();
        for pattern in patterns {
            for flags in ["", "i"] {
                for subject in subjects {
                    cases.push((flags.to_string(), pattern.to_string(), subject.to_vec()));
                }
            }
        }
        cases
    }

    /// A sequence of quantified atoms, `depth` levels of groups at most.
    fn gen_seq(next: &mut impl FnMut() -> usize, depth: usize, groups: &mut usize) -> String {
        let atoms = [
            "a",
            "b",
            "ab",
            "[ab]",
            "[^a]",
            ".",
            "\\d",
            "\\w",
            "\\s",
            "x",
            "\\n",
            "[a-b\\d]",
            "A",
            "\u{e9}",
            "[\u{e9}-\u{ea}]",
            "[^\u{e9}]",
            "\\x{e9}",
            "\\h",
        ];
        let asserts = ["\\b", "\\B", "^", "$", "\\Z", "\\z", "\\A", "\\K"];
        let quantifiers = [
            "", "", "", "*", "+", "?", "{2}", "{1,2}", "*?", "+?", "??", "*+", "++", "{0,2}+",
            "{2,}",
        ];
        let mut out = String::new();
        for _ in 0..1 + next() % 4 {
            let pick = next() % 10;
            let atom = if pick < 4 || depth == 0 {
                atoms[next() % atoms.len()].to_string()
            } else if pick == 4 {
                out.push_str(asserts[next() % asserts.len()]);
                continue;
            } else if pick == 5 && *groups > 0 {
                format!("\\{}", 1 + next() % *groups)
            } else {
                let inner = gen_alt(next, depth - 1, groups);
                match next() % 8 {
                    0 | 1 => {
                        *groups += 1;
                        format!("({inner})")
                    }
                    2 => format!("(?:{inner})"),
                    3 => format!("(?>{inner})"),
                    4 => format!("(?={inner})"),
                    5 => format!("(?!{inner})"),
                    6 => {
                        // Look-behind of one fixed length per branch.
                        let fixed = ["a", "ab", "[ab]", "a|b", "ab|ba", "\\d"][next() % 6];
                        return format!(
                            "{out}(?<{}{fixed})",
                            if next() % 2 == 0 { "=" } else { "!" }
                        );
                    }
                    _ => format!("(?i:{inner})"),
                }
            };
            out.push_str(&atom);
            out.push_str(quantifiers[next() % quantifiers.len()]);
        }
        out
    }

    fn gen_alt(next: &mut impl FnMut() -> usize, depth: usize, groups: &mut usize) -> String {
        let mut alts = vec![gen_seq(next, depth, groups)];
        if next() % 3 == 0 {
            alts.push(gen_seq(next, depth, groups));
        }
        alts.join("|")
    }
}
