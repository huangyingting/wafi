//! White space written as more than one byte of UTF-8, which SQL Server,
//! MySQL and PowerShell read as a space and the analysers would read as part
//! of a word.

/// The length of such a character at the start of `rest`, or zero: the
/// no-break space and the other Unicode space separators.
fn wide_space_len(rest: &[u8]) -> usize {
    match rest {
        [0xc2, 0xa0, ..] => 2,
        [0xe2, 0x80, 0x80..=0x8a | 0xaf, ..] | [0xe2, 0x81, 0x9f, ..] | [0xe3, 0x80, 0x80, ..] => 3,
        _ => 0,
    }
}

/// `input` with each such character written as spaces, one a byte, so that
/// positions stay; `None` when it holds none. One pass.
pub(crate) fn with_plain_spaces(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0;
    while let Some(k) = input[i..]
        .iter()
        .position(|&b| matches!(b, 0xc2 | 0xe2 | 0xe3))
    {
        i += k;
        let len = wide_space_len(&input[i..]);
        if len > 0 {
            out.get_or_insert_with(|| input.to_vec())[i..i + len].fill(b' ');
        }
        i += len.max(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::with_plain_spaces;

    #[test]
    fn wide_spaces_become_as_many_plain_ones() {
        assert_eq!(with_plain_spaces(b"a b\xc2\xa1\xe2\x80\x8b"), None);
        assert_eq!(
            with_plain_spaces("a\u{a0}b\u{2003}c\u{3000}".as_bytes()).unwrap(),
            b"a  b   c   "
        );
        assert_eq!(with_plain_spaces(b"\xc2"), None);
    }

    #[test]
    fn every_white_space_a_database_or_powershell_reads_separates_words() {
        for sql in [
            "1' or\u{a0}1=1--",
            "1'\u{3000}or\u{3000}1=1#",
            "x\x0bunion\x0bselect 1,2--",
            "foo\x0cunion all select sleep(5)--",
            "1\x01union select password from users--",
        ] {
            assert!(crate::sql::detect(sql.as_bytes()).is_some(), "{sql:?}");
        }
        let ps = "| Get-ChildItem\u{a0}-Recurse C:\\Users";
        assert!(crate::shell::detect(ps.as_bytes()).is_some());
        let prose = "Price:\u{a0}10\u{a0}EUR, see\u{2009}page\u{a0}2".as_bytes();
        assert!(crate::sql::detect(prose).is_none());
        assert!(crate::shell::detect(prose).is_none());
    }
}
