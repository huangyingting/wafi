//! Strict message-format checks for the database protocol inspectors
//! (`l4_protocols.rs`): a client frame whose fields do not parse as its
//! protocol defines them is refused by the gateway, not forwarded for the
//! server to refuse (#185). The inspectors build their view of a session
//! (which portal holds which statement, which reply answers which command)
//! from these frames, so one they cannot parse is one they cannot account
//! for; and servers differ in how strictly they read them (PostgreSQL
//! versions, CockroachDB, YugabyteDB, Redshift, PgBouncer; MySQL and
//! MariaDB).
//!
//! Each check reads the whole frame: every field present, no bytes left.

/// A cursor over a frame's payload; every read fails past its end.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    fn i16(&mut self) -> Option<i16> {
        self.bytes(2).map(|b| i16::from_be_bytes([b[0], b[1]]))
    }

    fn i32(&mut self) -> Option<i32> {
        self.bytes(4)
            .map(|b| i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A count (`Int16`) that may not be negative.
    fn count(&mut self) -> Option<usize> {
        usize::try_from(self.i16()?).ok()
    }

    /// A NUL-terminated string (`String`).
    fn cstr(&mut self) -> Option<&'a [u8]> {
        let end = self.0.iter().position(|&b| b == 0)?;
        let s = &self.0[..end];
        self.0 = &self.0[end + 1..];
        Some(s)
    }

    /// `n` format codes (`Int16`), each text (0) or binary (1).
    fn formats(&mut self, n: usize) -> Option<()> {
        (0..n).try_for_each(|_| matches!(self.i16()?, 0 | 1).then_some(()))
    }

    /// `n` values, each an `Int32` length (-1: NULL) and that many bytes.
    fn values(&mut self, n: usize) -> Option<()> {
        (0..n).try_for_each(|_| match self.i32()? {
            -1 => Some(()),
            len => self.bytes(usize::try_from(len).ok()?).map(drop),
        })
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Whether a PostgreSQL frontend message of type `tag` with `payload`
/// (after the type byte and the length) has the fields its format has
/// ("Message Formats", PostgreSQL 17). Types not checked here (startup
/// and authentication messages, COPY data) are `true`.
pub(crate) fn pg_frontend_frame_ok(tag: u8, payload: &[u8]) -> bool {
    let mut f = Fields(payload);
    let parsed = match tag {
        // Simple Query: the query string.
        b'Q' => f.cstr().map(drop),
        // Parse: statement name, query, parameter type OIDs.
        b'P' => (|| {
            f.cstr()?;
            f.cstr()?;
            let n = f.count()?;
            f.bytes(n.checked_mul(4)?).map(drop)
        })(),
        // Bind: portal and statement names, parameter formats (none, one
        // for all, or one each), parameter values, result formats.
        b'B' => (|| {
            f.cstr()?;
            f.cstr()?;
            let formats = f.count()?;
            f.formats(formats)?;
            let params = f.count()?;
            (formats <= 1 || formats == params).then_some(())?;
            f.values(params)?;
            let results = f.count()?;
            f.formats(results)
        })(),
        // Execute: portal name, row limit.
        b'E' => (|| {
            f.cstr()?;
            f.i32().map(drop)
        })(),
        // Close and Describe: a statement (`S`) or a portal (`P`), its name.
        b'C' | b'D' => (|| {
            matches!(f.u8()?, b'S' | b'P').then_some(())?;
            f.cstr().map(drop)
        })(),
        // FunctionCall: function OID, argument formats, arguments, the
        // result's format.
        b'F' => (|| {
            f.i32()?;
            let formats = f.count()?;
            f.formats(formats)?;
            let args = f.count()?;
            (formats <= 1 || formats == args).then_some(())?;
            f.values(args)?;
            f.formats(1)
        })(),
        // Sync, Flush, Terminate, CopyDone: nothing.
        b'S' | b'H' | b'X' | b'c' => Some(()),
        // CopyFail: the reason.
        b'f' => f.cstr().map(drop),
        _ => return true,
    };
    parsed.and_then(|()| f.end()).is_some()
}

/// Whether a MySQL command packet (`cmd` and the bytes after it) has the
/// fields its command has (MySQL 8.4 client/server protocol). Commands
/// not checked here are `true`.
pub(crate) fn mysql_command_ok(cmd: u8, rest: &[u8]) -> bool {
    match cmd {
        // COM_QUIT, COM_STATISTICS, COM_PING, COM_RESET_CONNECTION: nothing.
        0x01 | 0x09 | 0x0e | 0x1f => rest.is_empty(),
        // COM_STMT_CLOSE, COM_STMT_RESET: the statement ID.
        0x19 | 0x1a => rest.len() == 4,
        // COM_SET_OPTION: the option (`MYSQL_OPTION_MULTI_STATEMENTS_ON`
        // or `_OFF`).
        0x1b => rest.len() == 2 && rest[1] == 0 && rest[0] <= 1,
        // COM_STMT_FETCH: the statement ID and a row count.
        0x1c => rest.len() == 8,
        // COM_STMT_EXECUTE: the statement ID, flags and an iteration count,
        // then parameters whose layout depends on the statement.
        0x17 => rest.len() >= 9,
        // COM_STMT_SEND_LONG_DATA: the statement ID, a parameter number,
        // then data.
        0x18 => rest.len() >= 6,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind(portal: &[u8], stmt: &[u8], formats: &[i16], params: &[Option<&[u8]>]) -> Vec<u8> {
        let mut v = [portal, b"\0", stmt, b"\0"].concat();
        v.extend((formats.len() as i16).to_be_bytes());
        for f in formats {
            v.extend(f.to_be_bytes());
        }
        v.extend((params.len() as i16).to_be_bytes());
        for p in params {
            match p {
                None => v.extend((-1i32).to_be_bytes()),
                Some(b) => {
                    v.extend((b.len() as i32).to_be_bytes());
                    v.extend_from_slice(b);
                }
            }
        }
        v.extend(0i16.to_be_bytes());
        v
    }

    #[test]
    fn well_formed_postgres_frames_pass() {
        assert!(pg_frontend_frame_ok(b'Q', b"SELECT 1\0"));
        let mut parse = b"s1\0SELECT $1\0".to_vec();
        parse.extend(1i16.to_be_bytes());
        parse.extend(23i32.to_be_bytes());
        assert!(pg_frontend_frame_ok(b'P', &parse));
        for b in [
            bind(b"", b"", &[], &[]),
            bind(b"p", b"s1", &[1], &[Some(b"\0\0\0\x01"), None]),
            bind(b"p", b"s1", &[0, 1], &[Some(b"7"), Some(b"\0\0\0\x07")]),
        ] {
            assert!(pg_frontend_frame_ok(b'B', &b), "{b:?}");
        }
        assert!(pg_frontend_frame_ok(b'E', b"p\0\0\0\0\0"));
        assert!(pg_frontend_frame_ok(b'C', b"Ss1\0"));
        assert!(pg_frontend_frame_ok(b'D', b"P\0"));
        for tag in *b"SHXc" {
            assert!(pg_frontend_frame_ok(tag, b""));
        }
        assert!(pg_frontend_frame_ok(b'f', b"out of disk\0"));
        let mut call = 1234i32.to_be_bytes().to_vec();
        call.extend(0i16.to_be_bytes());
        call.extend(1i16.to_be_bytes());
        call.extend(1i32.to_be_bytes());
        call.extend(b"x");
        call.extend(0i16.to_be_bytes());
        assert!(pg_frontend_frame_ok(b'F', &call));
        // Startup, authentication and COPY data are not checked here.
        assert!(pg_frontend_frame_ok(b'p', b"\x01\x02"));
        assert!(pg_frontend_frame_ok(b'd', b"\x01\x02"));
    }

    /// The malformed frames of #185, and their siblings: a field missing,
    /// too short, of a value the format has not, or bytes left over.
    #[test]
    fn malformed_postgres_frames_are_refused() {
        let good = bind(b"p", b"s", &[1], &[Some(b"ab")]);
        let mut cases: Vec<(u8, Vec<u8>)> = vec![
            // Bind: names without their NULs, every cut short, a negative
            // count or length, a format code past binary, as many formats
            // as neither 1 nor the parameters, bytes left over.
            (b'B', b"portal".to_vec()),
            (b'B', b"portal\0stmt".to_vec()),
            (b'B', bind(b"p", b"s", &[2], &[])),
            (b'B', bind(b"p", b"s", &[0, 0], &[Some(b"x")])),
            (b'B', [&good[..], b"x"].concat()),
            (b'B', [&b"p\0s\0"[..], &(-1i16).to_be_bytes()].concat()),
            (
                b'B',
                [&b"p\0s\0\0\0\0\x01"[..], &(-2i32).to_be_bytes(), b"\0\0"].concat(),
            ),
            (
                b'B',
                [&b"p\0s\0\0\0\0\x01"[..], &(9i32).to_be_bytes(), b"ab\0\0"].concat(),
            ),
            // Execute: the row count missing or short, bytes left over.
            (b'E', b"p\0".to_vec()),
            (b'E', b"p\0\0\0".to_vec()),
            (b'E', b"p\0\0\0\0\0\0".to_vec()),
            (b'E', b"portal".to_vec()),
            // Close and Describe: a target neither `S` nor `P`, no name, no
            // NUL, bytes left over.
            (b'C', b"Xname\0".to_vec()),
            (b'C', b"S".to_vec()),
            (b'C', b"Sname".to_vec()),
            (b'C', b"Sname\0x".to_vec()),
            (b'C', b"".to_vec()),
            (b'D', b"Q\0".to_vec()),
            // Simple Query and Parse: no NUL, a second statement after it,
            // the parameter types cut short.
            (b'Q', b"SELECT 1".to_vec()),
            (b'Q', b"SELECT 1\0DROP TABLE t\0".to_vec()),
            (b'P', b"s\0SELECT 1\0".to_vec()),
            (b'P', b"s\0SELECT 1\0\0\x01\0\0".to_vec()),
            // Sync, Flush, Terminate and CopyDone carry nothing.
            (b'S', b"x".to_vec()),
            (b'H', b"\0".to_vec()),
            (b'X', b"x".to_vec()),
            (b'f', b"no nul".to_vec()),
            (b'F', 1234i32.to_be_bytes().to_vec()),
        ];
        // Every prefix of a well-formed Bind is cut short.
        for n in 0..good.len() {
            cases.push((b'B', good[..n].to_vec()));
        }
        for (tag, payload) in cases {
            assert!(
                !pg_frontend_frame_ok(tag, &payload),
                "{} {payload:?}",
                tag as char
            );
        }
    }

    #[test]
    fn mysql_commands_have_their_fields() {
        for (cmd, rest, ok) in [
            (0x01u8, &b""[..], true),
            (0x01, b"x", false),
            (0x0e, b"", true),
            (0x0e, b"\0", false),
            (0x19, b"\x01\0\0\0", true),
            (0x19, b"\x01\0", false),
            (0x19, b"\x01\0\0\0\0", false),
            (0x1a, b"\x01\0\0\0", true),
            (0x1a, b"", false),
            (0x1b, b"\x01\0", true),
            (0x1b, b"\x02\0", false),
            (0x1b, b"\x01", false),
            (0x1c, b"\x01\0\0\0\x0a\0\0\0", true),
            (0x1c, b"\x01\0\0\0", false),
            (0x17, b"\x01\0\0\0\0\x01\0\0\0", true),
            (
                0x17,
                b"\x01\0\0\0\0\x01\0\0\0\x00\x01\x08\0\x07\0\0\0",
                true,
            ),
            (0x17, b"\x01\0\0\0\0", false),
            (0x18, b"\x01\0\0\0\0\0data", true),
            (0x18, b"\x01\0\0\0\0", false),
            (0x03, b"SELECT 1", true),
        ] {
            assert_eq!(mysql_command_ok(cmd, rest), ok, "0x{cmd:02x} {rest:?}");
        }
    }
}
