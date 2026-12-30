//! Transformation functions for ModSecurity.

mod decode;
pub(crate) mod digest;
mod encode;
mod normalize;
mod pipeline;
mod unicode_map;

pub use decode::*;
pub use digest::sha1;
pub use encode::*;
pub use normalize::*;
pub use pipeline::TransformationPipeline;
pub(crate) use unicode_map::UnicodeMap;

use crate::error::{Error, Result};
use std::borrow::Cow;
use std::sync::Arc;

/// Trait for transformations.
pub trait Transformation: Send + Sync {
    /// Apply the transformation.
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str>;

    /// [`transform`](Self::transform), its text written into `out` (empty)
    /// rather than a `String` of its own: whether `transform` would make a
    /// text (`Cow::Owned`), which `out` then holds (else what `out` holds
    /// means nothing). The value cache (`engine::values`) reuses `out` from
    /// value to value; a transformation that does not write into it itself
    /// still allocates.
    fn transform_into(&self, input: &str, out: &mut String) -> bool {
        match self.transform(input) {
            Cow::Owned(text) => {
                out.push_str(&text);
                true
            }
            Cow::Borrowed(_) => false,
        }
    }

    /// Whether [`transform`](Self::transform) is known, without running it,
    /// to return `input` as it is.
    ///
    /// `true` is a promise that `transform(input) == input`; the pipeline
    /// then skips the transformation. `false` promises nothing, and is the
    /// default: the transformation runs. An implementation is a cheap scan
    /// for the bytes the transformation reacts to, so that the usual value
    /// with none of them costs no allocation and no copy.
    fn leaves_unchanged(&self, _input: &str) -> bool {
        false
    }

    /// The most bytes, as an operator reads them (`crate::bytes::request_bytes`),
    /// [`transform`](Self::transform) can make of a value of `input_len`
    /// bytes, if it never makes a value longer: `Some(n)` promises at most
    /// `n <= input_len` bytes. `None`, the default, promises nothing. A
    /// multiMatch rule stops before a stage none of whose successors can be
    /// as long as the shortest match (`match_stages`).
    fn max_len(&self, _input_len: usize) -> Option<usize> {
        None
    }

    /// Bytes without which [`transform`](Self::transform) returns its input as
    /// it is: a value whose bytes, as an operator reads them
    /// (`crate::bytes::Profile`), hold none of them is left unchanged, known
    /// from its profile without a scan. `None`, the default, promises
    /// nothing.
    fn reacts_to(&self) -> Option<&'static crate::bytes::ByteSet> {
        None
    }

    /// Get the transformation name.
    fn name(&self) -> &'static str;
}

/// For [`Transformation::transform_into`] of a decoder that writes bytes:
/// the bytes `decode` appends to a buffer, as text
/// ([`crate::bytes::text_from_vec`]), appended to `out`, and whether
/// `decode` said it changed the value. An empty `out`'s room is the buffer,
/// and holds the text after: valid UTF-8 (nearly every value) is not copied.
fn bytes_into(out: &mut String, decode: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
    if !out.is_empty() {
        let mut bytes = Vec::new();
        let changed = decode(&mut bytes);
        out.push_str(&crate::bytes::text_from_vec(bytes));
        return changed;
    }
    let mut bytes = std::mem::take(out).into_bytes();
    let changed = decode(&mut bytes);
    *out = crate::bytes::text_from_vec(bytes);
    changed
}

/// Trigger sets for [`Transformation::reacts_to`]. Wide on purpose: a byte
/// that never changes anything costs only a missed shortcut.
pub(crate) mod triggers {
    use crate::bytes::{byte_set, ByteSet};

    const fn upper(b: u8) -> bool {
        b.is_ascii_uppercase()
    }
    const fn lower(b: u8) -> bool {
        b.is_ascii_lowercase()
    }
    const fn space_or_wide(b: u8) -> bool {
        b <= b' ' || b >= 0x7f
    }
    const fn nul(b: u8) -> bool {
        b == 0
    }
    const fn percent_plus(b: u8) -> bool {
        b == b'%' || b == b'+'
    }
    const fn ampersand(b: u8) -> bool {
        b == b'&'
    }
    const fn backslash(b: u8) -> bool {
        b == b'\\'
    }
    const fn cmd_line(b: u8) -> bool {
        space_or_wide(b)
            || b.is_ascii_uppercase()
            || matches!(b, b'\\' | b'"' | b'\'' | b'^' | b',' | b';' | b'/' | b'(')
    }
    const fn comments(b: u8) -> bool {
        matches!(b, b'/' | b'*' | b'-' | b'#' | b'<' | b'>')
    }
    const fn wide_or_nul(b: u8) -> bool {
        b >= 0x80 || b == 0
    }
    const fn path(b: u8) -> bool {
        matches!(b, b'/' | b'\\' | b'.' | b':')
    }
    const fn zero(b: u8) -> bool {
        b == b'0'
    }
    pub(crate) const UPPER: ByteSet = byte_set!(upper);
    pub(crate) const LOWER: ByteSet = byte_set!(lower);
    pub(crate) const SPACE: ByteSet = byte_set!(space_or_wide);
    pub(crate) const NUL: ByteSet = byte_set!(nul);
    pub(crate) const PERCENT_PLUS: ByteSet = byte_set!(percent_plus);
    pub(crate) const AMPERSAND: ByteSet = byte_set!(ampersand);
    pub(crate) const BACKSLASH: ByteSet = byte_set!(backslash);
    pub(crate) const CMD_LINE: ByteSet = byte_set!(cmd_line);
    pub(crate) const COMMENTS: ByteSet = byte_set!(comments);
    pub(crate) const WIDE_OR_NUL: ByteSet = byte_set!(wide_or_nul);
    pub(crate) const PATH: ByteSet = byte_set!(path);
    pub(crate) const ZERO: ByteSet = byte_set!(zero);
}

/// Create a transformation from a name.
pub fn create_transformation(name: &str) -> Result<Arc<dyn Transformation>> {
    create_transformation_with_unicode_map(name, None)
}

/// Create a transformation from a name, `t:urlDecodeUni` consulting
/// `unicode_map` when there is one (`SecUnicodeMapFile`).
pub(crate) fn create_transformation_with_unicode_map(
    name: &str,
    unicode_map: Option<&Arc<UnicodeMap>>,
) -> Result<Arc<dyn Transformation>> {
    if let Some(map) = unicode_map.filter(|_| name.eq_ignore_ascii_case("urlDecodeUni")) {
        return Ok(Arc::new(MappedUrlDecodeUni(Arc::clone(map))));
    }
    match name.to_lowercase().as_str() {
        // Decoding
        "urldecode" => Ok(Arc::new(UrlDecode)),
        "urldecodeuni" => Ok(Arc::new(UrlDecodeUni)),
        "base64decode" => Ok(Arc::new(Base64Decode)),
        "base64decodeext" => Ok(Arc::new(Base64DecodeExt)),
        "hexdecode" => Ok(Arc::new(HexDecode)),
        "htmlentitydecode" => Ok(Arc::new(HtmlEntityDecode)),
        "jsdecode" => Ok(Arc::new(JsDecode)),
        "cssdecode" => Ok(Arc::new(CssDecode)),

        // Encoding
        "base64encode" => Ok(Arc::new(Base64Encode)),
        "hexencode" => Ok(Arc::new(HexEncode)),
        "urlencode" => Ok(Arc::new(UrlEncode)),

        // Normalization
        "lowercase" => Ok(Arc::new(Lowercase)),
        "uppercase" => Ok(Arc::new(Uppercase)),
        "compresswhitespace" => Ok(Arc::new(CompressWhitespace)),
        "removewhitespace" => Ok(Arc::new(RemoveWhitespace)),
        "removenulls" => Ok(Arc::new(RemoveNulls)),
        "replacenulls" => Ok(Arc::new(ReplaceNulls)),
        "trim" => Ok(Arc::new(Trim)),
        "trimleft" => Ok(Arc::new(TrimLeft)),
        "trimright" => Ok(Arc::new(TrimRight)),
        // CRS uses the British spelling (normalise*); accept both.
        "normalizepath" | "normalisepath" => Ok(Arc::new(NormalizePath)),
        "normalizepathwin" | "normalisepathwin" => Ok(Arc::new(NormalizePathWin)),
        "removecomments" => Ok(Arc::new(RemoveComments)),
        "replacecomments" => Ok(Arc::new(ReplaceComments)),
        "cmdline" => Ok(Arc::new(CmdLine)),
        "removecommentschar" => Ok(Arc::new(RemoveCommentsChar)),

        // Hashing
        "md5" => Ok(Arc::new(Md5)),
        "sha1" => Ok(Arc::new(Sha1)),

        // Special
        "length" => Ok(Arc::new(Length)),
        "none" => Ok(Arc::new(None_)),

        // Additional CRS transformations
        "sqlhexdecode" => Ok(Arc::new(SqlHexDecode)),
        "utf8tounicode" => Ok(Arc::new(Utf8ToUnicode)),
        "escapeseqdecode" => Ok(Arc::new(EscapeSeqDecode)),
        "parityeven7bit" => Ok(Arc::new(Parity7bit::Even)),
        "parityodd7bit" => Ok(Arc::new(Parity7bit::Odd)),
        "parityzero7bit" => Ok(Arc::new(Parity7bit::Zero)),
        "sha256" => Ok(Arc::new(Sha256)),

        _ => Err(Error::UnknownTransformation {
            name: name.to_string(),
        }),
    }
}

/// None transformation (clears the transformation chain).
pub struct None_;

impl Transformation for None_ {
    fn max_len(&self, input_len: usize) -> Option<usize> {
        Some(input_len)
    }

    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        Cow::Borrowed(input)
    }

    fn leaves_unchanged(&self, _input: &str) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "none"
    }
}

/// Length transformation (returns the length of the input).
pub struct Length;

impl Transformation for Length {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // The length in the request's bytes: a byte that was not UTF-8 counts
        // as one (crate::bytes)
        Cow::Owned(crate::bytes::request_bytes(input).len().to_string())
    }

    fn name(&self) -> &'static str {
        "length"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`TransformationPipeline::apply_profiled_into`] gives what `apply`
    /// gives, through buffers kept from value to value.
    #[test]
    fn profiled_pipelines_transform_as_plain_ones() {
        let names = [
            "lowercase",
            "urlDecode",
            "urlDecodeUni",
            "htmlEntityDecode",
            "jsDecode",
            "cssDecode",
            "removeWhitespace",
            "compressWhitespace",
            "removeNulls",
            "replaceComments",
            "removeComments",
            "cmdLine",
            "utf8toUnicode",
            "base64Decode",
            "normalizePath",
            "trim",
            "sqlHexDecode",
            "escapeSeqDecode",
        ];
        let mut seed = 0xdead_beef_1357_9bdf_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pieces: &[&[u8]] = &[
            b"a",
            b"B",
            b"7",
            b" ",
            b"\t",
            b"\0",
            b"%41",
            b"+",
            b"&lt;",
            b"\\x41",
            b"/*",
            b"*/",
            b"--",
            b"#",
            b"/",
            b".",
            b"QUJD",
            b"0x41",
            b"'",
            b"^",
            b",",
            "é".as_bytes(),
            b"\xff",
            b"%u0041",
            b"%ff",
            b"&#65;",
            b"\\",
            b"\xef\x9e\x80",
        ];
        let (mut out, mut scratch) = (String::new(), String::new());
        for _ in 0..3_000 {
            let chain: Vec<String> = (0..1 + next() % 5)
                .map(|_| names[(next() % names.len() as u64) as usize].to_string())
                .collect();
            let pipeline = pipeline::TransformationPipeline::from_names(&chain).unwrap();
            let mut bytes = Vec::new();
            let alphabet = 1 + (next() % pieces.len() as u64) as usize;
            for _ in 0..(next() % 30) {
                bytes.extend_from_slice(pieces[(next() % alphabet as u64) as usize]);
            }
            let value = crate::bytes::text(&bytes);
            let profile = crate::bytes::Profile::of(&value);
            let profiled = if pipeline.apply_profiled_into(&value, &profile, &mut out, &mut scratch)
            {
                out.clone()
            } else {
                value.clone()
            };
            assert_eq!(profiled, pipeline.apply(&value), "{chain:?} on {value:?}");
        }
    }

    /// `transform_into` writes what `transform` makes, into an empty buffer
    /// (its room reused) or after what a buffer holds, and says whether it
    /// made a text.
    #[test]
    fn transform_into_writes_what_transform_makes() {
        let values = [
            String::new(),
            "abc".to_string(),
            "A%41+b%zz%".to_string(),
            "%u0041%uff21%u12%ff%c3%a9".to_string(),
            "&lt;&#65;&#x42&amp&bogus;&".to_string(),
            "\\x41\\u0041\\101\\n\\41 x\\".to_string(),
            "MiXeD é".to_string(),
            crate::bytes::text(b"%ff\xff\xef\x9e\x80&#255;\\xff"),
        ];
        for name in [
            "lowercase",
            "urlDecode",
            "urlDecodeUni",
            "htmlEntityDecode",
            "jsDecode",
            "cssDecode",
        ] {
            let t = create_transformation_with_unicode_map(name, None).unwrap();
            for value in &values {
                let made = t.transform(value);
                let mut out = String::with_capacity(64);
                let wrote = t.transform_into(value, &mut out);
                assert_eq!(wrote, matches!(made, Cow::Owned(_)), "{name} on {value:?}");
                if wrote {
                    assert_eq!(out, made, "{name} on {value:?}");
                }
                let mut after = "held".to_string();
                if t.transform_into(value, &mut after) {
                    assert_eq!(after, format!("held{made}"), "{name} on {value:?}");
                }
            }
        }
    }

    /// `reacts_to` is a promise the value cache skips transformations on
    /// (`ValueCache::derive`, `TransformationPipeline::apply_profiled_into`): a
    /// value with none of the bytes is returned as it is.
    #[test]
    fn a_value_without_a_trigger_byte_is_left_as_it_is() {
        let names = [
            "lowercase",
            "uppercase",
            "compressWhitespace",
            "removeWhitespace",
            "removeNulls",
            "replaceNulls",
            "trim",
            "trimLeft",
            "trimRight",
            "normalizePath",
            "normalizePathWin",
            "removeComments",
            "replaceComments",
            "removeCommentsChar",
            "sqlHexDecode",
            "utf8toUnicode",
            "cmdLine",
            "escapeSeqDecode",
            "urlDecode",
            "urlDecodeUni",
            "htmlEntityDecode",
            "jsDecode",
            "cssDecode",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Pieces of text, multi-byte characters and raw bytes among them.
        let pieces: Vec<Vec<u8>> = (0u8..=255)
            .map(|b| vec![b])
            .chain(
                ["é", "😀", "Ａ", "\u{a0}", "\u{2003}", "\u{3000}"].map(|c| c.as_bytes().to_vec()),
            )
            .chain([
                b"/*".to_vec(),
                b"--".to_vec(),
                b"0x41".to_vec(),
                b"%41".to_vec(),
                b"&lt;".to_vec(),
                b"\\x41".to_vec(),
            ])
            .collect();
        for name in names {
            let t = create_transformation(name).unwrap();
            let set = t
                .reacts_to()
                .unwrap_or_else(|| panic!("{name} makes no promise"));
            let allowed: Vec<&Vec<u8>> = pieces
                .iter()
                .filter(|p| {
                    p.iter()
                        .all(|&b| set[usize::from(b >> 6)] & (1 << (b & 63)) == 0)
                })
                .collect();
            assert!(!allowed.is_empty(), "{name}");
            for _ in 0..5_000 {
                let mut bytes = Vec::new();
                for _ in 0..(next() % 40) {
                    bytes.extend_from_slice(allowed[(next() % allowed.len() as u64) as usize]);
                }
                let input = crate::bytes::text(&bytes);
                // The promise is about the bytes an operator reads.
                let profile = crate::bytes::Profile::of(&input);
                assert!(
                    !profile.holds_any(set),
                    "{name}: generator leaked a trigger"
                );
                let out = t.transform(&input);
                assert_eq!(&*out, &*input, "{name} changed {input:?}");
            }
        }
    }

    /// `max_len` is a promise a multiMatch rule stops on (`match_stages`):
    /// for every transformation that makes it, no output is longer, in the
    /// bytes an operator reads, than the bound, nor the bound than the input.
    #[test]
    fn no_transformation_outgrows_its_max_len() {
        let pieces: &[&[u8]] = &[
            b"a",
            b"Z",
            b"0",
            b"9",
            b" ",
            b"\t",
            b"\n",
            b"\r",
            b"\0",
            b"%",
            b"%2",
            b"%41",
            b"%u0041",
            b"%uFF21",
            b"%u00e9",
            b"%zz",
            b"+",
            b"\\",
            b"\\u0041",
            b"\\x41",
            b"\\101",
            b"\\n",
            b"\\uD83D\\uDE00",
            b"&",
            b"&lt;",
            b"&#65;",
            b"&#x41;",
            b"&#x10FFFF;",
            b"&#128;",
            b"&nbsp;",
            b"&amp",
            b"/*",
            b"*/",
            b"--",
            b"#",
            b"<!--",
            b"-->",
            b"=",
            b"==",
            // Multi-byte UTF-8 letters whose Unicode case-folding expands in
            // UTF-8 byte length (e.g. `İ` U+0130, `Ⱥ` U+023A, `Ⱦ` U+023E, `ŉ` U+0149).
            "\u{0130}".as_bytes(),
            "\u{023A}".as_bytes(),
            "\u{023E}".as_bytes(),
            "\u{0149}".as_bytes(),
            b"QUJD",
            b"YQ==",
            b"0x41",
            b"0X4a",
            b";",
            b",",
            b"'",
            b"\"",
            b"^",
            b"(",
            b"/",
            b"./",
            b"../",
            b"\\..\\",
            "é".as_bytes(),
            "😀".as_bytes(),
            "Ａ".as_bytes(),
            b"\xff",
            b"\xc3",
            b"\x80",
            b"\x9f",
        ];
        let names = [
            "none",
            "lowercase",
            "uppercase",
            "compressWhitespace",
            "removeWhitespace",
            "removeNulls",
            "replaceNulls",
            "trim",
            "trimLeft",
            "trimRight",
            "normalizePath",
            "normalizePathWin",
            "removeComments",
            "replaceComments",
            "removeCommentsChar",
            "sqlHexDecode",
            "cmdLine",
            "escapeSeqDecode",
            "urlDecode",
            "urlDecodeUni",
            "hexDecode",
            "htmlEntityDecode",
            "jsDecode",
            "cssDecode",
            "base64Decode",
            "base64DecodeExt",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut inputs = Vec::new();
        for _ in 0..20_000 {
            let mut bytes = Vec::new();
            for _ in 0..(next() % 24) {
                bytes.extend_from_slice(pieces[(next() % pieces.len() as u64) as usize]);
            }
            inputs.push(crate::bytes::text(&bytes));
        }
        for name in names {
            let t = create_transformation(name).unwrap();
            for input in &inputs {
                let len = crate::bytes::request_bytes(input).len();
                let bound = t
                    .max_len(len)
                    .unwrap_or_else(|| panic!("{name} makes no promise"));
                assert!(bound <= len, "{name}: bound {bound} over input {len}");
                let out = t.transform(input);
                let out_len = crate::bytes::request_bytes(&out).len();
                assert!(
                    out_len <= bound,
                    "{name}: {input:?} -> {out:?}: {out_len} > {bound}"
                );
            }
        }
        // A transformation that can lengthen a value makes no promise.
        for name in [
            "utf8toUnicode",
            "hexEncode",
            "base64Encode",
            "urlEncode",
            "md5",
            "length",
        ] {
            assert_eq!(
                create_transformation(name).unwrap().max_len(3),
                None,
                "{name}"
            );
        }
    }
}
