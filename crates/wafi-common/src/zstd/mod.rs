//! A zstd decoder (RFC 8878) in safe Rust. The gateway does not use it:
//! libzstd, which is faster, decodes `Content-Encoding: zstd` request
//! bodies (crates/wafi-core/src/coding.rs; docs/development/decisions.md, 2026-12-29).
//! It stays, with its differential tests and fuzz target, for the day it is
//! faster in every measured case.
//!
//! It decodes frames one block at a time (at most 128 KiB each) behind a
//! [`std::io::Read`], keeping only the window of history matches may refer
//! to. Every size a frame declares is checked against [`Limits`] before
//! anything is allocated, and the history grows only as output is produced:
//! a 20-byte frame announcing an 8 MiB window costs nothing until it
//! delivers 8 MiB. Decoding is linear in input and output.
//!
//! What is accepted follows libzstd 1.5.7 (the `zstd` crate),
//! checked by differential tests (tools/compare), with six deliberate
//! differences, each refusing what libzstd lets through:
//! - a compressed block of no bytes is refused (RFC 8878 gives one at least
//!   two; libzstd 1.5.7 skips it when streaming and refuses it in one pass);
//! - an RLE block in a frame of no content is refused: its one byte is over
//!   the block maximum of 0 (libzstd checks that only when streaming);
//! - legacy (pre-1.0, v0.1–0.7) frames are refused: HTTP's `zstd` is RFC 8878;
//! - a match may reach back no further than the window (libzstd allows up
//!   to its whole history buffer, which can be a block or two longer);
//! - a frame's content size is checked after every block, also when the
//!   frame ends in an empty block (libzstd skips the check there, and before
//!   the last block bounds output only by a buffer that may be larger);
//! - each of the four Huffman streams of a block's literals must end in its
//!   start marker and be used up exactly (libzstd's fast x86-64/Arm loop
//!   checks only their output length; its portable loop checks all three).
//!
//! The window cap applies to what a frame can need, the smaller of its
//! window and its content size. libzstd applies it to the window, except
//! that it skips it altogether when the caller's buffer holds a frame's
//! whole content (it then decodes the frame in one pass): so frames with a
//! large window and a small content size are accepted here whatever the
//! buffer, and frames whose content exceeds the cap are refused.
//!
//! Dictionaries are not supported (a frame naming one is refused, as by
//! libzstd without one loaded).
#![deny(unsafe_code)]

mod bits;
mod block;
mod fse;
mod huffman;
mod xxh64;

use std::io::{self, Read};

/// The largest block: 128 KiB, or the window if smaller.
pub const MAX_BLOCK: usize = 128 << 10;
const MAGIC: u32 = 0xFD2F_B528;
/// The smallest window a frame may use.
const MIN_WINDOW: u64 = 1 << 10;

/// Bounds on what a frame may make the decoder hold.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The largest window (history) a frame may require; larger frames are
    /// refused with [`Error::WindowTooLarge`].
    pub max_window: usize,
}

impl Default for Limits {
    /// 8 MiB: what HTTP clients use (RFC 8878 §3.1.1.1.2 recommends 8 MiB
    /// as the most a decoder should need).
    fn default() -> Self {
        Self {
            max_window: 8 << 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside a frame.
    Truncated,
    /// Not valid zstd: what is wrong.
    Corrupt(&'static str),
    /// Neither a zstd frame nor a skippable one (legacy frames included).
    UnknownFrame,
    /// The frame needs a larger window than [`Limits::max_window`].
    WindowTooLarge,
    /// The frame names a dictionary.
    Dictionary,
    /// The content checksum does not match.
    Checksum,
    /// The output exceeds the size asked for ([`decode_all`]).
    TooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("zstd: input ends inside a frame"),
            Self::Corrupt(what) => write!(f, "zstd: {what}"),
            Self::UnknownFrame => f.write_str("zstd: unknown frame"),
            Self::WindowTooLarge => f.write_str("zstd: window larger than allowed"),
            Self::Dictionary => f.write_str("zstd: frame needs a dictionary"),
            Self::Checksum => f.write_str("zstd: content checksum mismatch"),
            Self::TooLarge => f.write_str("zstd: output larger than allowed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        let kind = if e == Error::Truncated {
            io::ErrorKind::UnexpectedEof
        } else {
            io::ErrorKind::InvalidData
        };
        io::Error::new(kind, e)
    }
}

struct Frame {
    /// The window (at least 1 KiB): how far back matches may reach.
    window: u64,
    block_max: usize,
    content_size: Option<u64>,
    checksum: bool,
    hasher: xxh64::Xxh64,
    produced: u64,
    /// The last block is done; the checksum (if any) comes next.
    ended: bool,
}

/// Decodes concatenated zstd (and skippable) frames from `input`, as
/// `zstd::stream::read::Decoder` does. Output is produced a block at a time;
/// an error is returned once the output before it has been read, as the
/// reference decoder returns it. A truncated input ends with
/// [`io::ErrorKind::UnexpectedEof`], anything else invalid with
/// [`io::ErrorKind::InvalidData`] (the [`Error`] inside).
/// Maximum empty-step leaky-bucket credit (zero-output blocks, empty frames,
/// or skippable frames) allowed before refusing a stream as a CPU/table-churn bomb.
const MAX_EMPTY_STEPS: usize = 64;

pub struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    limits: Limits,
    frame: Option<Frame>,
    /// Reusable Huffman/FSE/literals/sequences buffers persisted across frames.
    state: block::FrameState,
    /// The current frame's output, its last `window` bytes at least.
    hist: Vec<u8>,
    /// Bytes at the end of `hist` not yet read.
    pending: usize,
    /// The error to return once `pending` is read.
    error: Option<Error>,
    /// A whole frame (or skippable frame) has been read: input without one
    /// is truncated, as for libzstd.
    whole: bool,
    /// Leaky-bucket count of zero-output blocks/frames (decays only
    /// proportionally to both consumed payload and produced output).
    empty_steps: usize,
    /// Total compressed payload bytes consumed by `kind == 2` blocks (bounds
    /// `table_work` strictly to input size so tiny RLE-literals blocks cannot
    /// mint table-churn budget from decompressed output).
    compressed_in: u64,
    /// Cumulative Huffman + FSE table rebuild work across all frames.
    table_work: u64,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8], limits: Limits) -> Self {
        Self {
            input,
            pos: 0,
            limits,
            frame: None,
            state: block::FrameState::new(),
            hist: Vec::new(),
            pending: 0,
            error: None,
            whole: false,
            empty_steps: 0,
            compressed_in: 0,
            table_work: 0,
        }
    }

    /// The input not yet consumed (empty once everything was decoded).
    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    fn rest(&self) -> &'a [u8] {
        &self.input[self.pos..]
    }

    fn start_frame(&mut self) -> Result<(), Error> {
        let rest = self.rest();
        let &fhd = rest.get(4).ok_or(Error::Truncated)?;
        let single = fhd & 0x20 != 0;
        let fcs_bytes = match fhd >> 6 {
            0 => usize::from(single),
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let did_bytes = [0, 1, 2, 4][(fhd & 3) as usize];
        let header = 5 + usize::from(!single) + did_bytes + fcs_bytes;
        let h = rest.get(..header).ok_or(Error::Truncated)?;
        if fhd & 0x08 != 0 {
            return Err(Error::Corrupt("reserved frame header bit set"));
        }
        let mut at = 5;
        let mut window = 0u64;
        if !single {
            let wd = h[at];
            at += 1;
            let log = 10 + (wd >> 3) as u32;
            // libzstd's ZSTD_WINDOWLOG_MAX on 64-bit targets.
            if log > 31 {
                return Err(Error::WindowTooLarge);
            }
            window = 1u64 << log;
            window += (window >> 3) * (wd & 7) as u64;
        }
        let le = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64);
        let dict = le(&h[at..at + did_bytes]);
        at += did_bytes;
        let content_size = match fcs_bytes {
            0 => None,
            2 => Some(le(&h[at..at + 2]) + 256),
            n => Some(le(&h[at..at + n])),
        };
        if single {
            window = content_size.expect("single-segment frames carry a size");
        }
        let block_max = window.min(MAX_BLOCK as u64) as usize;
        let window = window.max(MIN_WINDOW);
        // A frame never produces more than its content size (checked block
        // by block), so that bounds the history it can need too.
        if window.min(content_size.unwrap_or(u64::MAX)) > self.limits.max_window as u64 {
            return Err(Error::WindowTooLarge);
        }
        if dict != 0 {
            return Err(Error::Dictionary);
        }
        self.pos += header;
        self.hist.clear();
        self.state.reset_for_frame();
        self.frame = Some(Frame {
            window,
            block_max,
            content_size,
            checksum: fhd & 0x04 != 0,
            hasher: xxh64::Xxh64::new(),
            produced: 0,
            ended: false,
        });
        Ok(())
    }

    /// Decodes until some output is pending or the input is done (false).
    fn step(&mut self) -> Result<bool, Error> {
        loop {
            let Some(frame) = self.frame.as_mut() else {
                let rest = self.rest();
                if rest.is_empty() {
                    return if self.whole {
                        Ok(false)
                    } else {
                        Err(Error::Truncated)
                    };
                }
                let Some(m) = rest.get(..4) else {
                    return Err(partial_magic(rest));
                };
                let magic = u32::from_le_bytes(m.try_into().expect("4 bytes"));
                if magic == MAGIC {
                    self.start_frame()?;
                } else if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
                    let s = rest.get(4..8).ok_or(Error::Truncated)?;
                    let size = u32::from_le_bytes(s.try_into().expect("4 bytes")) as usize;
                    if rest.len() - 8 < size {
                        return Err(Error::Truncated);
                    }
                    self.pos += 8 + size;
                    self.whole = true;
                    self.empty_steps += 1;
                    if self.empty_steps > MAX_EMPTY_STEPS {
                        return Err(Error::Corrupt("too many empty blocks"));
                    }
                } else {
                    return Err(Error::UnknownFrame);
                }
                continue;
            };
            let rest = &self.input[self.pos..];
            if frame.ended {
                if frame.checksum {
                    let c = rest.get(..4).ok_or(Error::Truncated)?;
                    let want = u32::from_le_bytes(c.try_into().expect("4 bytes"));
                    if frame.hasher.digest() as u32 != want {
                        return Err(Error::Checksum);
                    }
                    self.pos += 4;
                }
                self.frame = None;
                self.whole = true;
                continue;
            }
            let h = rest.get(..3).ok_or(Error::Truncated)?;
            let header = u32::from_le_bytes([h[0], h[1], h[2], 0]);
            let last = header & 1 != 0;
            let kind = (header >> 1) & 3;
            let size = (header >> 3) as usize;
            let body = &rest[3..];
            let before = self.hist.len();
            let mut truncated = false;
            let payload_in = match kind {
                0 => {
                    if size > frame.block_max {
                        return Err(Error::Corrupt("block larger than the block maximum"));
                    }
                    // A raw block is delivered as far as it arrived (as
                    // libzstd streams one).
                    let take = size.min(body.len());
                    self.hist.extend_from_slice(&body[..take]);
                    truncated = take < size;
                    self.pos += 3 + take;
                    take
                }
                1 => {
                    if frame.block_max < 1 {
                        return Err(Error::Corrupt("RLE block in an empty frame"));
                    }
                    let &b = body.first().ok_or(Error::Truncated)?;
                    if size > frame.block_max {
                        return Err(Error::Corrupt("block larger than the block maximum"));
                    }
                    self.hist.resize(before + size, b);
                    self.pos += 4;
                    1
                }
                2 => {
                    if size > frame.block_max {
                        return Err(Error::Corrupt("block larger than the block maximum"));
                    }
                    let src = body.get(..size).ok_or(Error::Truncated)?;
                    // Only a raw block may be empty.
                    if size == 0 {
                        return Err(Error::Corrupt("compressed block under 2 bytes"));
                    }
                    let reach = block::Reach {
                        produced: frame.produced,
                        window: frame.window,
                    };
                    block::decode(src, &mut self.state, &mut self.hist, reach, frame.block_max)?;
                    self.pos += 3 + size;
                    size
                }
                _ => return Err(Error::Corrupt("reserved block type")),
            };
            let new = &self.hist[before..];
            let produced = frame.produced + new.len() as u64;
            // A block taking the frame past its content size, or a last one
            // ending short of it, is refused undelivered (libzstd's buffer
            // for such a frame is its content size).
            if let Some(cs) = frame.content_size
                && (produced > cs || (last && !truncated && produced != cs))
            {
                self.hist.truncate(before);
                return Err(Error::Corrupt("frame content size mismatch"));
            }
            frame.hasher.update(new);
            frame.produced = produced;
            let added = new.len();
            let block_table_work = self.state.take_table_work();
            self.pending += added;
            if kind == 2 {
                self.compressed_in = self.compressed_in.saturating_add(payload_in as u64);
            }
            self.table_work = self.table_work.saturating_add(block_table_work);
            if added == 0 {
                self.empty_steps += 1;
                if self.empty_steps > MAX_EMPTY_STEPS {
                    return Err(Error::Corrupt("too many empty blocks"));
                }
            } else if kind != 1 {
                // Leaky bucket: require substantive consumed input AND output
                // (>= 16 B each) to pay down empty steps so 1-byte raw blocks,
                // 4-byte RLE blocks, and 8-byte RLE-literals blocks cannot reset churn.
                self.empty_steps = self.empty_steps.saturating_sub(payload_in.min(added) / 16);
            }
            let table_budget = self.compressed_in.saturating_mul(32).saturating_add(65_536);
            if self.table_work > table_budget {
                return Err(Error::Corrupt("excessive table churn"));
            }
            if truncated {
                self.error = Some(Error::Truncated);
            } else if last {
                frame.ended = true;
            }
            // Keep the window (and what is still to be read); drop the rest
            // now and then rather than every block.
            let keep = (frame.window as usize).max(self.pending);
            if self.hist.len() > keep + 2 * MAX_BLOCK {
                self.hist.drain(..self.hist.len() - keep);
            }
            if self.pending > 0 || truncated {
                return Ok(true);
            }
        }
    }
}

/// The error for input ending inside a magic number: truncated if it could
/// still begin a zstd or skippable frame, unknown otherwise (as libzstd).
fn partial_magic(rest: &[u8]) -> Error {
    let zstd = MAGIC.to_le_bytes();
    let skip = 0x184D_2A50u32.to_le_bytes();
    let n = rest.len();
    let skippable = n > 0 && rest[0] & 0xF0 == skip[0] && rest[1..] == skip[1..n];
    if rest == &zstd[..n] || skippable {
        Error::Truncated
    } else {
        Error::UnknownFrame
    }
}

impl Read for Decoder<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pending > 0 {
                let from = self.hist.len() - self.pending;
                let n = self.pending.min(buf.len());
                buf[..n].copy_from_slice(&self.hist[from..from + n]);
                self.pending -= n;
                return Ok(n);
            }
            if let Some(e) = &self.error {
                return Err(e.clone().into());
            }
            match self.step() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(e) => self.error = Some(e),
            }
        }
    }
}

/// Decodes all of `input` (concatenated frames) into one buffer of at most
/// `max_output` bytes.
pub fn decode_all(input: &[u8], limits: Limits, max_output: usize) -> Result<Vec<u8>, Error> {
    let mut d = Decoder::new(input, limits);
    let mut out = Vec::new();
    loop {
        if d.pending > 0 {
            let from = d.hist.len() - d.pending;
            if out.len() + d.pending > max_output {
                return Err(Error::TooLarge);
            }
            out.extend_from_slice(&d.hist[from..]);
            d.pending = 0;
        }
        if let Some(e) = d.error.take() {
            return Err(e);
        }
        if !d.step()? {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests;
