//! A queue of buffers read as one (what `Collected` gathers).

use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Buffers in order, read as one `Buf`. Never holds an empty buffer.
#[derive(Debug)]
pub(crate) struct BufList<T> {
    bufs: VecDeque<T>,
}

impl<T> Default for BufList<T> {
    fn default() -> Self {
        BufList {
            bufs: VecDeque::new(),
        }
    }
}

impl<T: Buf> BufList<T> {
    /// Appends `buf` (which must hold data).
    pub(crate) fn push(&mut self, buf: T) {
        debug_assert!(buf.has_remaining());
        self.bufs.push_back(buf);
    }

    /// Takes the first buffer.
    pub(crate) fn pop(&mut self) -> Option<T> {
        self.bufs.pop_front()
    }
}

impl<T: Buf> Buf for BufList<T> {
    fn remaining(&self) -> usize {
        self.bufs.iter().map(Buf::remaining).sum()
    }

    fn has_remaining(&self) -> bool {
        self.bufs.iter().any(Buf::has_remaining)
    }

    fn chunk(&self) -> &[u8] {
        match self.bufs.front() {
            Some(front) => front.chunk(),
            None => &[],
        }
    }

    fn advance(&mut self, mut cnt: usize) {
        while cnt > 0 {
            let front = &mut self.bufs[0];
            let left = front.remaining();
            if left > cnt {
                front.advance(cnt);
                return;
            }
            front.advance(left);
            cnt -= left;
            self.bufs.pop_front();
        }
    }

    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        let mut filled = 0;
        for buf in &self.bufs {
            if filled == dst.len() {
                break;
            }
            filled += buf.chunks_vectored(&mut dst[filled..]);
        }
        filled
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        // The common case, one buffer holding it all, without a copy where
        // the buffer allows (Bytes).
        if let Some(front) = self.bufs.front_mut() {
            let left = front.remaining();
            if left >= len {
                let bytes = front.copy_to_bytes(len);
                if left == len {
                    self.bufs.pop_front();
                }
                return bytes;
            }
        }
        let total = self.remaining();
        assert!(len <= total, "`len` greater than remaining");
        let mut out = BytesMut::with_capacity(len);
        if len == total {
            out.put(self);
        } else {
            out.put(self.take(len));
        }
        out.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::BufList;
    use bytes::{Buf, Bytes};
    use std::io::IoSlice;

    fn list(parts: &[&'static [u8]]) -> BufList<Bytes> {
        let mut l = BufList::default();
        for p in parts {
            l.push(Bytes::from_static(p));
        }
        l
    }

    #[test]
    fn reads_across_buffers() {
        let mut l = list(&[b"hel", b"lo", b" world"]);
        assert_eq!(l.remaining(), 11);
        assert_eq!(l.chunk(), b"hel");
        l.advance(4);
        assert_eq!(l.chunk(), b"o");
        assert_eq!(l.copy_to_bytes(3), Bytes::from_static(b"o w"));
        assert_eq!(l.copy_to_bytes(4), Bytes::from_static(b"orld"));
        assert!(!l.has_remaining());
        assert_eq!(l.chunk(), b"");
    }

    #[test]
    fn copies_one_buffer_whole() {
        let mut l = list(&[b"abc", b"def"]);
        assert_eq!(l.copy_to_bytes(3), Bytes::from_static(b"abc"));
        assert_eq!(l.pop(), Some(Bytes::from_static(b"def")));
        assert_eq!(l.pop(), None);
    }

    #[test]
    fn vectored() {
        let l = list(&[b"a", b"bc", b"def"]);
        let mut slices = [IoSlice::new(&[]); 2];
        assert_eq!(l.chunks_vectored(&mut slices), 2);
        assert_eq!(&*slices[1], b"bc");
        assert_eq!(l.chunks_vectored(&mut []), 0);
    }

    #[test]
    #[should_panic(expected = "`len` greater than remaining")]
    fn too_much() {
        list(&[b"ab", b"c"]).copy_to_bytes(4);
    }
}
