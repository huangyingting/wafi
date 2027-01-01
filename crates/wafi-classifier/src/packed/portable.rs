use super::{KC, MR_PORTABLE, NR};

/// An f16 weight as f32, without branches (so loops over it vectorise):
/// the magnitude bits moved into an f32 and scaled by 2^112 re-bias the
/// exponent, subnormals included. Weights are finite.
#[inline(always)]
fn widen(h: u16) -> f32 {
    let h = u32::from(h);
    let value = f32::from_bits((h & 0x7fff) << 13) * f32::from_bits(0x7780_0000);
    f32::from_bits(value.to_bits() | ((h & 0x8000) << 16))
}

/// `a` is the packed activations (tiles of MR_PORTABLE rows); `b` a
/// panel of f32 or (`half`) f16 weights. With `wide` (KC·NR f32), f16
/// weights are widened there a block at a time, for all row tiles.
///
/// # Safety
/// As `panel_product` documents, for a whole panel.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn panel(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: &[u8],
    k: usize,
    half: bool,
    wide: Option<*mut f32>,
) {
    for kb in (0..k).step_by(KC) {
        let kc = KC.min(k - kb);
        let block = &b[kb * NR * if half { 2 } else { 4 }..];
        let widened;
        let weights = match (half, wide) {
            (false, _) => {
                // SAFETY: panels start on cache lines (f32 alignment)
                // and hold f32 values as bytes.
                let (head, f32s, _) = unsafe { block[..kc * NR * 4].align_to::<f32>() };
                assert!(head.is_empty());
                Weights::F32(f32s)
            }
            (true, None) => Weights::F16(block[..kc * NR * 2].as_chunks::<2>().0),
            (true, Some(wide)) => {
                // SAFETY: the buffer holds KC·NR f32, only this call's.
                widened = unsafe { std::slice::from_raw_parts_mut(wide, kc * NR) };
                for (w, h) in widened.iter_mut().zip(block.as_chunks::<2>().0) {
                    *w = widen(u16::from_le_bytes(*h));
                }
                Weights::Wide(widened)
            }
        };
        for r0 in (0..m).step_by(MR_PORTABLE) {
            // SAFETY: tile r0 / MR_PORTABLE of a starts at r0·k (tiles
            // of MR_PORTABLE rows of k), step kb·MR_PORTABLE.
            let a = unsafe {
                std::slice::from_raw_parts(a.add(r0 * k + kb * MR_PORTABLE), kc * MR_PORTABLE)
            };
            let rows = (m - r0).min(MR_PORTABLE);
            for c0 in (0..NR).step_by(8) {
                let d = dst.wrapping_add(r0 * dst_rs + c0);
                // SAFETY: rows r0..r0+rows of dst, columns c0..c0+8.
                unsafe {
                    match weights {
                        Weights::F32(w) | Weights::Wide(w) => {
                            tile(d, dst_rs, a, |at| w[at], c0, rows)
                        }
                        Weights::F16(w) => tile(
                            d,
                            dst_rs,
                            a,
                            |at| widen(u16::from_le_bytes(w[at])),
                            c0,
                            rows,
                        ),
                    }
                }
            }
        }
    }
}

/// A block of a panel's weights, as stored or widened.
enum Weights<'a> {
    F32(&'a [f32]),
    F16(&'a [[u8; 2]]),
    Wide(&'a [f32]),
}

/// MR_PORTABLE rows (`rows` real) of 8 columns from `c0`; `w(i)` is the
/// block's weight i (step i / NR, column i % NR).
///
/// # Safety
/// `dst` valid for `rows` rows (stride `dst_rs`) of 8 columns.
#[inline(always)]
unsafe fn tile(
    dst: *mut f32,
    dst_rs: usize,
    a: &[f32],
    w: impl Fn(usize) -> f32,
    c0: usize,
    rows: usize,
) {
    let mut acc = [[0.0f32; 8]; MR_PORTABLE];
    for (r, acc) in acc.iter_mut().enumerate().take(rows) {
        // SAFETY: as documented.
        *acc = unsafe { dst.add(r * dst_rs).cast::<[f32; 8]>().read_unaligned() };
    }
    let steps = a.len() / MR_PORTABLE;
    for (kk, x) in a
        .as_chunks::<MR_PORTABLE>()
        .0
        .iter()
        .enumerate()
        .take(steps)
    {
        let at = kk * NR + c0;
        let bv: [f32; 8] = std::array::from_fn(|j| w(at + j));
        for (acc, x) in acc.iter_mut().zip(x) {
            for (o, b) in acc.iter_mut().zip(bv) {
                *o += x * b;
            }
        }
    }
    for (r, acc) in acc.iter().enumerate().take(rows) {
        // SAFETY: as documented.
        unsafe { dst.add(r * dst_rs).cast::<[f32; 8]>().write_unaligned(*acc) };
    }
}
