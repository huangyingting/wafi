use std::arch::asm;
use std::arch::x86_64::*;

use super::{NR, Scales};

/// Tile palette 1, every tile 16 rows of 64 bytes: tmm0–3 results,
/// tmm4–5 activations, tmm6–7 weights.
#[repr(C, align(64))]
struct Config([u8; 64]);

const CONFIG: Config = {
    let mut c = [0u8; 64];
    c[0] = 1;
    let mut t = 0;
    while t < 8 {
        c[16 + 2 * t] = 64;
        c[48 + t] = 16;
        t += 1;
    }
    Config(c)
};

/// The products of a step for one or two row tiles (`a`, `a` + 16 rows)
/// with the panel's two column tiles (`b`, `b` + 64 bytes), rows of the
/// panel 128 bytes apart: bf16 pairs or (INT8) unsigned × signed bytes.
macro_rules! step {
    ($op:literal, $two:expr, $a:expr, $a_rs:expr, $b:expr) => {
        if $two {
            asm!(
                "tileloadd tmm4, [{a} + {a_rs}*1]",
                "tileloadd tmm5, [{a1} + {a_rs}*1]",
                "tileloadd tmm6, [{b} + {b_rs}*1]",
                "tileloadd tmm7, [{b} + {b_rs}*1 + 64]",
                concat!($op, " tmm0, tmm4, tmm6"),
                concat!($op, " tmm1, tmm4, tmm7"),
                concat!($op, " tmm2, tmm5, tmm6"),
                concat!($op, " tmm3, tmm5, tmm7"),
                a = in(reg) $a,
                a1 = in(reg) $a.cast::<u8>().add(16 * $a_rs),
                a_rs = in(reg) $a_rs,
                b = in(reg) $b,
                b_rs = in(reg) NR * 4,
                options(nostack, readonly),
            )
        } else {
            asm!(
                "tileloadd tmm4, [{a} + {a_rs}*1]",
                "tileloadd tmm6, [{b} + {b_rs}*1]",
                "tileloadd tmm7, [{b} + {b_rs}*1 + 64]",
                concat!($op, " tmm0, tmm4, tmm6"),
                concat!($op, " tmm1, tmm4, tmm7"),
                a = in(reg) $a,
                a_rs = in(reg) $a_rs,
                b = in(reg) $b,
                b_rs = in(reg) NR * 4,
                options(nostack, readonly),
            )
        }
    };
}

/// One panel for all rows: bf16 (`dst += a·b`) or, with INT8, bytes
/// (`dst += sx·sw·(a·b) + min·sums`, `scales` holding each row's scale
/// and minimum and each column's scale and sum). `a` holds the rows
/// whole (`k_pad` inputs; rows up to a multiple of 16, past m zero).
///
/// # Safety
/// The CPU has AMX-BF16 (AMX-INT8 with INT8) and this process its tile
/// data (`cpu::dots`); `b` a panel of `k_pad` inputs; `dst` valid for m
/// rows (stride `dst_rs`) of NR columns; with INT8, `scales` given.
#[target_feature(enable = "avx512f")]
pub(super) unsafe fn panel<const INT8: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    m: usize,
    b: *const u8,
    k_pad: usize,
    scales: Scales,
) {
    let size = if INT8 { 1 } else { 2 };
    let a_rs = k_pad * size;
    let steps = a_rs / 64;
    // SAFETY: as documented: the tile loads read rows r0..r0+32 (or 16)
    // of a, all inside its padded rows, and 16 rows of 128 bytes of the
    // panel per step; results are written to dst's rows below m only.
    unsafe {
        asm!("ldtilecfg [{}]", in(reg) &CONFIG, options(nostack, readonly));
        for r0 in (0..m).step_by(32) {
            let two = r0 + 16 < m;
            zero();
            let a = a.add(r0 * a_rs);
            for s in 0..steps {
                let (a, b) = (a.add(s * 64), b.add(s * 16 * NR * 4));
                if INT8 {
                    step!("tdpbusd", two, a, a_rs, b);
                } else {
                    step!("tdpbf16ps", two, a, a_rs, b);
                }
            }
            results::<INT8>(dst, dst_rs, r0, m, scales);
        }
        // Back to the initial state, so the thread's tile data need not
        // be saved and restored (nor keep the core from deeper sleep).
        asm!("tilerelease", options(nostack, nomem));
    }
}

/// Zero the result tiles.
///
/// # Safety
/// Tiles configured.
#[inline(always)]
unsafe fn zero() {
    // SAFETY: as documented.
    unsafe {
        asm!(
            "tilezero tmm0",
            "tilezero tmm1",
            "tilezero tmm2",
            "tilezero tmm3",
            options(nostack, nomem)
        )
    };
}

/// Add the result tiles of rows `r0..r0 + 32` (those below m) to dst:
/// as they are, or (INT8) scaled as [`panel`] describes, the way the
/// VNNI kernel does, for the same results.
///
/// # Safety
/// Tiles configured; `dst` valid for m rows (stride `dst_rs`) of NR
/// columns; with INT8, `scales` given.
#[target_feature(enable = "avx512f")]
unsafe fn results<const INT8: bool>(
    dst: *mut f32,
    dst_rs: usize,
    r0: usize,
    m: usize,
    scales: Scales,
) {
    // The 4 tiles of 16 × 16, stored.
    let mut c = [[0.0f32; 256]; 4];
    // SAFETY: as documented; each tile stores 16 rows of 64 bytes into
    // its 1 KiB of c.
    unsafe {
        asm!(
            "tilestored [{c0} + {rs}*1], tmm0",
            "tilestored [{c1} + {rs}*1], tmm1",
            "tilestored [{c2} + {rs}*1], tmm2",
            "tilestored [{c3} + {rs}*1], tmm3",
            c0 = in(reg) c[0].as_mut_ptr(),
            c1 = in(reg) c[1].as_mut_ptr(),
            c2 = in(reg) c[2].as_mut_ptr(),
            c3 = in(reg) c[3].as_mut_ptr(),
            rs = in(reg) 64usize,
            options(nostack),
        );
        for r in r0..m.min(r0 + 32) {
            let tile = if r - r0 < 16 { 0 } else { 2 };
            for h in 0..2 {
                let v = c[tile + h].as_ptr().add((r - r0) % 16 * 16);
                let p = dst.add(r * dst_rs + 16 * h);
                let value = match scales {
                    Some((sx, mins, sw, sums)) if INT8 => {
                        let v = _mm512_cvtepi32_ps(_mm512_loadu_si512(v.cast()));
                        let s = _mm512_set1_ps(sx[r]);
                        let lo = _mm512_set1_ps(mins[r]);
                        let sw = _mm512_loadu_ps(sw.as_ptr().add(16 * h));
                        let offset = _mm512_loadu_ps(sums.as_ptr().add(16 * h));
                        let with_offset = _mm512_fmadd_ps(lo, offset, _mm512_loadu_ps(p));
                        _mm512_fmadd_ps(v, _mm512_mul_ps(s, sw), with_offset)
                    }
                    _ => _mm512_add_ps(_mm512_loadu_ps(p), _mm512_loadu_ps(v)),
                };
                _mm512_storeu_ps(p, value);
            }
        }
    }
}

/// One f16 panel for all rows in three bf16 products: the activations
/// as a sum `hi + lo` of two bf16 values (16 significant bits) and the
/// weights too (exactly: an f16 value's 11 bits fit in two bf16), so
/// `x·w ≈ hi·hi + hi·lo + lo·hi`, short of f32 only by `lo·lo`, under
/// 2⁻¹⁶ of the product. `a_hi` and `a_lo` hold the rows whole, as for
/// [`panel`]; the panel's weights are split into `b` (two panels of
/// `k_pad` inputs in pairs, `hi` then `lo`) first.
///
/// # Safety
/// The CPU has AMX-BF16 and AVX-512 BF16, and this process its tile
/// data; `panel` holds an f16 panel of `k` inputs; `b` 2 · k_pad · NR
/// values; `dst` valid for m rows (stride `dst_rs`) of NR columns.
#[target_feature(enable = "avx512f,avx512bw,avx512bf16,f16c")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn panel_bf16x3(
    dst: *mut f32,
    dst_rs: usize,
    a_hi: *const u16,
    a_lo: *const u16,
    m: usize,
    panel: *const u8,
    k: usize,
    k_pad: usize,
    b: *mut u16,
) {
    let a_rs = k_pad * 2;
    let (b_hi, b_lo) = (b, b.wrapping_add(k_pad * NR));
    // SAFETY: as documented, and as for [`panel`].
    unsafe {
        split_f16(panel, k, k_pad, b_hi, b_lo);
        asm!("ldtilecfg [{}]", in(reg) &CONFIG, options(nostack, readonly));
        for r0 in (0..m).step_by(32) {
            let two = r0 + 16 < m;
            zero();
            let (a_hi, a_lo) = (a_hi.add(r0 * k_pad), a_lo.add(r0 * k_pad));
            for s in 0..k_pad / 32 {
                let (ah, al) = (a_hi.add(s * 32), a_lo.add(s * 32));
                let (bh, bl) = (b_hi.add(s * 16 * NR * 2), b_lo.add(s * 16 * NR * 2));
                // hi·hi, hi·lo, lo·hi: the activations' and the weights'
                // hi tiles each serve two of them.
                step!("tdpbf16ps", two, ah, a_rs, bh);
                step!("tdpbf16ps", two, ah, a_rs, bl);
                step!("tdpbf16ps", two, al, a_rs, bh);
            }
            results::<false>(dst, dst_rs, r0, m, None);
        }
        asm!("tilerelease", options(nostack, nomem));
    }
}

/// An f16 panel (`k` rows of NR) as `hi + lo`, two bf16 panels of
/// `k_pad` inputs in pairs (rows past k zero).
///
/// # Safety
/// The features; `panel` holds k rows of NR f16 values, `hi` and `lo`
/// k_pad · NR values each.
#[target_feature(enable = "avx512f,avx512bw,avx512bf16,f16c")]
unsafe fn split_f16(panel: *const u8, k: usize, k_pad: usize, hi: *mut u16, lo: *mut u16) {
    // Interleave 16 values of one row with 16 of the next: (r0 c, r1 c).
    let pairs = _mm512_set_epi16(
        31, 15, 30, 14, 29, 13, 28, 12, 27, 11, 26, 10, 25, 9, 24, 8, 23, 7, 22, 6, 21, 5, 20, 4,
        19, 3, 18, 2, 17, 1, 16, 0,
    );
    // SAFETY: as documented: rows below k of the panel, steps below
    // k_pad / 2 of hi and lo.
    unsafe {
        let row = |kk: usize, h: usize| {
            if kk < k {
                _mm512_cvtph_ps(_mm256_loadu_si256(panel.add((kk * NR + 16 * h) * 2).cast()))
            } else {
                _mm512_setzero_ps()
            }
        };
        let widen = |b: __m256bh| {
            _mm512_castsi512_ps(_mm512_slli_epi32::<16>(_mm512_cvtepu16_epi32(
                std::mem::transmute::<__m256bh, __m256i>(b),
            )))
        };
        let join = |a: __m256bh, b: __m256bh| {
            let a = std::mem::transmute::<__m256bh, __m256i>(a);
            let b = std::mem::transmute::<__m256bh, __m256i>(b);
            _mm512_permutexvar_epi16(pairs, _mm512_inserti64x4::<1>(_mm512_castsi256_si512(a), b))
        };
        for s in 0..k_pad / 2 {
            for h in 0..2 {
                let (r0, r1) = (row(2 * s, h), row(2 * s + 1, h));
                let (h0, h1) = (_mm512_cvtneps_pbh(r0), _mm512_cvtneps_pbh(r1));
                let l0 = _mm512_cvtneps_pbh(_mm512_sub_ps(r0, widen(h0)));
                let l1 = _mm512_cvtneps_pbh(_mm512_sub_ps(r1, widen(h1)));
                let at = (s * NR + 16 * h) * 2;
                _mm512_storeu_si512(hi.add(at).cast(), join(h0, h1));
                _mm512_storeu_si512(lo.add(at).cast(), join(l0, l1));
            }
        }
    }
}
