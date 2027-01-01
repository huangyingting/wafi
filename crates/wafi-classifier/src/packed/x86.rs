use std::arch::x86_64::*;

use super::{KC, Low, MR_DOT, MR256, MR512, NR};

/// The remainder tile of `m - r` rows (fewer than a full tile); `H`
/// is the enclosing function's weight format.
macro_rules! remainder {
    ($rows:expr, $tile:ident, H, $args:tt, $($n:literal)*) => {
        match $rows {
            0 => {}
            $($n => $tile::<$n, H> $args,)*
            _ => unreachable!(),
        }
    };
    ($rows:expr, $tile:ident, false, $args:tt, $($n:literal)*) => {
        match $rows {
            0 => {}
            $($n => $tile::<$n, false> $args,)*
            _ => unreachable!(),
        }
    };
    ($rows:expr, $tile:ident, $args:tt, $($n:literal)*) => {
        match $rows {
            0 => {}
            $($n => $tile::<$n> $args,)*
            _ => unreachable!(),
        }
    };
}

/// [`f16_bits`](super::f16_bits) of each value, 8 at a time
/// (`vcvtps2ph`, rounding to nearest even).
///
/// # Safety
/// The CPU has F16C; `out` holds as many values as `values`.
#[target_feature(enable = "avx,f16c")]
pub(super) unsafe fn halves(out: &mut [u16], values: &[f32]) {
    let ((v, v_rest), (h, h_rest)) = (values.as_chunks::<8>(), out.as_chunks_mut::<8>());
    for (v, h) in v.iter().zip(h) {
        // SAFETY: 8 values each.
        unsafe {
            let x = _mm256_loadu_ps(v.as_ptr());
            let bits = _mm256_cvtps_ph::<_MM_FROUND_TO_NEAREST_INT>(x);
            _mm_storeu_si128(h.as_mut_ptr().cast(), bits);
        }
    }
    for (h, v) in h_rest.iter_mut().zip(v_rest) {
        *h = super::f16_bits(*v);
    }
}

/// [`super::quantize_row_u8`] in 512-bit registers, with the same
/// operations in the same order (no fused multiply-add), so the same
/// bytes, scale and minimum.
///
/// # Safety
/// The CPU has AVX-512 F; `out` is at least as long as `row`.
#[target_feature(enable = "avx512f")]
pub(super) unsafe fn quantize_row_u8(row: &[f32], out: &mut [u8]) -> (f32, f32) {
    assert!(out.len() >= row.len());
    let n = row.len();
    let p = row.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: every load and store stays within `row` and `out` (full
    // vectors below n - n % 16, the rest masked).
    unsafe {
        let (mut lo, mut hi) = (
            _mm512_set1_ps(f32::INFINITY),
            _mm512_set1_ps(f32::NEG_INFINITY),
        );
        let full = n - n % 16;
        let mut i = 0;
        while i < full {
            let v = _mm512_loadu_ps(p.add(i));
            lo = _mm512_min_ps(lo, v);
            hi = _mm512_max_ps(hi, v);
            i += 16;
        }
        let tail: __mmask16 = (1u32 << (n - full)).wrapping_sub(1) as __mmask16;
        if tail != 0 {
            let v = _mm512_maskz_loadu_ps(tail, p.add(full));
            lo = _mm512_mask_min_ps(lo, tail, lo, v);
            hi = _mm512_mask_max_ps(hi, tail, hi, v);
        }
        let (lo, hi) = (_mm512_reduce_min_ps(lo), _mm512_reduce_max_ps(hi));
        let scale = if hi > lo { (hi - lo) / 255.0 } else { 1.0 };
        let inv = 1.0 / scale;
        let (vlo, vinv) = (_mm512_set1_ps(lo), _mm512_set1_ps(inv));
        let (half, one, zero, top) = (
            _mm512_set1_ps(0.5),
            _mm512_set1_ps(1.0),
            _mm512_setzero_ps(),
            _mm512_set1_ps(255.0),
        );
        let quantize = |v: __m512| {
            let q = _mm512_mul_ps(_mm512_sub_ps(v, vlo), vinv);
            let t = _mm512_roundscale_ps::<{ _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC }>(q);
            let up = _mm512_cmp_ps_mask::<_CMP_GE_OQ>(_mm512_sub_ps(q, t), half);
            let r = _mm512_mask_add_ps(t, up, t, one);
            _mm512_cvttps_epi32(_mm512_min_ps(_mm512_max_ps(r, zero), top))
        };
        let mut i = 0;
        while i < full {
            let q = quantize(_mm512_loadu_ps(p.add(i)));
            _mm_storeu_si128(o.add(i).cast(), _mm512_cvtepi32_epi8(q));
            i += 16;
        }
        if tail != 0 {
            let q = quantize(_mm512_maskz_loadu_ps(tail, p.add(full)));
            _mm512_mask_cvtepi32_storeu_epi8(o.add(full).cast(), tail, q);
        }
        (scale, lo)
    }
}

/// 16 weights of a panel row as f32.
#[target_feature(enable = "avx512f")]
#[inline]
/// Safety: the CPU has the features enabled here; 16 weights are readable at `p`.
unsafe fn load16<const H: bool>(p: *const u8) -> __m512 {
    // SAFETY: the caller keeps 16 elements in bounds.
    unsafe {
        if H {
            _mm512_cvtph_ps(_mm256_loadu_si256(p.cast()))
        } else {
            _mm512_loadu_ps(p.cast())
        }
    }
}

/// `a` is the packed activations (tiles of MR512 rows); `b` a panel of
/// f32 or (H) f16 weights.
#[target_feature(enable = "avx512f")]
/// Safety: the CPU has the features enabled here; `a` holds `m` rows in tiles, `b` a panel of `k` inputs, `dst` `m` rows of NR at `dst_rs`.
pub(super) unsafe fn panel_avx512<const H: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
) {
    const MR: usize = MR512;
    let size = if H { 2 } else { 4 };
    // SAFETY: for all tiles, rows r..r+R are below m, panel rows
    // kb..kb+kc below k; tile t of a starts at t·MR·k = r·k.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            let bk = b.add(kb * NR * size);
            let mut r = 0;
            while r + MR <= m {
                tile512::<MR, H>(dst.add(r * dst_rs), dst_rs, a.add(r * k + kb * MR), bk, kc);
                r += MR;
            }
            let (d, ar) = (dst.add(r * dst_rs), a.add(r * k + kb * MR));
            remainder!(m - r, tile512, H, (d, dst_rs, ar, bk, kc), 1 2 3 4 5 6 7 8 9 10 11);
        }
    }
}

/// As [`panel_avx512`] for f16 weights, widened a block at a time into
/// `wide` (KC·NR f32) for all row tiles. (A function of its own, so the
/// f32 kernels compile as before.)
#[target_feature(enable = "avx512f")]
/// Safety: as its f32 sibling, and `wide` holds KC·NR f32.
pub(super) unsafe fn panel_avx512_wide(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
    wide: *mut f32,
) {
    const MR: usize = MR512;
    // SAFETY: as panel_avx512; `wide` holds KC·NR f32, 64-byte aligned.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            let bk = b.add(kb * NR * 2);
            for i in (0..kc * NR).step_by(16) {
                _mm512_store_ps(wide.add(i), load16::<true>(bk.add(i * 2)));
            }
            let mut r = 0;
            while r + MR <= m {
                let ar = a.add(r * k + kb * MR);
                tile512::<MR, false>(dst.add(r * dst_rs), dst_rs, ar, wide.cast(), kc);
                r += MR;
            }
            let (d, ar, w) = (dst.add(r * dst_rs), a.add(r * k + kb * MR), wide.cast());
            remainder!(m - r, tile512, false, (d, dst_rs, ar, w, kc), 1 2 3 4 5 6 7 8 9 10 11);
        }
    }
}

#[target_feature(enable = "avx512f")]
#[inline]
/// Safety: the CPU has the features enabled here; R rows of `dst` and the steps of `a` and `b` are in bounds.
unsafe fn tile512<const R: usize, const H: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    b: *const u8,
    kc: usize,
) {
    let size = if H { 2 } else { 4 };
    // SAFETY: the caller keeps R rows of dst (NR columns), kc packed
    // steps of a and kc panel rows of b in bounds.
    unsafe {
        let mut acc = [[_mm512_setzero_ps(); 2]; R];
        for (r, acc) in acc.iter_mut().enumerate() {
            acc[0] = _mm512_loadu_ps(dst.add(r * dst_rs));
            acc[1] = _mm512_loadu_ps(dst.add(r * dst_rs + 16));
        }
        for kk in 0..kc {
            let b0 = load16::<H>(b.add(kk * NR * size));
            let b1 = load16::<H>(b.add((kk * NR + 16) * size));
            for (r, acc) in acc.iter_mut().enumerate() {
                let x = _mm512_set1_ps(*a.add(kk * MR512 + r));
                acc[0] = _mm512_fmadd_ps(x, b0, acc[0]);
                acc[1] = _mm512_fmadd_ps(x, b1, acc[1]);
            }
        }
        for (r, acc) in acc.iter().enumerate() {
            _mm512_storeu_ps(dst.add(r * dst_rs), acc[0]);
            _mm512_storeu_ps(dst.add(r * dst_rs + 16), acc[1]);
        }
    }
}

/// 8 weights of a panel row as f32.
#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
/// Safety: the CPU has the features enabled here; 8 weights are readable at `p`.
unsafe fn load8<const H: bool>(p: *const u8) -> __m256 {
    // SAFETY: the caller keeps 8 elements in bounds.
    unsafe {
        if H {
            _mm256_cvtph_ps(_mm_loadu_si128(p.cast()))
        } else {
            _mm256_loadu_ps(p.cast())
        }
    }
}

/// `a` is the packed activations (tiles of MR256 rows).
#[target_feature(enable = "avx2,fma,f16c")]
/// Safety: the CPU has the features enabled here; `a` holds `m` rows in tiles, `b` a panel of `k` inputs, `dst` `m` rows of NR at `dst_rs`.
pub(super) unsafe fn panel_avx2<const H: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
) {
    const MR: usize = MR256;
    let size = if H { 2 } else { 4 };
    // SAFETY: as panel_avx512; half is 0 or 16 of the NR columns.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            for half in [0, 16] {
                let bk = b.add((kb * NR + half) * size);
                let mut r = 0;
                while r + MR <= m {
                    tile256::<MR, H>(
                        dst.add(r * dst_rs + half),
                        dst_rs,
                        a.add(r * k + kb * MR),
                        bk,
                        kc,
                    );
                    r += MR;
                }
                let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR));
                remainder!(m - r, tile256, H, (d, dst_rs, ar, bk, kc), 1 2 3 4 5);
            }
        }
    }
}

/// As [`panel_avx2`] for f16 weights widened a block at a time (see
/// [`panel_avx512_wide`]).
#[target_feature(enable = "avx2,fma,f16c")]
/// Safety: as its f32 sibling, and `wide` holds KC·NR f32.
pub(super) unsafe fn panel_avx2_wide(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
    wide: *mut f32,
) {
    const MR: usize = MR256;
    // SAFETY: as panel_avx512_wide.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            let bk = b.add(kb * NR * 2);
            for i in (0..kc * NR).step_by(8) {
                _mm256_store_ps(wide.add(i), load8::<true>(bk.add(i * 2)));
            }
            for half in [0, 16] {
                let bk = wide.add(half).cast::<u8>();
                let mut r = 0;
                while r + MR <= m {
                    let ar = a.add(r * k + kb * MR);
                    tile256::<MR, false>(dst.add(r * dst_rs + half), dst_rs, ar, bk, kc);
                    r += MR;
                }
                let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR));
                remainder!(m - r, tile256, false, (d, dst_rs, ar, bk, kc), 1 2 3 4 5);
            }
        }
    }
}

#[target_feature(enable = "avx2,fma,f16c")]
#[inline]
/// Safety: the CPU has the features enabled here; R rows of `dst` and the steps of `a` and `b` are in bounds.
unsafe fn tile256<const R: usize, const H: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    b: *const u8,
    kc: usize,
) {
    let size = if H { 2 } else { 4 };
    // SAFETY: as tile512, for 16 columns.
    unsafe {
        let mut acc = [[_mm256_setzero_ps(); 2]; R];
        for (r, acc) in acc.iter_mut().enumerate() {
            acc[0] = _mm256_loadu_ps(dst.add(r * dst_rs));
            acc[1] = _mm256_loadu_ps(dst.add(r * dst_rs + 8));
        }
        for kk in 0..kc {
            let b0 = load8::<H>(b.add(kk * NR * size));
            let b1 = load8::<H>(b.add((kk * NR + 8) * size));
            for (r, acc) in acc.iter_mut().enumerate() {
                let x = _mm256_set1_ps(*a.add(kk * MR256 + r));
                acc[0] = _mm256_fmadd_ps(x, b0, acc[0]);
                acc[1] = _mm256_fmadd_ps(x, b1, acc[1]);
            }
        }
        for (r, acc) in acc.iter().enumerate() {
            _mm256_storeu_ps(dst.add(r * dst_rs), acc[0]);
            _mm256_storeu_ps(dst.add(r * dst_rs + 8), acc[1]);
        }
    }
}

/// One int8 panel for all rows: `dst += sx[r]·sw[c]·Σ q·w + min[r]·sw[c]·Σ w`.
#[target_feature(enable = "avx512f,avx512vnni")]
/// Safety: the CPU has the features enabled here; `b` is a panel for `rows`, `scales` and `sums` hold NR values, `dst` `rows.m` rows of NR at `dst_rs`.
pub(super) unsafe fn panel_vnni(
    dst: *mut f32,
    dst_rs: usize,
    rows: &Low<u8>,
    b: *const u8,
    scales: &[f32],
    sums: &[f32],
) {
    let (m, k4) = (rows.m, rows.k_pad / 4);
    let a = rows.packed.as_ptr();
    // SAFETY: rows r..r+R are below m; tile t of a starts at
    // t·MR_DOT·k4·4 bytes; scales and sums hold NR columns.
    unsafe {
        let sw = [
            _mm512_loadu_ps(scales.as_ptr()),
            _mm512_loadu_ps(scales.as_ptr().add(16)),
        ];
        let offset = [
            _mm512_loadu_ps(sums.as_ptr()),
            _mm512_loadu_ps(sums.as_ptr().add(16)),
        ];
        let mut r = 0;
        while r + MR_DOT <= m {
            tile_vnni::<MR_DOT>(
                dst.add(r * dst_rs),
                dst_rs,
                a.add(r * k4 * 4),
                &rows.scales[r..],
                &rows.mins[r..],
                b,
                k4,
                sw,
                offset,
            );
            r += MR_DOT;
        }
        let (d, ar, sx, mins) = (
            dst.add(r * dst_rs),
            a.add(r * k4 * 4),
            &rows.scales[r..],
            &rows.mins[r..],
        );
        remainder!(m - r, tile_vnni, (d, dst_rs, ar, sx, mins, b, k4, sw, offset), 1 2 3 4 5 6 7 8 9 10 11);
    }
}

#[target_feature(enable = "avx512f,avx512vnni")]
#[inline]
#[allow(clippy::too_many_arguments)]
/// Safety: the CPU has the features enabled here; R rows of `dst` and the steps of `a` and `b` are in bounds.
unsafe fn tile_vnni<const R: usize>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    sx: &[f32],
    mins: &[f32],
    b: *const u8,
    k4: usize,
    sw: [__m512; 2],
    offset: [__m512; 2],
) {
    // SAFETY: the caller keeps R rows of dst, k4 packed steps of a and
    // b in bounds.
    unsafe {
        let mut acc = [[_mm512_setzero_si512(); 2]; R];
        for step in 0..k4 {
            let b0 = _mm512_loadu_si512(b.add(step * NR * 4).cast());
            let b1 = _mm512_loadu_si512(b.add(step * NR * 4 + 64).cast());
            for (r, acc) in acc.iter_mut().enumerate() {
                let x = _mm512_set1_epi32(
                    a.add((step * MR_DOT + r) * 4)
                        .cast::<i32>()
                        .read_unaligned(),
                );
                acc[0] = _mm512_dpbusd_epi32(acc[0], x, b0);
                acc[1] = _mm512_dpbusd_epi32(acc[1], x, b1);
            }
        }
        for (r, acc) in acc.iter().enumerate() {
            let (s, lo) = (_mm512_set1_ps(sx[r]), _mm512_set1_ps(mins[r]));
            for h in 0..2 {
                let v = _mm512_cvtepi32_ps(acc[h]);
                let p = dst.add(r * dst_rs + h * 16);
                let with_offset = _mm512_fmadd_ps(lo, offset[h], _mm512_loadu_ps(p));
                _mm512_storeu_ps(p, _mm512_fmadd_ps(v, _mm512_mul_ps(s, sw[h]), with_offset));
            }
        }
    }
}

/// One bf16 panel for all rows with AVX-512 BF16: `a` is the packed
/// activations (tiles of MR_DOT rows, inputs in pairs), `b` the panel
/// (inputs in pairs), both `k_pad` inputs.
#[target_feature(enable = "avx512f,avx512bf16")]
/// Safety: the CPU has the features enabled here; `a` holds `m` rows in tiles, `b` a panel of `k_pad` inputs, `dst` `m` rows of NR at `dst_rs`.
pub(super) unsafe fn panel_bf16(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u16,
    m: usize,
    b: *const u8,
    k_pad: usize,
) {
    let steps = k_pad / 2;
    // SAFETY: rows r..r+R are below m; tile t of a starts at
    // t·MR_DOT·k_pad values.
    unsafe {
        let mut r = 0;
        while r + MR_DOT <= m {
            tile_bf16::<MR_DOT>(dst.add(r * dst_rs), dst_rs, a.add(r * k_pad), b, steps);
            r += MR_DOT;
        }
        let (d, ar) = (dst.add(r * dst_rs), a.add(r * k_pad));
        remainder!(m - r, tile_bf16, (d, dst_rs, ar, b, steps), 1 2 3 4 5 6 7 8 9 10 11);
    }
}

#[target_feature(enable = "avx512f,avx512bf16")]
#[inline]
/// Safety: the CPU has the features enabled here; R rows of `dst` and the steps of `a` and `b` are in bounds.
unsafe fn tile_bf16<const R: usize>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u16,
    b: *const u8,
    steps: usize,
) {
    // SAFETY: the caller keeps R rows of dst (NR columns), `steps`
    // pairs of a's tile and of the panel in bounds.
    unsafe {
        let mut acc = [[_mm512_setzero_ps(); 2]; R];
        for (r, acc) in acc.iter_mut().enumerate() {
            acc[0] = _mm512_loadu_ps(dst.add(r * dst_rs));
            acc[1] = _mm512_loadu_ps(dst.add(r * dst_rs + 16));
        }
        for step in 0..steps {
            // NR columns' pairs: 128 bytes a step.
            let b0: __m512bh = std::mem::transmute(_mm512_loadu_si512(b.add(step * NR * 4).cast()));
            let b1: __m512bh =
                std::mem::transmute(_mm512_loadu_si512(b.add(step * NR * 4 + 64).cast()));
            for (r, acc) in acc.iter_mut().enumerate() {
                let pair = a
                    .add((step * MR_DOT + r) * 2)
                    .cast::<i32>()
                    .read_unaligned();
                let x: __m512bh = std::mem::transmute(_mm512_set1_epi32(pair));
                acc[0] = _mm512_dpbf16_ps(acc[0], x, b0);
                acc[1] = _mm512_dpbf16_ps(acc[1], x, b1);
            }
        }
        for (r, acc) in acc.iter().enumerate() {
            _mm512_storeu_ps(dst.add(r * dst_rs), acc[0]);
            _mm512_storeu_ps(dst.add(r * dst_rs + 16), acc[1]);
        }
    }
}
