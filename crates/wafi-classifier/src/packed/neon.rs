use std::arch::aarch64::*;
use std::arch::asm;

use super::{KC, MR_MMLA, MR_SDOT, MR128, NR, Scales};

/// A tile of `min(rows, MR128)` rows (the last may have fewer).
macro_rules! rows {
    ($rows:expr, $tile:ident, $h:tt, $args:tt) => {
        match $rows {
            1 => $tile::<$h, 1> $args,
            2 => $tile::<$h, 2> $args,
            3 => $tile::<$h, 3> $args,
            4 => $tile::<$h, 4> $args,
            5 => $tile::<$h, 5> $args,
            _ => $tile::<$h, MR128> $args,
        }
    };
}

/// [`f16_bits`](super::f16_bits) of each value, 4 at a time (`fcvtn`,
/// in every AArch64 CPU, rounding as FPCR says: to nearest even unless
/// a program changed it; assembly as for `load4`).
///
/// # Safety
/// `out` holds as many values as `values`.
pub(super) unsafe fn halves(out: &mut [u16], values: &[f32]) {
    let ((v, v_rest), (h, h_rest)) = (values.as_chunks::<4>(), out.as_chunks_mut::<4>());
    for (v, h) in v.iter().zip(h) {
        // SAFETY: 4 values each.
        unsafe {
            let x = vld1q_f32(v.as_ptr());
            let bits: uint16x4_t;
            asm!(
                "fcvtn {0:v}.4h, {1:v}.4s",
                out(vreg) bits,
                in(vreg) x,
                options(pure, nomem, nostack),
            );
            vst1_u16(h.as_mut_ptr(), bits);
        }
    }
    for (h, v) in h_rest.iter_mut().zip(v_rest) {
        *h = super::f16_bits(*v);
    }
}

/// Four f16 weights as f32 (`fcvtl`, in every AArch64 CPU; inline
/// assembly, as Rust's intrinsic for it asks for the FP16 extension,
/// which half-precision arithmetic needs and conversions do not).
#[inline(always)]
/// Safety: 4 weights are readable at `p`.
unsafe fn load4<const H: bool>(p: *const u8) -> float32x4_t {
    // SAFETY: the caller keeps 4 elements in bounds.
    unsafe {
        if H {
            let half = vld1_u16(p.cast());
            let value: float32x4_t;
            asm!(
                "fcvtl {0:v}.4s, {1:v}.4h",
                out(vreg) value,
                in(vreg) half,
                options(pure, nomem, nostack),
            );
            value
        } else {
            vld1q_f32(p.cast())
        }
    }
}

/// `a` is the packed activations (tiles of MR128 rows); a panel is
/// taken 16 columns at a time.
///
/// # Safety
/// As `panel_product` documents.
#[target_feature(enable = "neon")]
pub(super) unsafe fn panel<const H: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
) {
    let size = if H { 2 } else { 4 };
    // SAFETY: rows r..r+R are below m; panel rows kb..kb+kc below k;
    // tile t of a starts at t·MR128·k.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            for half in [0, 16] {
                let bk = b.add((kb * NR + half) * size);
                let mut r = 0;
                while r < m {
                    let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR128));
                    rows!(m - r, tile, H, (d, dst_rs, ar, bk, kc));
                    r += MR128;
                }
            }
        }
    }
}

/// As [`panel`] for f16 weights, widened a block at a time into `wide`
/// (KC·NR f32) for all row tiles.
///
/// # Safety
/// As `panel_product` documents; `wide` holds KC·NR f32.
#[target_feature(enable = "neon")]
pub(super) unsafe fn panel_wide(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    m: usize,
    b: *const u8,
    k: usize,
    wide: *mut f32,
) {
    // SAFETY: as panel.
    unsafe {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            let bk = b.add(kb * NR * 2);
            for i in (0..kc * NR).step_by(4) {
                vst1q_f32(wide.add(i), load4::<true>(bk.add(i * 2)));
            }
            for half in [0, 16] {
                let bk = wide.add(half).cast::<u8>();
                let mut r = 0;
                while r < m {
                    let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR128));
                    rows!(m - r, tile, false, (d, dst_rs, ar, bk, kc));
                    r += MR128;
                }
            }
        }
    }
}

/// R ≤ MR128 rows of 16 columns: up to 24 accumulators, four rows'
/// inputs in one register and two in another, multiplied by lane (a
/// last tile of fewer rows, as one text's [CLS] row, multiplies only
/// those).
#[target_feature(enable = "neon")]
#[inline]
/// Safety: R rows of `dst` and `kc` steps of `a` and `b` are in bounds.
unsafe fn tile<const H: bool, const R: usize>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const f32,
    b: *const u8,
    kc: usize,
) {
    let rows = R;
    let size = if H { 2 } else { 4 };
    // SAFETY: the caller keeps `rows` rows of dst (16 columns), kc
    // packed steps of a (MR128 values each; padding rows are zero) and
    // kc panel rows of b in bounds.
    unsafe {
        let mut acc = [[vdupq_n_f32(0.0); 4]; MR128];
        for (r, acc) in acc.iter_mut().enumerate().take(rows) {
            for (v, acc) in acc.iter_mut().enumerate() {
                *acc = vld1q_f32(dst.add(r * dst_rs + 4 * v));
            }
        }
        for kk in 0..kc {
            let row = b.add(kk * NR * size);
            let bv: [float32x4_t; 4] = std::array::from_fn(|v| load4::<H>(row.add(4 * v * size)));
            let x = vld1q_f32(a.add(kk * MR128));
            let y = vld1_f32(a.add(kk * MR128 + 4));
            for v in 0..4 {
                acc[0][v] = vfmaq_laneq_f32::<0>(acc[0][v], bv[v], x);
                if R > 1 {
                    acc[1][v] = vfmaq_laneq_f32::<1>(acc[1][v], bv[v], x);
                }
                if R > 2 {
                    acc[2][v] = vfmaq_laneq_f32::<2>(acc[2][v], bv[v], x);
                }
                if R > 3 {
                    acc[3][v] = vfmaq_laneq_f32::<3>(acc[3][v], bv[v], x);
                }
                if R > 4 {
                    acc[4][v] = vfmaq_lane_f32::<0>(acc[4][v], bv[v], y);
                }
                if R > 5 {
                    acc[5][v] = vfmaq_lane_f32::<1>(acc[5][v], bv[v], y);
                }
            }
        }
        for (r, acc) in acc.iter().enumerate().take(rows) {
            for (v, acc) in acc.iter().enumerate() {
                vst1q_f32(dst.add(r * dst_rs + 4 * v), *acc);
            }
        }
    }
}

/// One bf16 panel for all rows (`bfmmla`); see [`panel_mmla`].
///
/// # Safety
/// As [`panel_mmla`]; the CPU has BF16.
#[target_feature(enable = "neon,bf16")]
pub(super) unsafe fn panel_bf16(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    m: usize,
    b: *const u8,
    k_pad: usize,
) {
    // SAFETY: as documented.
    unsafe { panel_mmla::<false>(dst, dst_rs, a, m, b, k_pad, None) }
}

/// One int8 panel for all rows (`usmmla`); see [`panel_mmla`].
///
/// # Safety
/// As [`panel_mmla`]; the CPU has I8MM.
#[target_feature(enable = "neon,i8mm")]
pub(super) unsafe fn panel_i8mm(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    m: usize,
    b: *const u8,
    k_pad: usize,
    scales: Scales,
) {
    // SAFETY: as documented.
    unsafe { panel_mmla::<true>(dst, dst_rs, a, m, b, k_pad, scales) }
}

/// One int8 panel for all rows with `sdot` (signed bytes only, so the
/// activations' bytes q are taken as q - 128 and the 128·Σw it leaves
/// out added back to the exact integer sums, which are then those of the
/// other int8 kernels): tiles of MR_SDOT rows × 8 columns, a weight
/// register holding 4 columns' 4 inputs, an activation register 4 rows'
/// (by lane).
///
/// # Safety
/// The CPU has DotProd; `a` holds tiles of MR_SDOT rows (groups of 4
/// bytes, rows past m zero), the panel `k_pad` inputs in groups of 4;
/// `dst` valid for m rows (stride `dst_rs`) of NR columns; `scales`
/// given; `qsums` holds NR columns' `Σ w`.
#[target_feature(enable = "neon,dotprod")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn panel_sdot(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    m: usize,
    b: *const u8,
    k_pad: usize,
    scales: Scales,
    qsums: &[i32],
) {
    let (sx, mins, sw, sums) = scales.expect("int8 scales");
    let steps = k_pad / 4;
    // SAFETY: as documented; tile t of a starts at t·MR_SDOT·k_pad.
    unsafe {
        let mut r = 0;
        while r < m {
            let rows = (m - r).min(MR_SDOT);
            for c0 in (0..NR).step_by(8) {
                let mut acc = [[vdupq_n_s32(0); 2]; MR_SDOT];
                let at = a.add(r * k_pad);
                for step in 0..steps {
                    let flip = vdupq_n_u8(0x80);
                    let av: [int8x16_t; 3] = std::array::from_fn(|i| {
                        vreinterpretq_s8_u8(veorq_u8(
                            vld1q_u8(at.add((step * MR_SDOT + 4 * i) * 4)),
                            flip,
                        ))
                    });
                    let bs = b.add((step * NR + c0) * 4);
                    let bv = [vld1q_s8(bs.cast()), vld1q_s8(bs.add(16).cast())];
                    macro_rules! sdot {
                        ($lane:literal) => {
                            for (i, a) in av.iter().enumerate() {
                                for (h, b) in bv.iter().enumerate() {
                                    asm!(
                                        concat!("sdot {acc:v}.4s, {b:v}.16b, {a:v}.4b[", $lane, "]"),
                                        acc = inout(vreg) acc[4 * i + $lane][h],
                                        b = in(vreg) *b,
                                        a = in(vreg) *a,
                                        options(pure, nomem, nostack),
                                    );
                                }
                            }
                        };
                    }
                    sdot!(0);
                    sdot!(1);
                    sdot!(2);
                    sdot!(3);
                }
                let back = [
                    vmulq_n_s32(vld1q_s32(qsums.as_ptr().add(c0)), 128),
                    vmulq_n_s32(vld1q_s32(qsums.as_ptr().add(c0 + 4)), 128),
                ];
                for (rr, acc) in acc.iter().enumerate().take(rows) {
                    let row = r + rr;
                    let min = mins[row];
                    for (h, v) in acc.iter().enumerate() {
                        let c = c0 + 4 * h;
                        let d = dst.add(row * dst_rs + c);
                        let v = vcvtq_f32_s32(vaddq_s32(*v, back[h]));
                        let w = vld1q_f32(sw.as_ptr().add(c));
                        let offset = vld1q_f32(sums.as_ptr().add(c));
                        let with_offset = vfmaq_n_f32(vld1q_f32(d), offset, min);
                        vst1q_f32(d, vfmaq_f32(with_offset, v, vmulq_n_f32(w, sx[row])));
                    }
                }
            }
            r += MR_SDOT;
        }
    }
}

/// One f16 panel for all rows in three bf16 products, as AMX's
/// [`super::amx::panel_bf16x3`] describes: `a_hi` and `a_lo` hold the
/// activations' halves as [`panel_mmla`] reads them; the panel's weights
/// are split into `b` (two panels of `k_pad` inputs, `hi` then `lo`)
/// first. Each row tile takes the three products in turn, its rows in
/// L1 meanwhile.
///
/// # Safety
/// The CPU has BF16; `panel` holds an f16 panel of `k` inputs; `b`
/// 2 · k_pad · NR values; `dst` valid for m rows (stride `dst_rs`) of
/// NR columns.
#[target_feature(enable = "neon,bf16")]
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
    let steps = k_pad / 4;
    // SAFETY: as documented, and as for [`panel_mmla`].
    unsafe {
        let (b_hi, b_lo) = (b, b.add(k_pad * NR));
        split_f16(panel, k, k_pad, b_hi, b_lo);
        let (b_hi, b_lo) = (
            b_hi.cast_const().cast::<u8>(),
            b_lo.cast_const().cast::<u8>(),
        );
        for half in [0, 16] {
            let mut r = 0;
            while r < m {
                let d = dst.add(r * dst_rs + half);
                let (ah, al) = (
                    a_hi.add(r * k_pad).cast::<u8>(),
                    a_lo.add(r * k_pad).cast::<u8>(),
                );
                let rows = (m - r).min(MR_MMLA);
                for (a, b) in [(ah, b_hi), (ah, b_lo), (al, b_hi)] {
                    tile_mmla::<false>(d, dst_rs, a, b.add(half * 8), steps, rows, None);
                }
                r += MR_MMLA;
            }
        }
    }
}

/// An f16 panel (`k` rows of NR) as `hi + lo`, two bf16 panels of
/// `k_pad` inputs in groups of 4 (rows past k zero): 4 × 4 blocks
/// widened (`fcvtl`), transposed, rounded (`bfcvtn`), and the
/// remainders rounded.
///
/// # Safety
/// The CPU has BF16; `panel` holds k rows of NR f16 values, `hi` and
/// `lo` k_pad · NR values each.
#[target_feature(enable = "neon,bf16")]
unsafe fn split_f16(panel: *const u8, k: usize, k_pad: usize, hi: *mut u16, lo: *mut u16) {
    // SAFETY: as documented: rows below k, groups below k_pad / 4.
    unsafe {
        for q in 0..k_pad / 4 {
            for c in (0..NR).step_by(4) {
                let r: [float32x4_t; 4] = std::array::from_fn(|i| {
                    let kk = 4 * q + i;
                    if kk < k {
                        load4::<true>(panel.add((kk * NR + c) * 2))
                    } else {
                        vdupq_n_f32(0.0)
                    }
                });
                let (t0, t1) = (vtrn1q_f32(r[0], r[1]), vtrn2q_f32(r[0], r[1]));
                let (t2, t3) = (vtrn1q_f32(r[2], r[3]), vtrn2q_f32(r[2], r[3]));
                let f = |x: float32x4_t| vreinterpretq_f64_f32(x);
                let g = |x: float64x2_t| vreinterpretq_f32_f64(x);
                // Columns c..c + 4, each its 4 inputs.
                let cols = [
                    g(vzip1q_f64(f(t0), f(t2))),
                    g(vzip1q_f64(f(t1), f(t3))),
                    g(vzip2q_f64(f(t0), f(t2))),
                    g(vzip2q_f64(f(t1), f(t3))),
                ];
                let at = (q * NR + c) * 4;
                for (j, pair) in cols.as_chunks::<2>().0.iter().enumerate() {
                    let h = bf16_pair(pair[0], pair[1]);
                    let back = [
                        vreinterpretq_f32_u32(vshll_n_u16::<16>(vget_low_u16(h))),
                        vreinterpretq_f32_u32(vshll_high_n_u16::<16>(h)),
                    ];
                    let l = bf16_pair(vsubq_f32(pair[0], back[0]), vsubq_f32(pair[1], back[1]));
                    vst1q_u16(hi.add(at + 8 * j), h);
                    vst1q_u16(lo.add(at + 8 * j), l);
                }
            }
        }
    }
}

/// Eight f32 as bf16 (`bfcvtn`, `bfcvtn2`: to nearest, ties to even).
#[inline(always)]
/// Safety: the caller enables BF16, which the CPU has.
unsafe fn bf16_pair(a: float32x4_t, b: float32x4_t) -> uint16x8_t {
    let out: uint16x8_t;
    // SAFETY: the caller enables BF16.
    unsafe {
        asm!(
            "bfcvtn {o:v}.4h, {a:v}.4s",
            "bfcvtn2 {o:v}.8h, {b:v}.4s",
            o = out(vreg) out,
            a = in(vreg) a,
            b = in(vreg) b,
            options(pure, nomem, nostack),
        );
    }
    out
}

/// One panel for all rows with 2 × 2 matrix multiply-accumulates: bf16
/// (`dst += a·b`) or, with INT8, unsigned × signed bytes (`dst +=
/// sx·sw·(a·b) + min·sums`, `scales` holding each row's scale and
/// minimum and each column's scale and sum). A step is 8 bytes of each
/// row and column (4 bf16 or 8 bytes): a register holds two rows' (or
/// columns') step, a product a 2 × 2 block of results. `a` holds tiles
/// of MR_MMLA rows (rows past m zero), the panel `k_pad` inputs, both
/// as [`super::Low`] describes; the panel is taken 16 columns at a time.
///
/// # Safety
/// The calling function enables the instruction (the wrappers above);
/// `dst` valid for m rows (stride `dst_rs`) of NR columns; with INT8,
/// `scales` given.
#[inline(always)]
unsafe fn panel_mmla<const INT8: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    m: usize,
    b: *const u8,
    k_pad: usize,
    scales: Scales,
) {
    let size = if INT8 { 1 } else { 2 };
    let steps = k_pad * size / 8;
    // SAFETY: tile t of a starts at t·MR_MMLA·k_pad values; rows r..r+6
    // (padded) of a, columns half..half+16 of the panel.
    unsafe {
        for half in [0, 16] {
            let mut r = 0;
            while r < m {
                tile_mmla::<INT8>(
                    dst.add(r * dst_rs + half),
                    dst_rs,
                    a.add(r * k_pad * size),
                    b.add(half * 8),
                    steps,
                    (m - r).min(MR_MMLA),
                    scales.map(|(sx, mins, sw, sums)| {
                        (&sx[r..], &mins[r..], &sw[half..], &sums[half..])
                    }),
                );
                r += MR_MMLA;
            }
        }
    }
}

/// MR_MMLA rows (`rows` of them real) of 16 columns: 3 row pairs × 8
/// column pairs of accumulators.
#[inline(always)]
#[allow(clippy::needless_range_loop)] // acc[p][j], a[p] and the columns together
/// Safety: the caller enables the instruction; `steps` steps of the tile and the panel and `rows` rows of `dst` are in bounds.
unsafe fn tile_mmla<const INT8: bool>(
    dst: *mut f32,
    dst_rs: usize,
    a: *const u8,
    b: *const u8,
    steps: usize,
    rows: usize,
    scales: Scales,
) {
    const PAIRS: usize = MR_MMLA / 2;
    // SAFETY: the caller keeps `steps` steps of the tile (MR_MMLA rows
    // of 8 bytes each) and of the panel (NR columns of 8 bytes) in
    // bounds, and `rows` rows of dst (16 columns).
    unsafe {
        let mut acc = [[vdupq_n_u32(0); 8]; PAIRS];
        for step in 0..steps {
            let at: [uint8x16_t; PAIRS] =
                std::array::from_fn(|p| vld1q_u8(a.add((step * MR_MMLA + 2 * p) * 8)));
            let bs = b.add(step * NR * 8);
            for j in 0..8 {
                let bj = vld1q_u8(bs.add(16 * j));
                for p in 0..PAIRS {
                    if INT8 {
                        asm!(
                            "usmmla {0:v}.4s, {1:v}.16b, {2:v}.16b",
                            inout(vreg) acc[p][j],
                            in(vreg) at[p],
                            in(vreg) bj,
                            options(pure, nomem, nostack),
                        );
                    } else {
                        asm!(
                            "bfmmla {0:v}.4s, {1:v}.8h, {2:v}.8h",
                            inout(vreg) acc[p][j],
                            in(vreg) at[p],
                            in(vreg) bj,
                            options(pure, nomem, nostack),
                        );
                    }
                }
            }
        }
        // A block holds rows 2p and 2p + 1 of columns 2j and 2j + 1;
        // two blocks side by side make 4 columns of each row.
        for p in 0..PAIRS {
            for j in (0..8).step_by(2) {
                let (x, y) = (
                    vreinterpretq_u64_u32(acc[p][j]),
                    vreinterpretq_u64_u32(acc[p][j + 1]),
                );
                for (i, v) in [vzip1q_u64(x, y), vzip2q_u64(x, y)].into_iter().enumerate() {
                    let r = 2 * p + i;
                    if r >= rows {
                        continue;
                    }
                    let d = dst.add(r * dst_rs + 2 * j);
                    let value = match scales {
                        Some((sx, mins, sw, sums)) if INT8 => {
                            // As the x86-64 kernels: dst + min·Σw, then
                            // plus sx·sw·Σqw.
                            let v = vcvtq_f32_s32(vreinterpretq_s32_u64(v));
                            let sw = vld1q_f32(sw.as_ptr().add(2 * j));
                            let offset = vld1q_f32(sums.as_ptr().add(2 * j));
                            let with_offset = vfmaq_n_f32(vld1q_f32(d), offset, mins[r]);
                            vfmaq_f32(with_offset, v, vmulq_n_f32(sw, sx[r]))
                        }
                        _ => vaddq_f32(vld1q_f32(d), vreinterpretq_f32_u64(v)),
                    };
                    vst1q_f32(d, value);
                }
            }
        }
    }
}
