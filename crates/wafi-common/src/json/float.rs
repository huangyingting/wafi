//! Floats as their shortest decimal digits: the fewest that read back as
//! the same float, the nearest to its value of those, and of two as near
//! the even one.
//!
//! `f64`: Raffaello Giulietti's Schubfach ("The Schubfach way to render
//! doubles", 2020). The value and its rounding interval's ends are scaled
//! by one power of ten (a 126-bit table entry, `float_tables.rs`) to about
//! 17 digits, rounded to odd; the one decimal a digit shorter that can lie
//! in the interval is tried, else the nearer of the two 17-digit
//! neighbours. Trailing zeros then go eight, four, two and one at a time.
//!
//! `f32`: Ulf Adams's Ryu ("Ryu: fast float-to-string conversion", PLDI
//! 2018): the interval scaled by a power of five (a 64-bit table entry)
//! and digits taken off its ends while they differ.

use super::float_tables::{F32_POW5, F32_POW5_INV, F64_G, K_MIN};

/// ⌊log10 2^e⌋ for 0 ≤ e ≤ 1650.
fn log10_pow2(e: i32) -> u32 {
    ((e as u32) * 78913) >> 18
}

/// ⌊log10 5^e⌋ for 0 ≤ e ≤ 2620.
fn log10_pow5(e: i32) -> u32 {
    ((e as u32) * 732923) >> 20
}

/// The bits of 5^e (1 for e = 0), for 0 ≤ e ≤ 3528.
fn pow5_bits(e: i32) -> i32 {
    (((e as u32) * 1217359) >> 19) as i32 + 1
}

fn pow5_factor(mut v: u64) -> u32 {
    let mut n = 0;
    while v % 5 == 0 {
        v /= 5;
        n += 1;
    }
    n
}

fn multiple_of_pow5(v: u64, p: u32) -> bool {
    pow5_factor(v) >= p
}

fn multiple_of_pow2(v: u64, p: u32) -> bool {
    v & ((1u64 << p) - 1) == 0
}

/// ⌊log10 2^q⌋, for |q| ≤ 5_456_721.
fn flog10_pow2(q: i32) -> i32 {
    ((i64::from(q) * 661_971_961_083) >> 41) as i32
}

/// ⌊log10 (3/4 × 2^q)⌋, for |q| ≤ 5_456_721.
fn flog10_three_quarters_pow2(q: i32) -> i32 {
    ((i64::from(q) * 661_971_961_083 - 274_743_187_321) >> 41) as i32
}

/// ⌊log2 10^e⌋, for |e| ≤ 1_838_394.
fn flog2_pow10(e: i32) -> i32 {
    ((i64::from(e) * 913_124_641_741) >> 38) as i32
}

/// g × cp / 2^127, rounded to odd (g = g1 × 2^63 + g0, 2^125 ≤ g < 2^126).
fn round_to_odd(g1: u64, g0: u64, cp: u64) -> u64 {
    let x1 = ((u128::from(g0) * u128::from(cp)) >> 64) as u64;
    let y = u128::from(g1) * u128::from(cp);
    let (y1, y0) = ((y >> 64) as u64, y as u64);
    let z = (y0 >> 1) + x1;
    let vbp = y1 + (z >> 63);
    vbp | ((z & MASK63) + MASK63) >> 63
}

const MASK63: u64 = (1 << 63) - 1;

/// `f` without its trailing decimal zeros, and how many there were.
fn strip_zeros(mut f: u64) -> (u64, i32) {
    let mut removed = 0;
    while f % 100_000_000 == 0 {
        f /= 100_000_000;
        removed += 8;
    }
    if f % 10_000 == 0 {
        f /= 10_000;
        removed += 4;
    }
    if f % 100 == 0 {
        f /= 100;
        removed += 2;
    }
    if f % 10 == 0 {
        f /= 10;
        removed += 1;
    }
    (f, removed)
}

/// The shortest digits of a finite, positive, nonzero `f64` given as its
/// fields: (digits, exponent of the last digit), no trailing zeros.
pub(super) fn f64_digits(mantissa: u64, exponent: u32) -> (u64, i32) {
    const P: i32 = 53;
    const Q_MIN: i32 = -1074;
    const C_MIN: u64 = 1 << 52;
    let (f, e) = if exponent != 0 {
        let mq = -Q_MIN + 1 - exponent as i32;
        let c = C_MIN | mantissa;
        // Integers below 2^53 are their own shortest digits.
        if 0 < mq && mq < P && (c >> mq) << mq == c {
            (c >> mq, 0)
        } else {
            to_decimal(-mq, c, 0)
        }
    } else {
        // Subnormal: Schubfach keeps two digits where one may do (it was
        // made for Java's rendering), so std's shortest digits, which
        // agree here (a subnormal's exact value has hundreds of digits,
        // so it is never halfway between two short decimals).
        return subnormal_digits(f64::from_bits(mantissa));
    };
    let (f, removed) = strip_zeros(f);
    (f, e + removed)
}

/// A subnormal's shortest digits, by `{:e}`.
#[cold]
fn subnormal_digits(v: f64) -> (u64, i32) {
    let text = format!("{v:e}");
    let (mantissa, exp) = text.split_once('e').expect("an exponent");
    let point = mantissa.find('.').map_or(0, |at| mantissa.len() - at - 1);
    let digits = mantissa.replace('.', "").parse().expect("digits");
    let exp: i32 = exp.parse().expect("an exponent");
    (digits, exp - point as i32)
}

/// c × 2^q (c × 2^q × 10^dk being the float) as its shortest digits, maybe
/// with trailing zeros.
fn to_decimal(q: i32, c: u64, dk: i32) -> (u64, i32) {
    const C_MIN: u64 = 1 << 52;
    const Q_MIN: i32 = -1074;
    let out = c & 1;
    let cb = c << 2;
    let cbr = cb + 2;
    // At a power of two (but the least), the interval below is half as
    // wide as above.
    let (cbl, k) = if c != C_MIN || q == Q_MIN {
        (cb - 2, flog10_pow2(q))
    } else {
        (cb - 1, flog10_three_quarters_pow2(q))
    };
    let h = q + flog2_pow10(-k) + 2;
    let (g1, g0) = F64_G[(k - K_MIN) as usize];
    let vb = round_to_odd(g1, g0, cb << h);
    let vbl = round_to_odd(g1, g0, cbl << h);
    let vbr = round_to_odd(g1, g0, cbr << h);
    let s = vb >> 2;
    if s >= 100 {
        // The one decimal a digit shorter that can be in the interval.
        let sp10 = s / 10 * 10;
        let tp10 = sp10 + 10;
        let upin = vbl + out <= sp10 << 2;
        let wpin = (tp10 << 2) + out <= vbr;
        if upin != wpin {
            return (if upin { sp10 } else { tp10 }, k);
        }
    }
    let t = s + 1;
    let uin = vbl + out <= s << 2;
    let win = (t << 2) + out <= vbr;
    if uin != win {
        return (if uin { s } else { t }, k + dk);
    }
    // Both in: the nearer, the even one if as near.
    let mid = (s + t) << 1;
    let f = if vb < mid || (vb == mid && s & 1 == 0) {
        s
    } else {
        t
    };
    (f, k + dk)
}

/// (m × factor) >> shift, for shift ≥ 32.
fn mul_shift32(m: u32, factor: u64, shift: i32) -> u32 {
    let lo = u64::from(m) * (factor & 0xffff_ffff);
    let hi = u64::from(m) * (factor >> 32);
    (((lo >> 32) + hi) >> (shift - 32)) as u32
}

/// The shortest digits of a finite, positive `f32` given as its fields.
pub(super) fn f32_digits(mantissa: u32, exponent: u32) -> (u64, i32) {
    const MANTISSA_BITS: i32 = 23;
    const BIAS: i32 = 127;
    const POW5_INV_BITS: i32 = 59;
    const POW5_BITS: i32 = 61;
    let (e2, m2) = if exponent == 0 {
        (1 - BIAS - MANTISSA_BITS - 2, mantissa)
    } else {
        (
            exponent as i32 - BIAS - MANTISSA_BITS - 2,
            (1u32 << MANTISSA_BITS) | mantissa,
        )
    };
    let accept_bounds = m2 & 1 == 0;
    let mv = 4 * m2;
    let mp = 4 * m2 + 2;
    let mm_shift = u32::from(mantissa != 0 || exponent <= 1);
    let mm = 4 * m2 - 1 - mm_shift;

    let (mut vr, mut vp, mut vm, e10);
    let (mut vm_trailing_zeros, mut vr_trailing_zeros) = (false, false);
    let mut last_removed = 0u32;
    if e2 >= 0 {
        let q = log10_pow2(e2);
        e10 = q as i32;
        let k = POW5_INV_BITS + pow5_bits(q as i32) - 1;
        let i = -e2 + q as i32 + k;
        let mul = F32_POW5_INV[q as usize];
        vr = mul_shift32(mv, mul, i);
        vp = mul_shift32(mp, mul, i);
        vm = mul_shift32(mm, mul, i);
        if q != 0 && (vp - 1) / 10 <= vm / 10 {
            // The loop below removes no digit: the one removed here is
            // needed for rounding.
            let l = POW5_INV_BITS + pow5_bits(q as i32 - 1) - 1;
            last_removed =
                mul_shift32(mv, F32_POW5_INV[q as usize - 1], -e2 + q as i32 - 1 + l) % 10;
        }
        if q <= 9 {
            if mv % 5 == 0 {
                vr_trailing_zeros = multiple_of_pow5(u64::from(mv), q);
            } else if accept_bounds {
                vm_trailing_zeros = multiple_of_pow5(u64::from(mm), q);
            } else {
                vp -= u32::from(multiple_of_pow5(u64::from(mp), q));
            }
        }
    } else {
        let q = log10_pow5(-e2);
        e10 = q as i32 + e2;
        let i = -e2 - q as i32;
        let k = pow5_bits(i) - POW5_BITS;
        let j = q as i32 - k;
        let mul = F32_POW5[i as usize];
        vr = mul_shift32(mv, mul, j);
        vp = mul_shift32(mp, mul, j);
        vm = mul_shift32(mm, mul, j);
        if q != 0 && (vp - 1) / 10 <= vm / 10 {
            let j = q as i32 - 1 - (pow5_bits(i + 1) - POW5_BITS);
            last_removed = mul_shift32(mv, F32_POW5[i as usize + 1], j) % 10;
        }
        if q <= 1 {
            vr_trailing_zeros = true;
            if accept_bounds {
                vm_trailing_zeros = mm_shift == 1;
            } else {
                vp -= 1;
            }
        } else if q < 31 {
            vr_trailing_zeros = multiple_of_pow2(u64::from(mv), q - 1);
        }
    }

    let mut removed = 0;
    let output = if vm_trailing_zeros || vr_trailing_zeros {
        while vp / 10 > vm / 10 {
            vm_trailing_zeros &= vm % 10 == 0;
            vr_trailing_zeros &= last_removed == 0;
            last_removed = vr % 10;
            vr /= 10;
            vp /= 10;
            vm /= 10;
            removed += 1;
        }
        if vm_trailing_zeros {
            while vm % 10 == 0 {
                vr_trailing_zeros &= last_removed == 0;
                last_removed = vr % 10;
                vr /= 10;
                vm /= 10;
                removed += 1;
            }
        }
        if vr_trailing_zeros && last_removed == 5 && vr % 2 == 0 {
            last_removed = 4;
        }
        vr + u32::from((vr == vm && (!accept_bounds || !vm_trailing_zeros)) || last_removed >= 5)
    } else {
        while vp / 10 > vm / 10 {
            last_removed = vr % 10;
            vr /= 10;
            vp /= 10;
            vm /= 10;
            removed += 1;
        }
        vr + u32::from(vr == vm || last_removed >= 5)
    };
    (u64::from(output), e10 + removed)
}
