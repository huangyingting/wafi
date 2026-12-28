//! How many bytes a body has left: a lower bound and, when known, an upper
//! one.

/// The remaining length of a body: at least `lower` bytes and, if `upper` is
/// known, at most that many. `lower == upper` is an exact length.
#[derive(Debug, Default, Clone, Copy)]
pub struct SizeHint {
    lower: u64,
    upper: Option<u64>,
}

impl SizeHint {
    /// No information: at least 0 bytes, no upper bound.
    #[inline]
    pub fn new() -> SizeHint {
        SizeHint::default()
    }

    /// Exactly `value` bytes.
    #[inline]
    pub fn with_exact(value: u64) -> SizeHint {
        SizeHint {
            lower: value,
            upper: Some(value),
        }
    }

    /// The lower bound.
    #[inline]
    pub fn lower(&self) -> u64 {
        self.lower
    }

    /// Sets the lower bound.
    ///
    /// # Panics
    /// If `value` is greater than the upper bound.
    #[inline]
    pub fn set_lower(&mut self, value: u64) {
        assert!(value <= self.upper.unwrap_or(u64::MAX));
        self.lower = value;
    }

    /// The upper bound, if known.
    #[inline]
    pub fn upper(&self) -> Option<u64> {
        self.upper
    }

    /// Sets the upper bound.
    ///
    /// # Panics
    /// If `value` is less than the lower bound.
    #[inline]
    pub fn set_upper(&mut self, value: u64) {
        assert!(value >= self.lower, "`value` is less than than `lower`");
        self.upper = Some(value);
    }

    /// The exact length, when both bounds agree.
    #[inline]
    pub fn exact(&self) -> Option<u64> {
        match self.upper {
            Some(upper) if upper == self.lower => Some(upper),
            _ => None,
        }
    }

    /// Sets both bounds to `value`.
    #[inline]
    pub fn set_exact(&mut self, value: u64) {
        self.lower = value;
        self.upper = Some(value);
    }
}

/// The hint of two bodies one after the other: the lower bounds added, the
/// upper ones too when both are known (arithmetic as `u64`'s `+`).
impl core::ops::Add for SizeHint {
    type Output = SizeHint;

    fn add(self, rhs: Self) -> Self::Output {
        let upper = match (self.upper, rhs.upper) {
            (Some(a), Some(b)) => Some(a + b),
            _ => None,
        };
        SizeHint {
            lower: self.lower + rhs.lower,
            upper,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SizeHint;

    #[test]
    fn bounds_and_exactness() {
        let mut h = SizeHint::new();
        assert_eq!((h.lower(), h.upper(), h.exact()), (0, None, None));
        h.set_upper(10);
        h.set_lower(4);
        assert_eq!((h.lower(), h.upper(), h.exact()), (4, Some(10), None));
        h.set_lower(10);
        assert_eq!(h.exact(), Some(10));
        h.set_exact(3);
        assert_eq!((h.lower(), h.upper()), (3, Some(3)));
        assert_eq!(SizeHint::with_exact(0).exact(), Some(0));
    }

    #[test]
    #[should_panic(expected = "`value` is less than than `lower`")]
    fn upper_below_lower_panics() {
        let mut h = SizeHint::with_exact(5);
        h.set_upper(4);
    }

    #[test]
    #[should_panic]
    fn lower_above_upper_panics() {
        let mut h = SizeHint::with_exact(5);
        h.set_lower(6);
    }

    #[test]
    fn addition() {
        let a = SizeHint::with_exact(3);
        let mut b = SizeHint::new();
        b.set_lower(2);
        let sum = a + b;
        assert_eq!((sum.lower(), sum.upper()), (5, None));
        let sum = a + SizeHint::with_exact(4);
        assert_eq!(sum.exact(), Some(7));
    }
}
