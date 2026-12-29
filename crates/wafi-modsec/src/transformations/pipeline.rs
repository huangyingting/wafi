//! Transformation pipeline.

use super::{create_transformation_with_unicode_map, Transformation, UnicodeMap};
use crate::error::Result;
use std::borrow::Cow;
use std::sync::Arc;

/// A pipeline of transformations to apply in sequence.
#[derive(Clone)]
pub struct TransformationPipeline {
    transformations: Vec<Arc<dyn Transformation>>,
    /// The unicode map `t:urlDecodeUni` consults, by address; 0 for none.
    unicode_map: usize,
    /// The number the ruleset gave the chain: equal for equal chains, 0 for
    /// one no ruleset numbered.
    id: u32,
    /// Every byte one of the transformations reacts to
    /// (`Transformation::reacts_to`), if each tells: a value holding none of
    /// them is left as it is by the whole chain.
    triggers: Option<crate::bytes::ByteSet>,
    /// Each transformation's trigger bytes and key ([`ChainStep`]), kept so
    /// that a text is checked against them without a call each.
    steps: Vec<ChainStep>,
}

/// What the value cache (`engine::values`) reads of a transformation of a
/// chain as it takes it a step at a time.
#[derive(Clone, Copy)]
pub(crate) struct ChainStep {
    /// The bytes it reacts to (`Transformation::reacts_to`), if it tells.
    pub(crate) reacts: Option<&'static crate::bytes::ByteSet>,
    /// What tells it from another transformation, as
    /// [`TransformationPipeline::identity`] does: the address of its name,
    /// and the unicode map it consults (`t:urlDecodeUni`'s; 0 for none and
    /// for every other transformation).
    pub(crate) key: (usize, usize),
}

impl ChainStep {
    fn of(transformation: &dyn Transformation, unicode_map: usize) -> Self {
        let name = transformation.name();
        let map = match name == "urlDecodeUni" {
            true => unicode_map,
            false => 0,
        };
        Self {
            reacts: transformation.reacts_to(),
            key: (name.as_ptr() as usize, map),
        }
    }
}

/// The bytes any of `transformations` reacts to, if each tells.
fn triggers(transformations: &[Arc<dyn Transformation>]) -> Option<crate::bytes::ByteSet> {
    transformations.iter().try_fold([0u64; 4], |mut all, t| {
        for (word, set) in all.iter_mut().zip(t.reacts_to()?) {
            *word |= set;
        }
        Some(all)
    })
}

impl TransformationPipeline {
    /// Create an empty pipeline.
    pub fn new() -> Self {
        Self {
            transformations: Vec::new(),
            unicode_map: 0,
            id: 0,
            triggers: Some([0; 4]),
            steps: Vec::new(),
        }
    }

    /// The number the ruleset gave this chain, the same for every rule with
    /// the same transformations; 0 if it has none.
    #[inline]
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn set_id(&mut self, id: u32) {
        self.id = id;
    }

    /// What tells this chain from another: the transformations' names, and
    /// the unicode map `t:urlDecodeUni` consults.
    pub(crate) fn identity(&self) -> (Vec<&'static str>, usize) {
        self.prefix_identity(self.transformations.len())
    }

    /// [`identity`](Self::identity) of the chain of the first `len`
    /// transformations.
    pub(crate) fn prefix_identity(&self, len: usize) -> (Vec<&'static str>, usize) {
        (
            self.transformations[..len]
                .iter()
                .map(|t| t.name())
                .collect(),
            self.unicode_map,
        )
    }

    /// The chain of the first `len` transformations, unnumbered.
    pub(crate) fn prefix(&self, len: usize) -> Self {
        Self {
            transformations: self.transformations[..len].to_vec(),
            unicode_map: self.unicode_map,
            id: 0,
            triggers: triggers(&self.transformations[..len]),
            steps: self.steps[..len].to_vec(),
        }
    }

    /// The transformations, in order.
    pub(crate) fn transformations(&self) -> impl Iterator<Item = &dyn Transformation> {
        self.transformations.iter().map(|t| &**t)
    }

    /// The transformations, in order, each with its [`ChainStep`].
    #[inline]
    pub(crate) fn steps(&self) -> impl Iterator<Item = (&dyn Transformation, ChainStep)> {
        self.transformations
            .iter()
            .zip(&self.steps)
            .map(|(t, &stage)| (&**t, stage))
    }

    /// The names of the transformations, in order.
    pub(crate) fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.transformations.iter().map(|t| t.name())
    }

    /// Create a pipeline from transformation names.
    pub fn from_names(names: &[String]) -> Result<Self> {
        Self::from_names_with_unicode_map(names, None)
    }

    /// Create a pipeline from transformation names, `t:urlDecodeUni`
    /// consulting `unicode_map` when there is one.
    pub(crate) fn from_names_with_unicode_map(
        names: &[String],
        unicode_map: Option<&Arc<UnicodeMap>>,
    ) -> Result<Self> {
        let mut transformations = Vec::new();
        let mut uses_map = false;

        for name in names {
            // Handle "none" specially - it clears the pipeline
            if name.eq_ignore_ascii_case("none") {
                transformations.clear();
                continue;
            }

            uses_map |= name.eq_ignore_ascii_case("urlDecodeUni");
            let t = create_transformation_with_unicode_map(name, unicode_map)?;
            transformations.push(t);
        }

        let unicode_map = unicode_map
            .filter(|_| uses_map)
            .map_or(0, |map| Arc::as_ptr(map) as usize);
        Ok(Self {
            triggers: triggers(&transformations),
            steps: transformations
                .iter()
                .map(|t| ChainStep::of(&**t, unicode_map))
                .collect(),
            transformations,
            unicode_map,
            id: 0,
        })
    }

    /// Add a transformation to the pipeline.
    pub fn add(&mut self, transformation: Arc<dyn Transformation>) {
        self.steps
            .push(ChainStep::of(&*transformation, self.unicode_map));
        self.transformations.push(transformation);
        // Another chain now, which no ruleset numbered.
        self.id = 0;
        self.triggers = triggers(&self.transformations);
    }

    /// Apply all transformations in sequence.
    pub fn apply<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.transformations.is_empty() {
            return Cow::Borrowed(input);
        }

        let mut current: Cow<str> = Cow::Borrowed(input);

        for t in &self.transformations {
            // Most values contain nothing a given transformation reacts to.
            // One that can tell so from a scan is not run: running it would
            // build the same text again only to find it equal.
            if t.leaves_unchanged(&current) {
                continue;
            }
            current = match current {
                Cow::Borrowed(s) => t.transform(s),
                Cow::Owned(s) => {
                    let transformed = t.transform(&s);
                    match transformed {
                        Cow::Borrowed(_) => Cow::Owned(s),
                        Cow::Owned(new) => Cow::Owned(new),
                    }
                }
            };
        }

        current
    }

    /// Whether the chain leaves a value whose bytes have `profile` as it is,
    /// known from its trigger bytes alone (none of them in the value).
    #[inline]
    pub(crate) fn leaves_profile(&self, profile: &crate::bytes::Profile) -> bool {
        self.triggers.is_some_and(|set| !profile.holds_any(&set))
    }

    /// [`apply`](Self::apply) to a value whose bytes have `profile`, its
    /// text written into `out`: whether the chain changed the value, which
    /// `out` then holds. While the value is unchanged, a transformation none
    /// of whose trigger bytes (`Transformation::reacts_to`) the profile holds
    /// is passed over without a scan, and the chain at once when that is so
    /// of all of them. `scratch` is room for the text of one transformation
    /// while the one before it is read; both keep their capacity for the
    /// next value.
    pub(crate) fn apply_profiled_into(
        &self,
        input: &str,
        profile: &crate::bytes::Profile,
        out: &mut String,
        scratch: &mut String,
    ) -> bool {
        out.clear();
        if self.leaves_profile(profile) {
            return false;
        }
        // Whether `out` holds the text so far, else it is `input`.
        let mut changed = false;
        for t in &self.transformations {
            let current = if changed { out.as_str() } else { input };
            if !changed && t.reacts_to().is_some_and(|set| !profile.holds_any(set)) {
                continue;
            }
            if t.leaves_unchanged(current) {
                continue;
            }
            scratch.clear();
            // A text made again as it was is the value still, whose profile
            // the transformations after go on reading.
            if !t.transform_into(current, scratch) || !changed && scratch == input {
                continue;
            }
            std::mem::swap(out, scratch);
            changed = true;
        }
        changed
    }

    /// The value at each stage `multiMatch` runs the operator on, as
    /// ModSecurity runs it: the value before any transformation, then after
    /// each transformation that changed it.
    pub fn stages(&self, input: &str) -> Vec<String> {
        let mut out = vec![input.to_string()];
        for t in &self.transformations {
            let last = out.last().expect("one stage at least");
            if let Cow::Owned(next) = t.transform(last) {
                if next != *last {
                    out.push(next);
                }
            }
        }
        out
    }

    /// Visit the input and each distinct consecutive stage until the callback
    /// accepts one. The returned value is the stage that produced the result.
    pub(crate) fn find_stage<'a, T>(
        &self,
        input: &'a str,
        mut visit: impl FnMut(&str) -> Option<T>,
    ) -> Option<(Cow<'a, str>, T)> {
        let mut stage = Cow::Borrowed(input);
        if let Some(result) = visit(&stage) {
            return Some((stage, result));
        }
        for transformation in &self.transformations {
            if transformation.leaves_unchanged(&stage) {
                continue;
            }
            if let Cow::Owned(next) = transformation.transform(&stage) {
                if next != *stage {
                    stage = Cow::Owned(next);
                    if let Some(result) = visit(&stage) {
                        return Some((stage, result));
                    }
                }
            }
        }
        None
    }

    /// Check if the pipeline is empty.
    pub fn is_empty(&self) -> bool {
        self.transformations.is_empty()
    }

    /// Get the number of transformations.
    pub fn len(&self) -> usize {
        self.transformations.len()
    }
}

impl Default for TransformationPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for TransformationPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransformationPipeline")
            .field(
                "transformations",
                &self
                    .transformations
                    .iter()
                    .map(|t| t.name())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_pipeline() {
        let pipeline = TransformationPipeline::new();
        assert_eq!(pipeline.apply("hello"), "hello");
    }

    #[test]
    fn test_single_transformation() {
        let pipeline = TransformationPipeline::from_names(&["lowercase".to_string()]).unwrap();
        assert_eq!(pipeline.apply("HELLO"), "hello");
    }

    #[test]
    fn test_multiple_transformations() {
        let pipeline =
            TransformationPipeline::from_names(&["urlDecode".to_string(), "lowercase".to_string()])
                .unwrap();
        assert_eq!(pipeline.apply("HELLO%20WORLD"), "hello world");
    }

    #[test]
    fn test_none_clears_pipeline() {
        let pipeline = TransformationPipeline::from_names(&[
            "lowercase".to_string(),
            "none".to_string(),
            "uppercase".to_string(),
        ])
        .unwrap();
        // Only uppercase should be applied
        assert_eq!(pipeline.apply("hello"), "HELLO");
    }
}
