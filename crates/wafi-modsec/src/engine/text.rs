//! The texts a transaction keeps of its matches: the names of the variables
//! that matched and the values it copied. They go into an arena the
//! transaction takes from its thread's pool (`wafi_common::arena`) and are
//! dropped with it, instead of a `String` each; a reader that wants them
//! (the published records, `MATCHED_VARS`) reads them through it.

use wafi_common::arena::{ArenaPool, Moved, PooledText, Span, TextArena};

/// The most bytes of match texts a transaction keeps in its arena. Past it
/// a text is a `String` of its own, as before the arena: the budget bounds
/// what the arena grows to (and keeps for the thread), never what a rule
/// sees.
pub(crate) const TEXT_BUDGET: usize = 256 << 10;

/// A transaction's arena of match texts.
pub(crate) fn arena() -> PooledText {
    ArenaPool::take_text(TEXT_BUDGET)
}

/// A text of a match.
#[derive(Debug, Clone)]
pub(crate) enum Text {
    /// In the transaction's arena.
    At(Span),
    /// A scalar variable's name.
    Static(&'static str),
    /// Its own: past the arena's budget, or made before the arena.
    Own(String),
}

impl Default for Text {
    fn default() -> Self {
        Self::Static("")
    }
}

impl Text {
    /// `text`, in `texts` while it has room.
    pub(crate) fn copy(texts: &mut TextArena, text: &str) -> Self {
        texts
            .push(text)
            .map_or_else(|_| Self::Own(text.to_owned()), Self::At)
    }

    /// `parts` one after the other, in `texts` while it has room.
    pub(crate) fn concat(texts: &mut TextArena, parts: &[&str]) -> Self {
        texts
            .concat(parts)
            .map_or_else(|_| Self::Own(parts.concat()), Self::At)
    }

    /// The text; `texts` is the arena of the transaction that made it.
    #[inline]
    pub(crate) fn get<'a>(&'a self, texts: &'a TextArena) -> &'a str {
        match self {
            Self::At(span) => texts.get(*span),
            Self::Static(text) => text,
            Self::Own(text) => text,
        }
    }

    /// The text as a `String`.
    pub(crate) fn into_string(self, texts: &TextArena) -> String {
        match self {
            Self::Own(text) => text,
            text => text.get(texts).to_owned(),
        }
    }

    /// Where it is after its arena's texts were moved
    /// ([`TextArena::take_from`]).
    #[inline]
    pub(crate) fn moved(&mut self, moved: Moved) {
        if let Self::At(span) = self {
            *span = moved.span(*span);
        }
    }

    /// Made independent of `texts`, to outlive its transaction (a
    /// ruleset's prepared state).
    pub(crate) fn detach(&mut self, texts: &TextArena) {
        if let Self::At(span) = *self {
            *self = Self::Own(texts.get(span).to_owned());
        }
    }
}

/// `MATCHED_VARS` as a resolver reads them: names and values, in order.
#[derive(Clone, Copy)]
pub(crate) struct MatchedVars<'a> {
    list: &'a [(Text, Text)],
    texts: &'a TextArena,
}

impl<'a> MatchedVars<'a> {
    #[inline]
    pub(crate) fn new(list: &'a [(Text, Text)], texts: &'a TextArena) -> Self {
        Self { list, texts }
    }

    /// The last name and value.
    pub(crate) fn last(self) -> Option<(&'a str, &'a str)> {
        self.list
            .last()
            .map(|(name, value)| (name.get(self.texts), value.get(self.texts)))
    }

    /// The last value (`MATCHED_VAR`).
    #[inline]
    pub(crate) fn last_value(self) -> Option<&'a str> {
        self.list.last().map(|(_, value)| value.get(self.texts))
    }

    /// Every name and value, in order.
    pub(crate) fn iter(self) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.list
            .iter()
            .map(move |(name, value)| (name.get(self.texts), value.get(self.texts)))
    }
}
