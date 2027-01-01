//! JSON values and their serde (de)serialization, for the LLM API's
//! request and response bodies and streams: [`Value`], [`Map`] (members
//! in key order) and [`Number`] (an unsigned or negative integer, or a
//! finite float), the [`json!`](crate::json!) macro, reading
//! ([`from_str`], [`from_slice`]), writing ([`to_string`], [`to_vec`],
//! indented with [`to_string_pretty`]) and converting ([`to_value`],
//! [`from_value`]).
//!
//! Text is written compact, keys in order, floats in their shortest
//! round-trip digits (`1.5`, `100.0`, `1e-7`, `1.2e+16`), non-finite
//! floats as `null`. Numbers with a fraction or an exponent are read
//! correctly rounded. Typed reads (`from_str::<T>` for a `T` other than
//! `Value`) go straight from the text.

mod de;
mod float;
mod float_tables;
mod read;
mod ser;
mod text;
mod value;

pub use de::from_value;
pub use read::{
    Category, Error, from_slice, from_slice_seed, from_slice_unique, from_str, from_str_many,
    from_str_unique,
};
pub use ser::{to_string, to_string_pretty, to_value, to_vec, to_vec_pretty, to_writer};

/// A float as `ryu` writes it (what `serde_urlencoded` sends): the JSON
/// writer's digits without the `+` of an exponent, `NaN` and `inf` by name.
pub(crate) fn ryu_f64(v: f64) -> String {
    if v.is_finite() {
        ser::format_f64(v).replace("e+", "e")
    } else {
        v.to_string()
    }
}

/// [`ryu_f64`] for an `f32`.
pub(crate) fn ryu_f32(v: f32) -> String {
    if v.is_finite() {
        ser::format_f32(v).replace("e+", "e")
    } else {
        v.to_string()
    }
}
pub use value::{Map, Number, Value};

/// Builds a [`Value`] from JSON-like syntax: `null`, arrays, objects with string-literal or `(expression)` keys, and
/// any expression that serializes.
#[macro_export]
macro_rules! json {
    (null) => {
        $crate::json::Value::Null
    };
    ([]) => {
        $crate::json::Value::Array(::std::vec::Vec::new())
    };
    ([ $($tt:tt)+ ]) => {
        $crate::json::Value::Array($crate::json!(@array [] $($tt)+))
    };
    ({}) => {
        $crate::json::Value::Object($crate::json::Map::new())
    };
    ({ $($tt:tt)+ }) => {{
        let mut object = $crate::json::Map::new();
        $crate::json!(@object object $($tt)+);
        $crate::json::Value::Object(object)
    }};

    // Arrays: the elements so far, then what is left.
    (@array [$($done:expr,)*]) => {
        ::std::vec![$($done,)*]
    };
    (@array [$($done:expr,)*] null $(, $($rest:tt)*)?) => {
        $crate::json!(@array [$($done,)* $crate::json!(null),] $($($rest)*)?)
    };
    (@array [$($done:expr,)*] [$($inner:tt)*] $(, $($rest:tt)*)?) => {
        $crate::json!(@array [$($done,)* $crate::json!([$($inner)*]),] $($($rest)*)?)
    };
    (@array [$($done:expr,)*] {$($inner:tt)*} $(, $($rest:tt)*)?) => {
        $crate::json!(@array [$($done,)* $crate::json!({$($inner)*}),] $($($rest)*)?)
    };
    (@array [$($done:expr,)*] $next:expr , $($rest:tt)*) => {
        $crate::json!(@array [$($done,)* $crate::json!($next),] $($rest)*)
    };
    (@array [$($done:expr,)*] $last:expr) => {
        $crate::json!(@array [$($done,)* $crate::json!($last),])
    };

    // Objects: a key (a literal, a variable, or an expression in
    // parentheses), a colon, a value, and what is left.
    (@object $object:ident) => {};
    (@object $object:ident $key:literal : $($rest:tt)*) => {
        $crate::json!(@value $object ($key) $($rest)*);
    };
    (@object $object:ident ($key:expr) : $($rest:tt)*) => {
        $crate::json!(@value $object ($key) $($rest)*);
    };
    (@object $object:ident $key:ident : $($rest:tt)*) => {
        $crate::json!(@value $object ($key) $($rest)*);
    };
    (@value $object:ident ($key:expr) null $(, $($rest:tt)*)?) => {
        $object.insert(::std::string::String::from($key), $crate::json!(null));
        $crate::json!(@object $object $($($rest)*)?);
    };
    (@value $object:ident ($key:expr) [$($inner:tt)*] $(, $($rest:tt)*)?) => {
        $object.insert(::std::string::String::from($key), $crate::json!([$($inner)*]));
        $crate::json!(@object $object $($($rest)*)?);
    };
    (@value $object:ident ($key:expr) {$($inner:tt)*} $(, $($rest:tt)*)?) => {
        $object.insert(::std::string::String::from($key), $crate::json!({$($inner)*}));
        $crate::json!(@object $object $($($rest)*)?);
    };
    (@value $object:ident ($key:expr) $value:expr , $($rest:tt)*) => {
        $object.insert(::std::string::String::from($key), $crate::json!($value));
        $crate::json!(@object $object $($rest)*);
    };
    (@value $object:ident ($key:expr) $value:expr) => {
        $object.insert(::std::string::String::from($key), $crate::json!($value));
    };

    // Anything else: an expression, serialized.
    ($other:expr) => {
        $crate::json::to_value(&$other).expect("json!: the value serializes")
    };
}

#[cfg(test)]
mod tests;
