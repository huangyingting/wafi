//! YAML 1.2 points where `wafi_common::yaml` read documents otherwise
//! than the specification (and serde_yaml/libyaml) do, found by
//! tools/compare's differential tests and reported 2026-12-25 (the
//! report: ~/wafi-work/reports/test-hardening.md) and fixed the same
//! day. Each test is the regression test for one. The last two were found
//! by the long fuzzing campaign.

use wafi_common::json;
use wafi_common::yaml::to_json;

fn read(text: &str) -> wafi_common::json::Value {
    to_json(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

/// Only space and tab are white space around a plain scalar (YAML's
/// s-white): a no-break space or an em space is part of the value.
#[test]
fn unicode_spaces_are_content() {
    assert_eq!(read("a: \u{a0}b\n"), json!({"a": "\u{a0}b"}));
    assert_eq!(read("a: b\u{a0}\n"), json!({"a": "b\u{a0}"}));
    assert_eq!(read("a: \u{2003}b\n"), json!({"a": "\u{2003}b"}));
    assert_eq!(read("\u{a0}\n"), json!("\u{a0}"));
}

/// A line of a block scalar holding only spaces past the content's
/// indentation is content.
#[test]
fn block_scalar_lines_of_spaces_are_content() {
    assert_eq!(read("k: |-\n  a\n    \n"), json!({"k": "a\n  "}));
    assert_eq!(read("k: |\n  a\n   \n"), json!({"k": "a\n \n"}));
}

/// Keep chomping keeps the final line breaks there are, no more.
#[test]
fn keep_chomping_adds_nothing() {
    assert_eq!(read("k: |+\n  a\n\n"), json!({"k": "a\n\n"}));
    assert_eq!(read("- |+\n  a\n\n"), json!(["a\n\n"]));
    assert_eq!(read("|+\n a\n\n"), json!("a\n\n"));
}

/// In a double-quoted scalar, an escaped line break then an empty
/// line is a line feed.
#[test]
fn escaped_break_then_empty_line() {
    assert_eq!(read("k: \"a\\\n\n b\"\n"), json!({"k": "a\nb"}));
    assert_eq!(read("k: \"a\\\n b\"\n"), json!({"k": "ab"}));
}

/// Plain scalars keep the spaces inside a line, in flow collections
/// too.
#[test]
fn flow_plain_scalars_keep_inner_spaces() {
    assert_eq!(read("k: [a  b]\n"), json!({"k": ["a  b"]}));
    assert_eq!(read("k: {x: a  b}\n"), json!({"k": {"x": "a  b"}}));
    assert_eq!(read("k: [a\tb]\n"), json!({"k": ["a\tb"]}));
}

/// A lone CR is a line break (b-char).
#[test]
fn lone_cr_breaks_lines() {
    assert_eq!(read("# c\ra: 1\n"), json!({"a": 1}));
    assert_eq!(read("a: 1\rb: 2\r"), json!({"a": 1, "b": 2}));
}

/// A plain scalar ends at a comment: a line after it does not
/// continue it.
#[test]
fn comment_ends_a_plain_scalar() {
    assert!(to_json("a: b # c\n  d\n").is_err());
    assert!(to_json("x # c\n  y\n").is_err());
}

/// A tab after the indentation is content in a block scalar, and
/// separation on a plain scalar's next line.
#[test]
fn tabs_after_indentation() {
    assert_eq!(read("k: |\n  a\n  \tb\n"), json!({"k": "a\n\tb\n"}));
    assert_eq!(read("k: |\n  a\n   \tb\n"), json!({"k": "a\n \tb\n"}));
    assert_eq!(read("k: a\n  \tb\n"), json!({"k": "a b"}));
}

/// Hex escapes are hex digits only (no sign).
#[test]
fn hex_escapes_take_no_sign() {
    for text in ["k: \"\\x+4\"\n", "k: \"\\u+041\"\n", "k: \"\\U+0000041\"\n"] {
        assert!(to_json(text).is_err(), "{text:?}");
    }
}

/// A standard tag on an empty node in a flow collection tags an
/// empty value; an anchor alone leaves it null.
#[test]
fn tagged_empty_nodes_in_flow() {
    assert!(to_json("k: {!!null : 1}\n").map_or(true, |v| v["k"].get("!!null").is_none()));
    assert_eq!(read("k: [!!str , a]\n"), json!({"k": ["", "a"]}));
    assert_eq!(read("k: [&a ]\n"), json!({"k": [null]}));
    assert_eq!(read("k: [&a , *a]\n"), json!({"k": [null, null]}));
}

/// A block scalar ending the document without a line break keeps none
/// (b-chomped-last: a line break, or the end of the input).
#[test]
fn block_scalar_at_the_end_without_a_line_break() {
    assert_eq!(read("a: |\n  x"), json!({"a": "x"}));
    assert_eq!(read("a: >\n  x"), json!({"a": "x"}));
    assert_eq!(read("a: |+\n  x"), json!({"a": "x"}));
    assert_eq!(read("- |\n  x"), json!(["x"]));
    assert_eq!(read("|\n x"), json!("x"));
    assert_eq!(read("a: |\n  x\n"), json!({"a": "x\n"}));
    // (A last line of spaces is an empty line: yaml-test-suite JEF9.)
    assert_eq!(read("a: |+\n  x\n  "), json!({"a": "x\n\n"}));
}

/// A node has at most one anchor and one tag; what follows them is no
/// plain scalar (`&` starts none).
#[test]
fn a_second_anchor_is_refused() {
    assert!(to_json("a: &x &y\n").is_err());
    assert!(to_json("a: &- &b c\n").is_err());
    assert!(to_json("a: !!str !!int 1\n").is_err());
    assert!(to_json("[&x &y a]").is_err());
}

/// Flow collections nest 128 deep, as compact block ones do (they took
/// two levels fewer), so a document read from block YAML reads back when
/// written as JSON, which is YAML flow.
#[test]
fn flow_nests_as_deep_as_block() {
    let compact = |n: usize| format!("{}x\n", "- ".repeat(n));
    let sequences = |n: usize| format!("{}x{}\n", "[".repeat(n), "]".repeat(n));
    let mappings = |n: usize| format!("{}x: 1{}\n", "{a: ".repeat(n - 1) + "{", "}".repeat(n));
    for (n, ok) in [(128, true), (129, false)] {
        for doc in [compact(n), sequences(n), mappings(n)] {
            assert_eq!(to_json(&doc).is_ok(), ok, "{n} levels: {}", &doc[..12]);
        }
        let under_key = (
            format!("k:\n  {}", compact(n - 1)),
            format!("k: {}", sequences(n - 1)),
        );
        assert_eq!(to_json(&under_key.0).is_ok(), ok);
        assert_eq!(to_json(&under_key.1).is_ok(), ok);
    }
    // The deepest block document, its scalar on a line of its own.
    let block: String = (0..127).map(|i| format!("{}-\n", "  ".repeat(i))).collect();
    let value = to_json(&format!("{block}{}x\n", "  ".repeat(127))).unwrap();
    assert_eq!(to_json(&value.to_string()).unwrap(), value);
}

/// Properties may be separated by a line break (s-separate), from each
/// other and from their node: a tag then an anchor so is one node's, two
/// anchors so are refused, as on one line.
#[test]
fn properties_over_a_line_break() {
    assert_eq!(read("a: !!str\n  &c x\n"), json!({"a": "x"}));
    assert!(to_json("a: &b\n  &c x\n").is_err());
    assert!(to_json("- &b\n  &c x\n").is_err());
    assert_eq!(
        read("a: &b\n  !!str x\nc: *b\n"),
        json!({"a": "x", "c": "x"})
    );
    assert_eq!(read("- !!str\n  |\n   x\n"), json!(["x\n"]));
    assert_eq!(read("a: !!str\n  123\n"), json!({"a": "123"}));
}

/// A byte order mark may start any line of the document's prefix (blank
/// and comment lines before its content, YAML 1.2 §9.1.1) and any line
/// after its end; there it is no content, and its line goes on as if it
/// started after it. Inside a document only quoted scalars may hold one
/// (§5.2): a key, a plain or block scalar or an anchor holding one is
/// refused. (Found by the differential fuzzing, 2026-12-30 and 31.)
#[test]
fn byte_order_marks_only_in_a_prefix_or_quoted() {
    // In the prefix, after blank and comment lines, perhaps several.
    assert_eq!(read("\n\u{feff}\n"), json::Value::Null);
    assert_eq!(read("\n\u{feff}a: 1\n"), json!({"a": 1}));
    assert_eq!(read("# c\n\u{feff}# d\n\n\u{feff}  - x\n"), json!(["x"]));
    assert_eq!(read("\u{feff}\u{feff}a"), json!("a"));
    assert_eq!(read("\n\u{feff}--- x\n"), json!("x"));
    assert!(to_json(" \n\n\n\n\u{feff}:").is_err());
    // After the document, before a next one that never comes.
    assert_eq!(read("a: 1\n...\n\u{feff}\n"), json!({"a": 1}));
    assert_eq!(read("a: 1\n\u{feff}# c\n"), json!({"a": 1}));
    assert!(to_json("a: 1\n\u{feff}---\nb: 2\n").is_err());
    // In quoted scalars, anywhere.
    assert_eq!(
        read("\"\u{feff}k\": '\u{feff}'\nb: \"x\n\u{feff}y\"\n"),
        json!({"\u{feff}k": "\u{feff}", "b": "x \u{feff}y"})
    );
    assert_eq!(
        read("{'\u{feff}': \"\u{feff}\"}"),
        json!({"\u{feff}": "\u{feff}"})
    );
    // Anywhere else inside a document.
    for doc in [
        "\u{ceff}:\n\u{feff}:",
        "a: 1\n\u{feff}b: 2\n",
        "a: 1\n\u{feff}\nb: 2\n",
        "a: \u{feff}\n",
        "a: x\u{feff}y\n",
        "a:\n  x\n  \u{feff}y\n",
        "k\u{feff}: 1\n",
        "  \u{feff}a\n",
        "- |\n  \u{feff}\n",
        "{a: \u{feff}}",
        "[\u{feff}a]",
        "? \u{feff}\n: 1\n",
        "a: &\u{feff} 1\nb: *\u{feff}\n",
        "%YAML 1.2\n\u{feff}---\na\n",
        "---\n\u{feff}a\n",
        "\n base: &b {b: [x, y]}\noth?\t\u{feff}:\n\n\u{feff}:",
    ] {
        assert!(to_json(doc).is_err(), "{doc:?}");
    }
}

/// An alias stands for the latest node with its anchor (§3.2.2.2), also
/// after the anchor was defined again and another anchor followed.
/// (serde_yaml 0.9.34 reads `*b` here as the `&i` node: the differential
/// fuzzing's input, 2026-12-30.)
#[test]
fn an_alias_follows_its_anchor_redefined() {
    let doc = read("base: &b {a: 1}\nlist:\n  -sp?\t: &b {a: 2}\nother: *b\nrist:\n  - &i\n");
    assert_eq!(doc["other"], json!({"a": 2}));
    assert_eq!(doc["list"], json!({"-sp?": {"a": 2}}));
}

/// In a flow mapping a key may run over lines, a double-quoted one too,
/// its value right after the `:` (§7.4.2: c-ns-flow-map-json-key-entry;
/// the single-line limit is for implicit keys of block mappings and of
/// pairs in flow sequences). libyaml refuses it.
#[test]
fn flow_mapping_keys_run_over_lines() {
    assert_eq!(
        read("            {\"b\n\nody\":\"x\"}\n"),
        json!({"b\nody": "x"})
    );
    assert_eq!(read("{\"a\n b\": c}"), json!({"a b": "c"}));
}

/// `!!float` takes what the core schema writes as a float (decimal, an
/// integer among them), not a hexadecimal or octal integer. (The
/// differential test, 2026-12-31: ours read `!!float 0o7` as 7.)
#[test]
fn float_tag_takes_decimal_only() {
    assert_eq!(
        read("a: !!float 7\nb: !!float 1.5\n"),
        json!({"a": 7, "b": 1.5})
    );
    assert!(to_json("!!float 0o7").is_err());
    assert!(to_json("!!float 0x1F").is_err());
    assert_eq!(read("!!int 0o7"), json!(7));
}

/// An anchored empty key before `:` in a flow sequence is a single-pair
/// mapping there, refused as such (not as a value starting with `:`).
#[test]
fn empty_anchored_key_in_flow_sequence() {
    let e = to_json("k: [&a : 1]\n").unwrap_err().to_string();
    assert!(
        e.contains("mappings inside flow sequences are not supported"),
        "{e}"
    );
    assert_eq!(read("[&a , *a]"), json!([null, null]));
}

/// A byte order mark starting a line after a top-level plain scalar ends
/// the document (a plain scalar cannot hold one, and a stream may go on
/// with one, §9.2 l-yaml-stream); libyaml reads it into the scalar.
#[test]
fn byte_order_mark_line_ends_a_top_level_scalar() {
    assert_eq!(read(" f\n\u{feff}"), json!("f"));
    assert_eq!(read(")\n\u{feff}\n\u{feff}"), json!(")"));
    assert!(to_json("f\n\u{feff}g").is_err());
}

/// `?` before white space in a flow sequence is an explicit key (§7.4.2),
/// so a single-pair mapping, refused as such; before another character it
/// starts a plain scalar (§7.3.3), as `:` does.
#[test]
fn explicit_key_in_flow_sequence() {
    for doc in ["ds: [?\tplain1400]\n", "[1,?\t 2]", "[? a]", "[?\n a]"] {
        let e = to_json(doc).unwrap_err().to_string();
        assert!(
            e.contains("mappings inside flow sequences are not supported"),
            "{doc:?}: {e}"
        );
    }
    assert_eq!(read("[?a, :b]"), json!(["?a", ":b"]));
    assert_eq!(read("k: [&a :94 1400]"), json!({"k": [":94 1400"]}));
}

/// `- &a k: v` anchors the key `k` (libyaml reads it so), which is not
/// supported: refused, not read as anchoring the mapping, nor the mapping
/// taken to be indented as its first key. (The differential test,
/// 2026-12-31: ours read a nested mapping as its parent's sibling.)
#[test]
fn properties_before_a_compact_collection_are_refused() {
    for doc in [
        "- &a input:\n     k: v\n",
        "- &a k: v\n- *a\n",
        "- !!map k: v\n",
        "- - &a k: v\n",
        "- &a - b\n",
    ] {
        let e = to_json(doc).unwrap_err().to_string();
        assert!(
            e.contains("anchors and tags on mapping keys are not supported"),
            "{doc:?}: {e}"
        );
    }
    assert_eq!(
        read("- &a\n  k: v\n- *a\n"),
        json!([{"k": "v"}, {"k": "v"}])
    );
    assert_eq!(read("- &a x\n- !!str 1\n- *a\n"), json!(["x", "1", "x"]));
}

/// An alias is the latest node with its anchor before it (§3.2.2.2): one
/// defined inside an anchored node comes after that node's. (The
/// differential fuzzing, 2026-12-31: ours gave the outer node.)
#[test]
fn an_anchor_inside_a_node_of_the_same_name_wins() {
    assert_eq!(read("a: &x {k: &x v}\nb: *x\n")["b"], json!("v"));
    assert_eq!(read("a: &x [&x 1, 2]\nb: *x\n")["b"], json!(1));
    assert_eq!(read("a: &x\n  k: &x v\nb: *x\n")["b"], json!("v"));
    assert_eq!(read("a: &x 1\nb: &x [*x]\nc: *x\n")["c"], json!([1]));
}

/// White space separates a node from its anchor and tag, so `![]` is no
/// tagged sequence (YAML 1.2 §6.9, s-separate; libyaml refuses it too).
#[test]
fn a_collection_needs_white_space_after_its_properties() {
    for doc in [
        "![]",
        "k: ![]",
        "k: &a[1]",
        "- !!str{a: 1}",
        "[![]]",
        "{k: &a{}}",
        "- &a[]",
    ] {
        assert!(to_json(doc).is_err(), "{doc:?}");
    }
    assert_eq!(read("k: ! []"), json!({"k": []}));
    assert_eq!(read("[&a , !!str, *a]"), json!([null, "", null]));
}

/// A second tag on the next line was read as part of the key or value
/// (`"!!str a"`); a key takes a standard scalar tag only, so an undefined
/// `!F!` handle is refused there as on a value.
#[test]
fn a_flow_node_s_properties_may_run_over_lines() {
    for doc in [
        "{!!str\n !!str a: 1}",
        "{!\n!a: 1}",
        "{? !!str\n !!str a: 1}",
        "{k: !!str\n !!str v}",
        "[&a\n &b v]",
        "{!F!x a: 1}",
        "{!foo a: 1}",
        "{!!binary a: 1}",
        "{!!map a: 1}",
        "{!e!% a: 1}",
        "{!<> a: 1}",
        "{!!\n a: 1}",
    ] {
        assert!(to_json(doc).is_err(), "{doc:?}");
    }
    assert_eq!(read("{!!str\n a: 1}"), json!({"a": 1}));
    assert_eq!(
        read("{! a: 1, !!str b: 2, !!int 3: 4}"),
        json!({"a": 1, "b": 2, "3": 4})
    );
    assert_eq!(read("[!!str\n # c\n &x 1, *x]"), json!(["1", "1"]));
}

/// A block sequence under a key may stand at the key's indentation with its
/// anchor or tag on a line of its own, further in (§8.2.3: seq-space). The
/// reader took the sequence for the next entry of the mapping.
#[test]
fn properties_on_their_own_line_before_a_sequence_at_the_key_s_indentation() {
    assert_eq!(
        read("key:\n  &a\n- x\nb: *a\n"),
        json!({"key": ["x"], "b": ["x"]})
    );
    assert_eq!(
        read("key:\n  &a\n  !!seq\n- x\nz: 1\n"),
        json!({"key": ["x"], "z": 1})
    );
    assert_eq!(
        read("a:\n  b:\n    &s\n  - 1\n  c: *s\n"),
        json!({"a": {"b": [1], "c": [1]}})
    );
    assert_eq!(read("- k:\n    &a\n  - x\n"), json!([{"k": ["x"]}]));
    assert_eq!(read("key:\n  &a\nb: 2\n"), json!({"key": null, "b": 2}));
    assert_eq!(read("key:\n  &a\n  x: 1\n"), json!({"key": {"x": 1}}));
    assert_eq!(read("-\n  &a\n- x\n"), json!([null, "x"]));
    for doc in [
        "key:\n&a\n- x\n",
        "key:\n  &a b: 1\n",
        "key:\n  &a\n  &b\n- x\n",
        "key:\n  &a *a\n",
    ] {
        assert!(to_json(doc).is_err(), "{doc:?}");
    }
}
