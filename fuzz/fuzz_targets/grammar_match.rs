//! The shipped wafi-grammar specs (wafi-semantic's declarative LDAP and
//! XPath) on any bytes. No panic, no hang; a span lies in the input; the
//! derived prefilters never change a verdict; a finding behind a little
//! harmless padding stays a finding (or the inspection says it is
//! incomplete) behind a lot of it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_semantic::declarative::{LDAP, Presence, XPATH, inspect_all};

fuzz_target!(|data: &[u8]| {
    // Both languages together (one gate, one literal scan) find what each
    // finds alone without its prefilters and token DFA.
    let mut together = Vec::new();
    inspect_all(data, &Presence::of(data), |_, o| {
        if let Some(f) = o.finding {
            together.push((f.construct, f.context, f.span));
        }
    });
    let mut alone = Vec::new();
    for a in [&LDAP, &XPATH] {
        let mut s = wafi_grammar::Scratch::default();
        if let Some(m) = a.spec().inspect_unfiltered(data, &mut s).best {
            alone.push((m.construct, m.context, m.span));
        }
    }
    assert_eq!(together, alone, "languages together judged differently");
    for a in [&LDAP, &XPATH] {
        let spec = a.spec();
        let mut s = wafi_grammar::Scratch::default();
        let filtered = spec.inspect(data, &Presence::of(data), &mut s).best;
        let all = spec.inspect_unfiltered(data, &mut s).best;
        assert_eq!(filtered, all, "the derived prefilters changed a verdict");
        let Some(m) = filtered else { continue };
        assert!(m.span.start < m.span.end && m.span.end <= data.len());
        // As in wafi-semantic's tests/it/budget_and_exemption_invariants.rs: a
        // value still found behind a short run of padding stays found (or
        // incomplete) behind a long one. (A rule anchored at the value's
        // start, a scanner probe, is no longer that probe behind any padding.)
        let pad = b"lorem ipsum ";
        let mut short = pad.repeat(2);
        short.extend_from_slice(data);
        if a.inspect(&short).finding.is_none() {
            continue;
        }
        let mut long = pad.repeat(64);
        long.extend_from_slice(data);
        let out = a.inspect(&long);
        assert!(
            out.finding.is_some() || out.incomplete.is_some(),
            "padding hid a finding: {m:?}"
        );
    }
});
