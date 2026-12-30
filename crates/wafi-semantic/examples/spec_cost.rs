//! Instructions per value of the declarative pilot against the hand-written
//! `ldap` and `xpath` analysers (docs/semantic-declarative-engine.md §7).
//! Run under callgrind with 1 and 2 passes; the difference over the number of
//! values is the cost per value without the loading:
//!
//!   valgrind --tool=callgrind spec_cost <old|new|profile|presence> <values.bin> <passes> [max]
//!
//! `values.bin` holds values as a 4-byte little-endian length and the bytes.
//! `new` judges both languages together (one gate and one literal scan,
//! `declarative::inspect_all`); `new-apart`, `new-ldap` and `new-xpath` each
//! language on its own. `old` and `new` exclude the per-value prefilter pass (`profile`, a
//! `ByteProfile`; `presence`, a `Presence`), which the engine computes once
//! and shares across languages; those two modes measure it alone.

use std::hint::black_box;

use wafi_semantic::declarative::{LDAP, Presence, XPATH, inspect_all};
use wafi_semantic::profile::ByteProfile;

fn load(path: &str, max: usize) -> Vec<Vec<u8>> {
    let data = std::fs::read(path).expect("values file");
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= data.len() && out.len() < max {
        let n = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        i += 4;
        out.push(data[i..i + n].to_vec());
        i += n;
    }
    out
}

#[inline(never)]
fn pass_old(values: &[Vec<u8>], profiles: &[ByteProfile]) -> usize {
    let mut hits = 0;
    for (v, p) in values.iter().zip(profiles) {
        hits += wafi_semantic::ldap::inspect_with_profile(v, p)
            .finding
            .is_some() as usize;
        hits += wafi_semantic::xpath::inspect_with_profile(v, p)
            .finding
            .is_some() as usize;
    }
    hits
}

#[inline(never)]
fn pass_new(values: &[Vec<u8>], presences: &[Presence]) -> usize {
    let mut hits = 0;
    for (v, p) in values.iter().zip(presences) {
        inspect_all(v, p, |_, o| hits += o.finding.is_some() as usize);
    }
    hits
}

/// Each language on its own (its own gate and literal scan).
#[inline(never)]
fn pass_new_apart(values: &[Vec<u8>], presences: &[Presence]) -> usize {
    let mut hits = 0;
    for (v, p) in values.iter().zip(presences) {
        hits += LDAP.inspect_with_presence(v, p).finding.is_some() as usize;
        hits += XPATH.inspect_with_presence(v, p).finding.is_some() as usize;
    }
    hits
}

#[inline(never)]
fn pass_profile(values: &[Vec<u8>]) -> usize {
    values
        .iter()
        .map(|v| black_box(ByteProfile::of(v)).len)
        .sum()
}

#[inline(never)]
fn pass_presence(values: &[Vec<u8>]) -> usize {
    values
        .iter()
        .map(|v| black_box(Presence::of(v)) != Presence::default())
        .filter(|&x| x)
        .count()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args[1].as_str();
    if mode == "prefilter" {
        for a in [&LDAP, &XPATH] {
            let (dfa, prog) = a.spec().sizes();
            println!(
                "{}: lexer over-scan {} bytes, {} lexer states, {} pattern states",
                a.spec().name(),
                a.spec().overscan(),
                dfa,
                prog
            );
            for l in a.spec().prefilter_summary() {
                println!("{} {l}", a.spec().name());
            }
        }
        return;
    }
    if mode == "stats" {
        // How often each context's derived prefilter passes, and the bytes
        // of the values that pass.
        let values = load(
            &args[2],
            args.get(3)
                .and_then(|m| m.parse().ok())
                .unwrap_or(usize::MAX),
        );
        let total: usize = values.iter().map(Vec::len).sum();
        println!("{} values, {} bytes", values.len(), total);
        for a in [&LDAP, &XPATH] {
            let spec = a.spec();
            let mut n = std::collections::BTreeMap::<String, (usize, usize)>::new();
            for v in &values {
                let lit = std::env::var_os("LITS").is_some();
                let passing = if lit {
                    spec.contexts_passing_literals(v)
                } else {
                    spec.contexts_passing(&Presence::of(v))
                };
                for (c, ok) in passing {
                    let e = n.entry(c.to_string()).or_default();
                    if ok {
                        e.0 += 1;
                        e.1 += v.len();
                    }
                }
            }
            for (c, (k, b)) in n {
                println!("{} {c}: {k} values pass, {b} bytes", spec.name());
            }
        }
        return;
    }
    if mode == "explain" || mode == "explain-set" {
        // The pilot's findings on each value, with the matched bytes; with
        // `explain-set`, from `inspect_all` (both languages together).
        for v in load(&args[2], usize::MAX) {
            let mut outs = Vec::new();
            if mode == "explain" {
                outs.extend([&LDAP, &XPATH].map(|a| a.inspect(&v)));
            } else {
                inspect_all(&v, &Presence::of(&v), |_, o| outs.push(o));
            }
            for o in outs {
                if let Some(f) = o.finding {
                    let snip = String::from_utf8_lossy(&v[f.span.clone()]);
                    println!(
                        "{:?} {} {} [{}] {:?}",
                        f.tier,
                        f.construct,
                        f.context,
                        f.span.len(),
                        snip.chars().take(160).collect::<String>()
                    );
                }
            }
        }
        return;
    }
    let values = load(
        &args[2],
        args.get(4)
            .and_then(|m| m.parse().ok())
            .unwrap_or(usize::MAX),
    );
    let passes: usize = args[3].parse().expect("passes");
    let profiles: Vec<ByteProfile> = values.iter().map(|v| ByteProfile::of(v)).collect();
    let presences: Vec<Presence> = values.iter().map(|v| Presence::of(v)).collect();
    // Warm: compile the specs and size the scratch buffers outside the passes.
    pass_new(&values[..values.len().min(64)], &presences);
    let mut hits = 0;
    for _ in 0..passes {
        hits += match mode {
            "old" => pass_old(black_box(&values), &profiles),
            "new" => pass_new(black_box(&values), &presences),
            "new-apart" => pass_new_apart(black_box(&values), &presences),
            "profile" => pass_profile(black_box(&values)),
            "presence" => pass_presence(black_box(&values)),
            "old-ldap" => values
                .iter()
                .zip(&profiles)
                .filter(|(v, p)| {
                    wafi_semantic::ldap::inspect_with_profile(v, p)
                        .finding
                        .is_some()
                })
                .count(),
            "old-xpath" => values
                .iter()
                .zip(&profiles)
                .filter(|(v, p)| {
                    wafi_semantic::xpath::inspect_with_profile(v, p)
                        .finding
                        .is_some()
                })
                .count(),
            "new-ldap" => values
                .iter()
                .zip(&presences)
                .filter(|(v, p)| LDAP.inspect_with_presence(v, p).finding.is_some())
                .count(),
            "new-xpath" => values
                .iter()
                .zip(&presences)
                .filter(|(v, p)| XPATH.inspect_with_presence(v, p).finding.is_some())
                .count(),
            _ => panic!("mode: old|new|profile|presence"),
        };
    }
    println!(
        "{mode}: {} values, {hits} hits over {passes} passes",
        values.len()
    );
}
