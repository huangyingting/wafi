//! Header names, values and maps against the `http` crate (1.x) they
//! replace: random inputs through both, every observable result compared.

use bytes::Bytes;
use http_orig as orig;
use wafi_http_types::header as ours;

/// xorshift64*: deterministic inputs without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

/// Bytes biased to the interesting ones: token characters, case, and the
/// boundaries of what names and values allow.
fn random_bytes(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    let specials = [
        0u8, b'\t', b'\n', b'\r', b' ', b'"', b'(', b':', b'@', b'\\', 0x7f, 0x80, 0xc3, 0xff,
        b'-', b'_', b'.', b'~', b'!', b'|',
    ];
    (0..len)
        .map(|_| match rng.below(4) {
            0 => *rng.pick(&specials),
            1 => b'A' + rng.below(26) as u8,
            2 => b'a' + rng.below(26) as u8,
            _ => rng.below(256) as u8,
        })
        .collect()
}

#[test]
fn names_parse_as_http_parses_them() {
    let mut rng = Rng(0x5eed_1234_5678_9abc);
    let standard: Vec<&str> = [
        "host",
        "content-type",
        "x-forwarded-for",
        "sec-websocket-key",
        "set-cookie",
        "te",
        "server",
        "last-modified",
        "etag",
        "accept-ranges",
        "dnt",
        "via",
        "www-authenticate",
        "if-modified-since",
        "x-xss-protection",
        "content-security-policy-report-only",
    ]
    .to_vec();
    for i in 0..200_000 {
        let input = if i % 10 == 0 {
            let s = rng.pick(&standard).to_string();
            if rng.below(2) == 0 {
                s.to_ascii_uppercase().into_bytes()
            } else {
                s.into_bytes()
            }
        } else if i % 10 == 1 {
            // A standard name in mixed case, one byte changed half the time
            // (the any-case table must find exactly the standard names).
            let mut s: Vec<u8> = rng
                .pick(&standard)
                .bytes()
                .map(|b| {
                    if rng.below(2) == 0 {
                        b.to_ascii_uppercase()
                    } else {
                        b
                    }
                })
                .collect();
            if rng.below(2) == 0 {
                let at = rng.below(s.len());
                s[at] = rng.below(256) as u8;
            }
            s
        } else {
            random_bytes(&mut rng, if i % 1000 == 0 { 70_000 } else { 80 })
        };
        let a = ours::HeaderName::from_bytes(&input);
        let b = orig::header::HeaderName::from_bytes(&input);
        assert_eq!(a.is_ok(), b.is_ok(), "from_bytes {input:?}");
        if let (Ok(a), Ok(b)) = (&a, &b) {
            assert_eq!(a.as_str(), b.as_str());
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            assert_eq!(a.to_string(), b.to_string());
        }
        let a = ours::HeaderName::from_lowercase(&input);
        let b = orig::header::HeaderName::from_lowercase(&input);
        assert_eq!(a.is_ok(), b.is_ok(), "from_lowercase {input:?}");
        if let (Ok(a), Ok(b)) = (&a, &b) {
            assert_eq!(a.as_str(), b.as_str());
        }
        if let Ok(text) = std::str::from_utf8(&input) {
            let a: Result<ours::HeaderName, _> = text.parse();
            let b: Result<orig::header::HeaderName, _> = text.parse();
            assert_eq!(a.is_ok(), b.is_ok());
            if let (Ok(a), Ok(b)) = (&a, &b) {
                // Comparison with text ignores case in both.
                let upper = text.to_ascii_uppercase();
                assert_eq!(*a == *upper.as_str(), *b == *upper.as_str());
            }
        }
    }
}

#[test]
fn static_names_panic_as_http_does() {
    let mut rng = Rng(42);
    for i in 0..20_000 {
        let input = if i % 3 == 0 {
            "Content-Type".to_string()
        } else {
            String::from_utf8_lossy(&random_bytes(&mut rng, 12)).into_owned()
        };
        let leaked: &'static str = Box::leak(input.into_boxed_str());
        let a =
            std::panic::catch_unwind(|| ours::HeaderName::from_static(leaked).as_str().to_owned());
        let b = std::panic::catch_unwind(|| {
            orig::header::HeaderName::from_static(leaked)
                .as_str()
                .to_owned()
        });
        assert_eq!(a.is_ok(), b.is_ok(), "{leaked:?}");
        if let (Ok(a), Ok(b)) = (a, b) {
            assert_eq!(a, b);
        }
        let a =
            std::panic::catch_unwind(|| ours::HeaderValue::from_static(leaked).as_bytes().to_vec());
        let b =
            std::panic::catch_unwind(|| orig::HeaderValue::from_static(leaked).as_bytes().to_vec());
        assert_eq!(a.is_ok(), b.is_ok(), "{leaked:?}");
    }
}

#[test]
fn values_parse_print_and_compare_as_http_does() {
    let mut rng = Rng(0xfeed_beef);
    for _ in 0..200_000 {
        let input = random_bytes(&mut rng, 40);
        let a = ours::HeaderValue::from_bytes(&input);
        let b = orig::HeaderValue::from_bytes(&input);
        assert_eq!(a.is_ok(), b.is_ok(), "from_bytes {input:?}");
        let shared_a = ours::HeaderValue::from_maybe_shared(Bytes::from(input.clone()));
        let shared_b = orig::HeaderValue::from_maybe_shared(Bytes::from(input.clone()));
        assert_eq!(shared_a.is_ok(), shared_b.is_ok());
        let vec_a = ours::HeaderValue::try_from(input.clone());
        let vec_b = orig::HeaderValue::try_from(input.clone());
        assert_eq!(vec_a.is_ok(), vec_b.is_ok());
        if let (Ok(mut a), Ok(mut b)) = (a, b) {
            assert_eq!(a.as_bytes(), b.as_bytes());
            assert_eq!(a.to_str().ok(), b.to_str().ok());
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            a.set_sensitive(true);
            b.set_sensitive(true);
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            assert_eq!(a.is_sensitive(), b.is_sensitive());
        }
        if let Ok(text) = std::str::from_utf8(&input) {
            let a = ours::HeaderValue::from_str(text);
            let b = orig::HeaderValue::from_str(text);
            assert_eq!(a.is_ok(), b.is_ok(), "from_str {text:?}");
            let a = ours::HeaderValue::try_from(text.to_string());
            let b = orig::HeaderValue::try_from(text.to_string());
            assert_eq!(a.is_ok(), b.is_ok(), "String {text:?}");
            let a = ours::HeaderValue::try_from(&text.to_string());
            let b = orig::HeaderValue::try_from(&text.to_string());
            assert_eq!(a.is_ok(), b.is_ok(), "&String {text:?}");
        }
    }
    for n in [0i64, 1, -1, 55, i64::MAX, i64::MIN, 1 << 40] {
        assert_eq!(
            ours::HeaderValue::from(n).as_bytes(),
            orig::HeaderValue::from(n).as_bytes()
        );
    }
    for n in [0u64, 9, 10, u64::MAX] {
        assert_eq!(
            ours::HeaderValue::from(n).as_bytes(),
            orig::HeaderValue::from(n).as_bytes()
        );
    }
}

/// A pool of names: standard and custom, past the map's index threshold.
fn name_pool() -> Vec<String> {
    let mut pool: Vec<String> = [
        "host",
        "content-type",
        "content-length",
        "set-cookie",
        "cookie",
        "accept",
        "user-agent",
        "x-forwarded-for",
        "x-request-id",
        "via",
        "te",
        "connection",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for i in 0..50 {
        pool.push(format!("x-custom-{i}"));
    }
    pool
}

/// Both maps' observable state, as text.
fn state_ours(m: &ours::HeaderMap, pool: &[String]) -> String {
    let mut out = format!(
        "len {} keys {} empty {}\n",
        m.len(),
        m.keys_len(),
        m.is_empty()
    );
    for (k, v) in m.iter() {
        out += &format!("{} = {:?}\n", k.as_str(), v.as_bytes());
    }
    for k in m.keys() {
        out += &format!("key {k}\n");
    }
    for name in pool {
        let upper = name.to_ascii_uppercase();
        let all: Vec<&[u8]> = m
            .get_all(name.as_str())
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let back: Vec<&[u8]> = m
            .get_all(upper.as_str())
            .iter()
            .rev()
            .map(|v| v.as_bytes())
            .collect();
        out += &format!(
            "{name}: {:?} {:?} {} {:?}\n",
            m.get(name.as_str()).map(|v| v.as_bytes()),
            all,
            m.contains_key(&upper),
            back
        );
    }
    out += &format!("{m:?}");
    out
}

fn state_orig(m: &orig::HeaderMap, pool: &[String]) -> String {
    let mut out = format!(
        "len {} keys {} empty {}\n",
        m.len(),
        m.keys_len(),
        m.is_empty()
    );
    for (k, v) in m.iter() {
        out += &format!("{} = {:?}\n", k.as_str(), v.as_bytes());
    }
    for k in m.keys() {
        out += &format!("key {k}\n");
    }
    for name in pool {
        let upper = name.to_ascii_uppercase();
        let all: Vec<&[u8]> = m
            .get_all(name.as_str())
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let back: Vec<&[u8]> = m
            .get_all(upper.as_str())
            .iter()
            .rev()
            .map(|v| v.as_bytes())
            .collect();
        out += &format!(
            "{name}: {:?} {:?} {} {:?}\n",
            m.get(name.as_str()).map(|v| v.as_bytes()),
            all,
            m.contains_key(&upper),
            back
        );
    }
    out += &format!("{m:?}");
    out
}

#[test]
fn map_operations_match_http() {
    let pool = name_pool();
    for seed in 1..=60u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut a = ours::HeaderMap::new();
        let mut b = orig::HeaderMap::new();
        // Bigger pools in later seeds, so maps cross the index threshold.
        let span = if seed % 2 == 0 { 14 } else { pool.len() };
        for step in 0..600 {
            let name = &pool[rng.below(span)];
            let na = ours::HeaderName::from_bytes(name.as_bytes()).unwrap();
            let nb = orig::header::HeaderName::from_bytes(name.as_bytes()).unwrap();
            let value = format!("v{step}");
            let va = ours::HeaderValue::from_str(&value).unwrap();
            let vb = orig::HeaderValue::from_str(&value).unwrap();
            match rng.below(12) {
                0..=2 => assert_eq!(a.append(na, va), b.append(nb, vb)),
                3 | 4 => assert_eq!(
                    a.insert(na, va).map(|v| v.as_bytes().to_vec()),
                    b.insert(nb, vb).map(|v| v.as_bytes().to_vec())
                ),
                5 => assert_eq!(
                    a.remove(name.to_ascii_uppercase())
                        .map(|v| v.as_bytes().to_vec()),
                    b.remove(name.to_ascii_uppercase())
                        .map(|v| v.as_bytes().to_vec())
                ),
                6 => {
                    let x = a.entry(na).or_insert(va).as_bytes().to_vec();
                    let y = b.entry(nb).or_insert(vb).as_bytes().to_vec();
                    assert_eq!(x, y);
                }
                7 => match (a.entry(&na), b.entry(&nb)) {
                    (ours::Entry::Occupied(mut x), orig::header::Entry::Occupied(mut y)) => {
                        if rng.below(2) == 0 {
                            x.append(va);
                            y.append(vb);
                        } else {
                            let old_x: Vec<_> =
                                x.insert_mult(va).map(|v| v.as_bytes().to_vec()).collect();
                            let old_y: Vec<_> =
                                y.insert_mult(vb).map(|v| v.as_bytes().to_vec()).collect();
                            assert_eq!(old_x, old_y);
                        }
                    }
                    (ours::Entry::Vacant(x), orig::header::Entry::Vacant(y)) => {
                        x.insert_entry(va)
                            .append(ours::HeaderValue::from_static("extra"));
                        y.insert_entry(vb)
                            .append(orig::HeaderValue::from_static("extra"));
                    }
                    _ => panic!("entries differ for {name}"),
                },
                8 => {
                    let cut = rng.below(4);
                    a.retain(|_, v| v.as_bytes().len() % 4 != cut);
                    b.retain(|_, v| v.as_bytes().len() % 4 != cut);
                }
                9 => {
                    if let (ours::Entry::Occupied(x), orig::header::Entry::Occupied(y)) =
                        (a.entry(&na), b.entry(&nb))
                    {
                        let (kx, vx) = x.remove_entry_mult();
                        let (ky, vy) = y.remove_entry_mult();
                        assert_eq!(kx.as_str(), ky.as_str());
                        let vx: Vec<_> = vx.map(|v| v.as_bytes().to_vec()).collect();
                        let vy: Vec<_> = vy.map(|v| v.as_bytes().to_vec()).collect();
                        assert_eq!(vx, vy);
                    }
                }
                10 => {
                    // Extend with Option names: replaces, then appends.
                    let items = [(Some(name.clone()), "e1"), (None, "e2"), (None, "e3")];
                    a.extend(items.iter().map(|(k, v)| {
                        (
                            k.as_ref()
                                .map(|k| ours::HeaderName::from_bytes(k.as_bytes()).unwrap()),
                            ours::HeaderValue::from_static(v),
                        )
                    }));
                    b.extend(items.iter().map(|(k, v)| {
                        (
                            k.as_ref().map(|k| {
                                orig::header::HeaderName::from_bytes(k.as_bytes()).unwrap()
                            }),
                            orig::HeaderValue::from_static(v),
                        )
                    }));
                }
                _ => {
                    if let (Some(x), Some(y)) = (a.get_mut(name.as_str()), b.get_mut(name.as_str()))
                    {
                        *x = ours::HeaderValue::from_static("changed");
                        *y = orig::HeaderValue::from_static("changed");
                    }
                }
            }
            if step % 7 == 0 || step == 599 {
                assert_eq!(
                    state_ours(&a, &pool),
                    state_orig(&b, &pool),
                    "seed {seed} step {step}"
                );
            }
        }
        // The owning iterator yields the same (Option<name>, value) pairs,
        // and extending an empty map with them rebuilds an equal map.
        let ia: Vec<_> = a
            .clone()
            .into_iter()
            .map(|(k, v)| (k.map(|k| k.to_string()), v.as_bytes().to_vec()))
            .collect();
        let ib: Vec<_> = b
            .clone()
            .into_iter()
            .map(|(k, v)| (k.map(|k| k.to_string()), v.as_bytes().to_vec()))
            .collect();
        assert_eq!(ia, ib);
        if !a.is_empty() {
            let mut ra = ours::HeaderMap::new();
            ra.extend(a.clone());
            let mut rb = orig::HeaderMap::new();
            rb.extend(b.clone());
            assert_eq!(ra, a);
            assert_eq!(state_ours(&ra, &pool), state_orig(&rb, &pool));
        }
        // Draining yields the same sequence.
        let da: Vec<_> = a
            .drain()
            .map(|(k, v)| (k.map(|k| k.to_string()), v.as_bytes().to_vec()))
            .collect();
        let db: Vec<_> = b
            .drain()
            .map(|(k, v)| (k.map(|k| k.to_string()), v.as_bytes().to_vec()))
            .collect();
        assert_eq!(da, db);
        assert!(a.is_empty() && b.is_empty());
    }
}

#[test]
fn equality_ignores_name_order() {
    let mut a = ours::HeaderMap::new();
    let mut b = ours::HeaderMap::new();
    a.append("x-a", ours::HeaderValue::from_static("1"));
    a.append("X-B", ours::HeaderValue::from_static("2"));
    b.append("x-b", ours::HeaderValue::from_static("2"));
    b.append("x-a", ours::HeaderValue::from_static("1"));
    assert_eq!(a, b);
    b.append("x-a", ours::HeaderValue::from_static("1"));
    assert_ne!(a, b);
    assert_eq!(a["X-A"], "1");
}

/// Hostile maps stay linear: twice the headers take about twice as long,
/// for distinct names (the index) and for one name repeated. (20,000
/// distinct names is within the most a map holds, 24,576, as in `http`.)
#[test]
fn many_headers_stay_linear() {
    fn time(n: usize, distinct: bool) -> std::time::Duration {
        let names: Vec<ours::HeaderName> = (0..n)
            .map(|i| {
                ours::HeaderName::from_bytes(
                    format!("x-h-{}", if distinct { i } else { 0 }).as_bytes(),
                )
                .unwrap()
            })
            .collect();
        let value = ours::HeaderValue::from_static("v");
        let mut best = std::time::Duration::MAX;
        for _ in 0..5 {
            let start = std::time::Instant::now();
            let mut m = ours::HeaderMap::new();
            for name in &names {
                m.append(name, value.clone());
            }
            for name in &names {
                assert!(m.contains_key(name));
            }
            for name in names.iter().step_by(2) {
                m.remove(name);
            }
            best = best.min(start.elapsed());
        }
        best
    }
    // Distinct names up to 20,000 (the most a map holds is 24,576);
    // values of one name are not limited, so more of them.
    for (distinct, n) in [(true, 10_000), (false, 100_000)] {
        let small = time(n, distinct);
        let large = time(2 * n, distinct);
        assert!(
            large < small * 5,
            "distinct {distinct}: {n} in {small:?}, {} in {large:?}",
            2 * n
        );
    }
}

#[test]
fn static_str_keys_fold_case_and_panic_when_invalid() {
    let mut m = ours::HeaderMap::new();
    m.insert("X-Upper", ours::HeaderValue::from_static("1"));
    assert_eq!(m.get("x-upper").unwrap(), "1");
    for bad in ["bad name", "x\0y", "\0"] {
        assert!(
            std::panic::catch_unwind(|| {
                let mut m = ours::HeaderMap::new();
                m.insert(bad, ours::HeaderValue::from_static("1"));
            })
            .is_err(),
            "invalid static header name {bad:?} must panic"
        );
        assert!(m.try_entry(bad).is_err(), "{bad:?}");
        assert!(m.get(bad).is_none(), "{bad:?}");
    }
}

/// The most names a map holds, and the capacity it can be made with, are
/// `http`'s.
#[test]
fn size_limits_match_http() {
    let mut a = ours::HeaderMap::new();
    let mut b = orig::HeaderMap::new();
    let v = "v";
    let mut count = 0usize;
    loop {
        let name = format!("x-{count}");
        let ra = a.try_append(
            ours::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            ours::HeaderValue::from_static(v),
        );
        let rb = b.try_append(
            orig::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            orig::HeaderValue::from_static(v),
        );
        assert_eq!(ra.is_ok(), rb.is_ok(), "at {count}");
        if ra.is_err() {
            break;
        }
        count += 1;
    }
    assert_eq!(count, 24_576);
    // A full map takes nothing more, not even a value for a present name.
    assert_eq!(
        a.try_append("x-0", ours::HeaderValue::from_static(v))
            .is_ok(),
        b.try_append("x-0", orig::HeaderValue::from_static(v))
            .is_ok()
    );
    assert_eq!(
        a.try_insert("x-1", ours::HeaderValue::from_static(v))
            .is_ok(),
        b.try_insert("x-1", orig::HeaderValue::from_static(v))
            .is_ok()
    );
    assert_eq!(a.len(), b.len());
    for cap in [0, 1, 12, 24_576, 24_577, 100_000] {
        assert_eq!(
            ours::HeaderMap::<ours::HeaderValue>::try_with_capacity(cap).is_ok(),
            orig::HeaderMap::<orig::HeaderValue>::try_with_capacity(cap).is_ok(),
            "capacity {cap}"
        );
    }
}
