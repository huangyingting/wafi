//! What differs between two gateway.toml files (`check --against`): each
//! setting added, removed or changed. Entries of a list of tables are matched
//! by their `name` or `path`, so one moved or added is shown as such. Values
//! of secret settings, and user names and passwords in URLs, are not printed.

use toml::{Table, Value};

/// A value longer than this is cut.
const SHOWN: usize = 200;

/// One line per difference from `old` to `new`.
pub fn diff(old: &str, new: &str) -> anyhow::Result<Vec<String>> {
    let old: Table = toml::from_str(old)?;
    let new: Table = toml::from_str(new)?;
    let mut out = Vec::new();
    tables("", &old, &new, false, &mut out);
    Ok(out)
}

/// Whether a setting's value is a secret (a file holding one is not).
fn secret(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    !["_file", "_env", "_path"].iter().any(|s| key.ends_with(s))
        && [
            "password",
            "secret",
            "token",
            "credential",
            "authorization",
            "cookie",
            "api_key",
            "api-key",
            "apikey",
        ]
        .iter()
        .any(|s| key.contains(s))
}

fn tables(at: &str, old: &Table, new: &Table, hide: bool, out: &mut Vec<String>) {
    let mut keys: Vec<&String> = old.keys().chain(new.keys()).collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        let path = match at {
            "" => key.clone(),
            _ => format!("{at}.{key}"),
        };
        let hide = hide || secret(key);
        values(&path, old.get(key), new.get(key), hide, out);
    }
}

fn values(
    path: &str,
    old: Option<&Value>,
    new: Option<&Value>,
    hide: bool,
    out: &mut Vec<String>,
) {
    match (old, new) {
        (Some(Value::Table(a)), Some(Value::Table(b))) => tables(path, a, b, hide, out),
        (Some(Value::Array(a)), Some(Value::Array(b))) => match (named(a), named(b)) {
            (Some(a), Some(b)) => {
                let moved = {
                    let kept = |list: &[(String, &Value)], other: &[(String, &Value)]| {
                        list.iter()
                            .map(|(n, _)| n.clone())
                            .filter(|n| other.iter().any(|(o, _)| o == n))
                            .collect::<Vec<_>>()
                    };
                    kept(&a, &b) != kept(&b, &a)
                };
                if moved {
                    out.push(format!("~ {path}: order changed"));
                }
                for (name, value) in &a {
                    let found = b.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
                    values(&format!("{path}[{name}]"), Some(*value), found, hide, out);
                }
                for (name, value) in &b {
                    if !a.iter().any(|(n, _)| n == name) {
                        values(&format!("{path}[{name}]"), None, Some(*value), hide, out);
                    }
                }
            }
            _ if a != b => out.push(format!(
                "~ {path}: {} -> {}",
                shown(&Value::Array(a.clone()), hide),
                shown(&Value::Array(b.clone()), hide)
            )),
            _ => {}
        },
        (Some(a), Some(b)) if a != b => out.push(format!(
            "~ {path}: {} -> {}",
            shown(a, hide),
            shown(b, hide)
        )),
        (None, Some(b)) => out.push(format!("+ {path} = {}", shown(b, hide))),
        (Some(a), None) => out.push(format!("- {path} = {}", shown(a, hide))),
        _ => {}
    }
}

/// A list of tables each with a `name` (else a `path`) of its own.
fn named(list: &[Value]) -> Option<Vec<(String, &Value)>> {
    ["name", "path"].iter().find_map(|key| {
        let names: Option<Vec<(String, &Value)>> = list
            .iter()
            .map(|v| Some((v.get(key)?.as_str()?.to_string(), v)))
            .collect();
        names.filter(|names| {
            let mut sorted: Vec<&str> = names.iter().map(|(n, _)| n.as_str()).collect();
            sorted.sort_unstable();
            sorted.windows(2).all(|w| w[0] != w[1])
        })
    })
}

/// `value` as TOML on one line, without its secrets.
fn shown(value: &Value, hide: bool) -> String {
    if hide {
        return "<secret>".into();
    }
    let mut text = clean(value).to_string();
    if text.len() > SHOWN {
        let mut end = SHOWN;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

fn clean(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(without_userinfo(s)),
        Value::Array(list) => Value::Array(list.iter().map(clean).collect()),
        Value::Table(table) => Value::Table(
            table
                .iter()
                .map(|(key, v)| {
                    let v = if secret(key) {
                        Value::String("<secret>".into())
                    } else {
                        clean(v)
                    };
                    (key.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A URL without the user name and password before its host.
fn without_userinfo(text: &str) -> String {
    let Some((scheme, rest)) = text.split_once("://") else {
        return text.to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => format!("{scheme}://<secret>@{}", &rest[at + 1..]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_added_removed_and_changed_without_their_secrets() {
        let old = r#"
            listen = "0.0.0.0:80"
            redis = "redis://:hunter2@r:6379/0"
            admin_token_file = "/a"
            [[sites]]
            name = "a"
            upstreams = ["http://u:1"]
            headers = { request = { set = { Authorization = "Basic one" } } }
            [[sites]]
            name = "b"
            compress = true
        "#;
        let new = r#"
            listen = "0.0.0.0:443"
            redis = "redis://:hunter3@r:6379/0"
            admin_token_file = "/b"
            [[sites]]
            name = "c"
            [[sites]]
            name = "a"
            upstreams = ["http://u:1", "http://user:pw@u:2"]
            headers = { request = { set = { Authorization = "Basic two" } } }
        "#;
        assert_eq!(
            diff(old, new).unwrap(),
            [
                "~ admin_token_file: \"/a\" -> \"/b\"",
                "~ listen: \"0.0.0.0:80\" -> \"0.0.0.0:443\"",
                "~ redis: \"redis://<secret>@r:6379/0\" -> \"redis://<secret>@r:6379/0\"",
                "~ sites[a].headers.request.set.Authorization: <secret> -> <secret>",
                "~ sites[a].upstreams: [\"http://u:1\"] -> [\"http://u:1\", \"http://<secret>@u:2\"]",
                "- sites[b] = { compress = true, name = \"b\" }",
                "+ sites[c] = { name = \"c\" }",
            ]
        );
        assert!(diff(old, old).unwrap().is_empty());
        assert!(diff("x", new).is_err());
    }
}
