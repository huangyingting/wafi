use super::super::{CompiledProtocolPolicy, ProtocolInspector, ProtocolMetrics};
use super::*;
use crate::config::{ProtocolPolicy, TcpProtocol};
use crate::metrics::Metrics;

fn inspector(raw: &ProtocolPolicy) -> MqttInspector {
    MqttInspector::new(
        "127.0.0.1:1".parse().unwrap(),
        CompiledProtocolPolicy::compile("q", TcpProtocol::Mqtt, raw),
        ProtocolMetrics::from_metrics(&Metrics::new()),
    )
}

fn string(s: &str) -> Vec<u8> {
    let mut out = (s.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(s.as_bytes());
    out
}

fn connect(level: u8, user: Option<&str>, will: Option<&str>) -> Vec<u8> {
    let mut body = string("MQTT");
    body.push(level);
    body.push(0x02 | will.map_or(0, |_| 0x04) | user.map_or(0, |_| 0x80));
    body.extend_from_slice(&[0, 60]);
    if level == 5 {
        body.push(0);
    }
    body.extend(string("client"));
    if let Some(topic) = will {
        if level == 5 {
            body.push(0);
        }
        body.extend(string(topic));
        body.extend(string("gone"));
    }
    if let Some(user) = user {
        body.extend(string(user));
    }
    packet(0x10, &body)
}

fn publish(level: u8, topic: &str, alias: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let mut body = string(topic);
    if level == 5 {
        match alias {
            Some(alias) => {
                body.extend_from_slice(&[3, 0x23]);
                body.extend_from_slice(&alias.to_be_bytes());
            }
            None => body.push(0),
        }
    }
    body.extend_from_slice(payload);
    packet(0x30, &body)
}

fn subscribe(level: u8, filters: &[&str]) -> Vec<u8> {
    let mut body = vec![0, 9];
    if level == 5 {
        body.push(0);
    }
    for f in filters {
        body.extend(string(f));
        body.push(1);
    }
    packet(0x82, &body)
}

fn topics() -> ProtocolPolicy {
    ProtocolPolicy {
        allowed_users: vec!["sensor".into()],
        mqtt_publish_topics: vec!["sensors/+/temp".into()],
        mqtt_subscribe_topics: vec!["commands/#".into()],
        ..Default::default()
    }
}

#[test]
fn filters_cover_only_what_they_match() {
    for (allowed, filter, covered) in [
        ("a/#", "a", true),
        ("a/#", "a/b/c", true),
        ("a/#", "a/+/#", true),
        ("a/+", "a/b", true),
        ("a/+", "a/+", true),
        ("a/+", "a/#", false),
        ("a/b", "a/+", false),
        ("a/+", "a/b/c", false),
        ("#", "x/y", true),
        ("#", "$SYS/broker", false),
        ("+/x", "$SYS/x", false),
        ("$SYS/#", "$SYS/x", true),
    ] {
        assert_eq!(covers(allowed, filter), covered, "{allowed} {filter}");
    }
    for bad in ["", "a/#/b", "a#", "a+/b", "$share/+/a", "$share/g"] {
        assert!(subscribed(bad).is_err(), "{bad}");
    }
    assert_eq!(subscribed("$share/g/a/+"), Ok("a/+"));
}

#[test]
fn connect_is_first_and_only_allowed_users_and_wills_pass() {
    let p = topics();
    for level in [4, 5] {
        for (user, will, ok) in [
            (Some("sensor"), None, true),
            (Some("sensor"), Some("sensors/1/temp"), true),
            (Some("other"), None, false),
            (None, None, false),
            (Some("sensor"), Some("commands/go"), false),
        ] {
            let mut m = inspector(&p);
            let action = m.on_client(&connect(level, user, will));
            assert_eq!(action.close, !ok, "{user:?} {will:?}");
            assert_eq!(action.forward.is_empty(), !ok);
            if !ok {
                assert_eq!(action.reply_to_client[0], 0x20);
            }
        }
        let mut m = inspector(&p);
        assert!(
            m.on_client(&publish(level, "sensors/1/temp", None, b"1"))
                .close
        );
        let mut m = inspector(&p);
        assert!(!m.on_client(&connect(level, Some("sensor"), None)).close);
        assert!(m.on_client(&connect(level, Some("sensor"), None)).close);
    }
}

#[test]
fn publishes_follow_the_topic_list_and_aliases_in_any_split() {
    let p = topics();
    let mut wire = connect(5, Some("sensor"), None);
    wire.extend(publish(5, "sensors/1/temp", Some(1), &[7; 300]));
    wire.extend(publish(5, "", Some(1), b"8"));
    for chunk in [1, 2, 3, 7, 64, wire.len()] {
        let mut m = inspector(&p);
        let mut sent = Vec::new();
        for part in wire.chunks(chunk) {
            let action = m.on_client(part);
            assert!(!action.close, "chunk {chunk}");
            sent.extend_from_slice(&action.forward);
        }
        assert_eq!(sent, wire);
        // Refused topics, by name and by an alias never set.
        assert!(m.on_client(&publish(5, "commands/1", None, b"x")).close);
    }
    let mut m = inspector(&p);
    m.on_client(&connect(5, Some("sensor"), None));
    assert!(m.on_client(&publish(5, "", Some(2), b"x")).close);
    let mut ro = inspector(&ProtocolPolicy {
        read_only: true,
        ..Default::default()
    });
    ro.on_client(&connect(4, None, None));
    assert!(ro.on_client(&publish(4, "a", None, b"x")).close);
}

#[test]
fn subscriptions_outside_the_list_get_failures() {
    let p = topics();
    for level in [4, 5] {
        let mut m = inspector(&p);
        m.on_client(&connect(level, Some("sensor"), None));
        let ok = m.on_client(&subscribe(level, &["commands/+", "$share/g/commands/x"]));
        assert!(!ok.forward.is_empty() && ok.reply_to_client.is_empty());
        let refused = m.on_client(&subscribe(level, &["commands/x", "#"]));
        assert!(refused.forward.is_empty() && !refused.close);
        let expected: &[u8] = if level == 5 {
            &[0x90, 5, 0, 9, 0, 0x87, 0x87]
        } else {
            &[0x90, 4, 0, 9, 0x80, 0x80]
        };
        assert_eq!(&refused.reply_to_client[..], expected);
        // Held until the server's packet ends.
        let server = publish(level, "commands/x", None, b"payload");
        assert!(m.on_upstream(&server[..3]).forward.len() == 3);
        let held = m.on_client(&subscribe(level, &["#"]));
        assert!(held.reply_to_client.is_empty());
        let rest = m.on_upstream(&server[3..]).forward;
        assert_eq!(&rest[..server.len() - 3], &server[3..]);
        assert_eq!(rest[server.len() - 3], 0x90);
    }
}

#[test]
fn malformed_packets_close() {
    let connected = || {
        let mut m = inspector(&ProtocolPolicy::default());
        m.on_client(&connect(4, None, None));
        m
    };
    for bad in [
        vec![0x30, 0x80, 0x80, 0x80, 0x80, 0x01],
        vec![0x36, 3, 0, 1, b'a'],
        vec![0x20, 2, 0, 0],
        vec![0x82, 2, 0, 1],
        vec![0x80, 0x80, 0x80, 0x20],
        vec![0x30, 2, 0, 9],
        publish(4, "a/+", None, b""),
        vec![0xf0, 0],
    ] {
        assert!(connected().on_client(&bad).close, "{bad:?}");
    }
}
