//! Policy distribution: versions of the security policy, published to every
//! instance — or to `canary` instances first, then promoted — and rolled
//! back. With `[security.redis]` versions live in Redis and instances
//! apply them as they are announced (and check every 30 seconds); without,
//! this instance keeps its own history in the state directory.
//!
//! Applying a version validates it, writes it over the policy file
//! atomically and reloads; an instance that cannot apply one keeps its
//! policy and reports the error (`GET /admin/v1/security/policy/status`).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use serde::{Deserialize, Serialize};

use super::shared::{Message, Shared};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Every instance.
    #[default]
    All,
    /// Instances with `security.policy_channel = "canary"` only.
    Canary,
}

/// A published version.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Version {
    pub version: u64,
    /// Unix seconds.
    pub at: u64,
    pub author: String,
    #[serde(default)]
    pub comment: String,
    pub stage: Stage,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Which version each stage points at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointers {
    pub all: Option<u64>,
    pub canary: Option<u64>,
}

impl Pointers {
    /// Point `stage` at a new version, unless a newer one got there first.
    /// Publishing to all ends the canary it is newer than. ([`POINT`] does
    /// the same in Redis.)
    fn point(&mut self, stage: Stage, version: u64) {
        let version = Some(version);
        match stage {
            Stage::All if self.all < version => {
                self.all = version;
                if self.canary < version {
                    self.canary = None;
                }
            }
            Stage::Canary if self.canary < version && self.all < version => self.canary = version,
            _ => {}
        }
    }
}

/// [`Pointers::point`] as one step in Redis, where instances publish at once.
const POINT: &str = "local p = {} \
    local raw = redis.call('GET', KEYS[1]) \
    if raw then p = cjson.decode(raw) end \
    local function n(x) if type(x) == 'number' then return x end return 0 end \
    local v = tonumber(ARGV[2]) \
    if ARGV[1] == 'all' then \
      if v > n(p.all) then p.all = v if n(p.canary) < v then p.canary = nil end end \
    elseif v > n(p.canary) and v > n(p.all) then p.canary = v end \
    redis.call('SET', KEYS[1], cjson.encode(p)) \
    return 0";

/// The canary version to all, as one step in Redis; 0 without one.
const PROMOTE: &str = "local raw = redis.call('GET', KEYS[1]) \
    if not raw then return 0 end \
    local p = cjson.decode(raw) \
    if type(p.canary) ~= 'number' then return 0 end \
    local v = p.canary \
    p.all = v \
    p.canary = nil \
    redis.call('SET', KEYS[1], cjson.encode(p)) \
    return v";

/// The version last applied here, kept so that a new process does not write
/// it over the policy file again.
#[derive(Debug, Serialize, Deserialize)]
struct Applied {
    version: u64,
    at: u64,
    sha256: String,
}

/// What an instance last did with versions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node: String,
    pub channel: Stage,
    pub version: Option<u64>,
    pub at: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

enum Store {
    Local(PathBuf),
    Redis(Arc<Shared>),
}

pub struct Distribution {
    store: Store,
    /// Versions this instance applies: all, or canary first.
    pub channel: Stage,
    pub node: String,
    /// The policy file versions are written to.
    pub policy_file: PathBuf,
    /// The last version applied here (or tried).
    pub applied: std::sync::Mutex<Option<NodeStatus>>,
    /// Where [`Applied`] is kept.
    record: PathBuf,
    /// One publish or promotion of this instance at a time.
    publishing: tokio::sync::Mutex<()>,
}

fn sha256(text: &str) -> String {
    wafi_common::hex::encode(wafi_common::sha256::Sha256::digest(text.as_bytes()))
}

fn now() -> u64 {
    super::state::now()
}

/// This instance's name: the host, and a random part (several instances
/// may share a host).
pub fn node_name() -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "wafi".into());
    format!("{host}-{:06x}", wafi_common::rand::u32(..0x1000000))
}

impl Distribution {
    pub fn new(
        policy_file: PathBuf,
        state_dir: Option<&std::path::Path>,
        shared: Option<Arc<Shared>>,
        channel: Stage,
    ) -> Option<Self> {
        let record = match state_dir {
            Some(dir) => dir.join("policy-applied.json"),
            None => PathBuf::from(format!("{}.applied.json", policy_file.display())),
        };
        let store = match (shared, state_dir) {
            (Some(shared), _) => Store::Redis(shared),
            (None, Some(dir)) => Store::Local(dir.join("policy-versions")),
            (None, None) => return None,
        };
        Some(Self {
            store,
            channel,
            node: node_name(),
            policy_file,
            applied: std::sync::Mutex::new(None),
            record,
            publishing: tokio::sync::Mutex::new(()),
        })
    }

    /// Whether this instance applies versions published to `stage`.
    pub fn takes(&self, stage: Stage) -> bool {
        stage == Stage::All || self.channel == Stage::Canary
    }

    /// The version this instance should run, by its channel.
    pub fn wanted(&self, pointers: &Pointers) -> Option<u64> {
        match self.channel {
            Stage::Canary => pointers.canary.or(pointers.all),
            Stage::All => pointers.all,
        }
    }

    async fn redis(&self, shared: &Shared) -> anyhow::Result<crate::redis::Client> {
        shared.conn().await
    }

    pub async fn pointers(&self) -> anyhow::Result<Pointers> {
        match &self.store {
            Store::Local(dir) => Ok(std::fs::read(dir.join("pointers.json"))
                .ok()
                .and_then(|raw| wafi_common::json::from_slice(&raw).ok())
                .unwrap_or_default()),
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let raw = conn.get(&shared.key_for("policy:pointers")).await?;
                Ok(raw
                    .and_then(|r| wafi_common::json::from_str(&r).ok())
                    .unwrap_or_default())
            }
        }
    }

    fn write_pointers(dir: &std::path::Path, pointers: &Pointers) -> anyhow::Result<()> {
        let raw = wafi_common::json::to_string(pointers)?;
        std::fs::create_dir_all(dir)?;
        wafi_common::util::atomic_write(&dir.join("pointers.json"), raw.as_bytes(), 0o640)
    }

    /// Point `stage` at `version` ([`Pointers::point`]).
    async fn point(&self, stage: Stage, version: u64) -> anyhow::Result<()> {
        match &self.store {
            Store::Local(dir) => {
                let mut pointers = self.pointers().await?;
                pointers.point(stage, version);
                Self::write_pointers(dir, &pointers)
            }
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let stage = match stage {
                    Stage::All => "all",
                    Stage::Canary => "canary",
                };
                let key = shared.key_for("policy:pointers");
                conn.eval(POINT, &[&key], &[stage, &version.to_string()])
                    .await?;
                Ok(())
            }
        }
    }

    /// A version, with its text.
    pub async fn get(&self, version: u64) -> anyhow::Result<Option<Version>> {
        match &self.store {
            Store::Local(dir) => Ok(std::fs::read(dir.join(format!("{version}.json")))
                .ok()
                .and_then(|raw| wafi_common::json::from_slice(&raw).ok())),
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let raw = conn
                    .hget(&shared.key_for("policy:versions"), &version.to_string())
                    .await?;
                Ok(raw.and_then(|r| wafi_common::json::from_str(&r).ok()))
            }
        }
    }

    /// Every version, newest first, without their texts.
    pub async fn versions(&self) -> anyhow::Result<Vec<Version>> {
        let mut all: Vec<Version> = match &self.store {
            Store::Local(dir) => std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.ends_with(".json") && n != "pointers.json")
                })
                .filter_map(|e| std::fs::read(e.path()).ok())
                .filter_map(|raw| wafi_common::json::from_slice(&raw).ok())
                .collect(),
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let raw = conn.hgetall(&shared.key_for("policy:versions")).await?;
                raw.values()
                    .filter_map(|r| wafi_common::json::from_str(r).ok())
                    .collect()
            }
        };
        for v in &mut all {
            v.text = None;
        }
        all.sort_by_key(|v| std::cmp::Reverse(v.version));
        Ok(all)
    }

    async fn next_version(&self) -> anyhow::Result<u64> {
        match &self.store {
            Store::Local(_) => {
                let newest = self.versions().await?.first().map_or(0, |v| v.version);
                let pointers = self.pointers().await?;
                Ok(Some(newest)
                    .max(pointers.all)
                    .max(pointers.canary)
                    .unwrap_or(0)
                    + 1)
            }
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                Ok(conn.incr(&shared.key_for("policy:seq")).await?.max(0) as u64)
            }
        }
    }

    async fn store(&self, version: &Version) -> anyhow::Result<()> {
        let raw = wafi_common::json::to_string(version)?;
        match &self.store {
            Store::Local(dir) => {
                std::fs::create_dir_all(dir)?;
                wafi_common::util::atomic_write(
                    &dir.join(format!("{}.json", version.version)),
                    raw.as_bytes(),
                    0o640,
                )
            }
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                conn.hset(
                    &shared.key_for("policy:versions"),
                    &version.version.to_string(),
                    &raw,
                )
                .await
            }
        }
    }

    async fn announce(&self, version: u64, stage: Stage) -> anyhow::Result<()> {
        if let Store::Redis(shared) = &self.store {
            shared.announce(&Message::Policy { version, stage }).await?;
        }
        Ok(())
    }

    /// Store a new version (already validated) for a stage, and point the
    /// stage at it. Publishing to all ends any canary.
    pub async fn publish(
        &self,
        text: &str,
        author: &str,
        comment: &str,
        stage: Stage,
    ) -> anyhow::Result<Version> {
        let _publishing = self.publishing.lock().await;
        let version = Version {
            version: self.next_version().await?,
            at: now(),
            author: author.to_string(),
            comment: comment.chars().take(500).collect(),
            stage,
            sha256: sha256(text),
            text: Some(text.to_string()),
        };
        self.store(&version).await?;
        self.point(stage, version.version).await?;
        self.announce(version.version, stage).await?;
        Ok(version)
    }

    /// The canary version, to every instance.
    pub async fn promote(&self) -> anyhow::Result<Option<u64>> {
        let _publishing = self.publishing.lock().await;
        let canary = match &self.store {
            Store::Local(dir) => {
                let mut pointers = self.pointers().await?;
                let canary = pointers.canary.take();
                if canary.is_some() {
                    pointers.all = canary;
                    Self::write_pointers(dir, &pointers)?;
                }
                canary
            }
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let key = shared.key_for("policy:pointers");
                let version = conn.eval(PROMOTE, &[&key], &[]).await?.int()?;
                u64::try_from(version).ok().filter(|v| *v > 0)
            }
        };
        let Some(canary) = canary else {
            return Ok(None);
        };
        self.announce(canary, Stage::All).await?;
        Ok(Some(canary))
    }

    /// Remember that `version` was applied here.
    pub fn remember(&self, version: &Version) {
        let applied = Applied {
            version: version.version,
            at: version.at,
            sha256: version.sha256.clone(),
        };
        let written = wafi_common::json::to_vec(&applied)
            .map_err(anyhow::Error::from)
            .and_then(|raw| {
                if let Some(dir) = self.record.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                wafi_common::util::atomic_write(&self.record, &raw, 0o640)
            });
        if let Err(e) = written {
            tracing::warn!(error = %format!("{e:#}"), "the applied policy version is not recorded");
        }
    }

    fn remembered(&self) -> Option<Applied> {
        let raw = std::fs::read(&self.record).ok()?;
        wafi_common::json::from_slice(&raw).ok()
    }

    /// Whether `version`, as published now, was already applied here.
    pub async fn applied_before(&self, version: u64) -> bool {
        let Some(applied) = self.remembered().filter(|a| a.version == version) else {
            return false;
        };
        matches!(
            self.get(version).await,
            Ok(Some(v)) if v.at == applied.at && v.sha256 == applied.sha256
        )
    }

    /// The version applied here, if the policy file was changed since.
    pub fn edited_since_applied(&self) -> Option<u64> {
        let applied = self.remembered()?;
        let text = std::fs::read_to_string(&self.policy_file).ok()?;
        (sha256(&text) != applied.sha256).then_some(applied.version)
    }

    /// Write a version's text over the policy file (the caller reloads).
    pub fn write(&self, text: &str) -> anyhow::Result<()> {
        wafi_common::util::atomic_write(&self.policy_file, text.as_bytes(), 0o640)
            .with_context(|| format!("writing {}", self.policy_file.display()))
    }

    /// Record (and with Redis, report) what happened to a version here.
    pub async fn report(&self, version: Option<u64>, result: Result<(), String>) {
        let status = NodeStatus {
            node: self.node.clone(),
            channel: self.channel,
            version,
            at: now(),
            ok: result.is_ok(),
            error: result.err(),
        };
        *self.applied.lock().unwrap() = Some(status.clone());
        self.heartbeat().await;
    }

    /// Report this instance's status (with Redis), and forget instances
    /// silent for a day.
    pub async fn heartbeat(&self) {
        let Store::Redis(shared) = &self.store else {
            return;
        };
        let Some(mut status) = self.applied.lock().unwrap().clone() else {
            return;
        };
        status.at = now();
        let report = async {
            let conn = self.redis(shared).await?;
            let key = shared.key_for("policy:nodes");
            conn.hset(&key, &self.node, &wafi_common::json::to_string(&status)?)
                .await?;
            let all = conn.hgetall(&key).await?;
            let stale: Vec<String> = all
                .into_iter()
                .filter(|(_, v)| {
                    wafi_common::json::from_str::<NodeStatus>(v)
                        .is_ok_and(|s| s.at + 86_400 < now())
                })
                .map(|(k, _)| k)
                .collect();
            conn.hdel(&key, &stale).await?;
            Ok::<_, anyhow::Error>(())
        };
        super::shared::attempt(shared, "policy status", report).await;
    }

    /// Every instance's status (this one's alone without Redis).
    pub async fn statuses(&self) -> anyhow::Result<Vec<NodeStatus>> {
        let mut all = match &self.store {
            Store::Local(_) => self.applied.lock().unwrap().clone().into_iter().collect(),
            Store::Redis(shared) => {
                let conn = self.redis(shared).await?;
                let raw = conn.hgetall(&shared.key_for("policy:nodes")).await?;
                raw.values()
                    .filter_map(|v| wafi_common::json::from_str(v).ok())
                    .collect::<Vec<NodeStatus>>()
            }
        };
        all.sort_by(|a, b| a.node.cmp(&b.node));
        Ok(all)
    }
}

/// A policy with one rule's `dry_run` turned off, the rest of the text
/// (comments, layout) untouched. `Ok(None)` when the rule has no `dry_run`
/// to turn off.
pub fn promote_rule(text: &str, rule: &str) -> anyhow::Result<Option<String>> {
    let root = toml::de::DeTable::parse(text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let Some(rules) = root.get_ref().get("rules") else {
        anyhow::bail!("no rules");
    };
    let toml::de::DeValue::Array(rules) = rules.get_ref() else {
        anyhow::bail!("rules is not a list");
    };
    for entry in rules {
        let toml::de::DeValue::Table(table) = entry.get_ref() else {
            continue;
        };
        let named = table.get("name").is_some_and(
            |n| matches!(n.get_ref(), toml::de::DeValue::String(s) if s.as_ref() == rule),
        );
        if !named {
            continue;
        }
        let Some(flag) = table.get("dry_run") else {
            return Ok(None);
        };
        if !matches!(flag.get_ref(), toml::de::DeValue::Boolean(true)) {
            return Ok(None);
        }
        let span = flag.span();
        let mut out = String::with_capacity(text.len());
        out.push_str(&text[..span.start]);
        out.push_str("false");
        out.push_str(&text[span.end..]);
        return Ok(Some(out));
    }
    anyhow::bail!("no rule named {rule}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_promoted_in_place() {
        let text = "# keep me\n[[rules]]\nname = \"a\"\naction = \"block\"\ndry_run = true   # trial\n\n[[rules]]\nname = \"b\"\naction = \"log\"\n";
        let promoted = promote_rule(text, "a").unwrap().unwrap();
        assert_eq!(
            promoted,
            "# keep me\n[[rules]]\nname = \"a\"\naction = \"block\"\ndry_run = false   # trial\n\n[[rules]]\nname = \"b\"\naction = \"log\"\n"
        );
        assert_eq!(promote_rule(text, "b").unwrap(), None);
        assert!(promote_rule(text, "c").is_err());
        let inline = "rules = [{ name = \"x\", action = \"block\", dry_run = true }]\n";
        assert_eq!(
            promote_rule(inline, "x").unwrap().unwrap(),
            "rules = [{ name = \"x\", action = \"block\", dry_run = false }]\n"
        );
    }

    /// Publishes at once each get a number of their own, and the stage ends
    /// on the newest.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn publishes_at_once_are_ordered() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-dist-race");
        let d = Arc::new(
            Distribution::new(dir.join("policy.toml"), Some(&dir), None, Stage::All).unwrap(),
        );
        let publishes: Vec<_> = (0..64)
            .map(|i| {
                let d = d.clone();
                tokio::spawn(async move {
                    let text = format!("a = {i}\n");
                    d.publish(&text, "t", "", Stage::All).await.unwrap().version
                })
            })
            .collect();
        let mut versions = Vec::new();
        for publish in publishes {
            versions.push(publish.await.unwrap());
        }
        versions.sort_unstable();
        assert_eq!(versions, (1..=64).collect::<Vec<u64>>());
        assert_eq!(d.pointers().await.unwrap().all, Some(64));
    }

    #[tokio::test]
    async fn local_versions_publish_promote_and_list() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-dist");
        let d = Distribution::new(dir.join("policy.toml"), Some(&dir), None, Stage::All).unwrap();
        let v1 = d
            .publish("a = 1\n", "ann", "first", Stage::All)
            .await
            .unwrap();
        assert_eq!(v1.version, 1);
        let v2 = d
            .publish("a = 2\n", "bob", "trial", Stage::Canary)
            .await
            .unwrap();
        assert_eq!(
            d.pointers().await.unwrap(),
            Pointers {
                all: Some(1),
                canary: Some(2)
            }
        );
        // A stable instance stays on 1; a canary would run 2.
        assert_eq!(d.wanted(&d.pointers().await.unwrap()), Some(1));
        assert!(!d.takes(Stage::Canary));
        assert_eq!(d.promote().await.unwrap(), Some(2));
        assert_eq!(
            d.pointers().await.unwrap(),
            Pointers {
                all: Some(2),
                canary: None
            }
        );
        assert_eq!(d.promote().await.unwrap(), None);
        let list = d.versions().await.unwrap();
        assert_eq!(list.iter().map(|v| v.version).collect::<Vec<_>>(), [2, 1]);
        assert!(list[0].text.is_none());
        assert_eq!(
            d.get(v2.version).await.unwrap().unwrap().text.as_deref(),
            Some("a = 2\n")
        );
        assert_eq!(d.get(9).await.unwrap().map(|v| v.version), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
