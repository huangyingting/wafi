//! What a site's API protection learns (the endpoint inventory, the BOLA and
//! excessive-data baselines), kept over a reload that rebuilds it and, under
//! `<state_dir>/api-state/`, over a restart. No request or response value is
//! in it; client addresses are (`top_sources`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};

use super::SiteApi;
use super::bola::EndpointBaseline;
use super::inventory::SavedInventory;
use super::sensitive::EwmaBaseline;

const VERSION: u32 = 1;
/// A state file larger than this is not ours, nor written.
const MAX_FILE: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
struct State {
    version: u32,
    inventory: SavedInventory,
    /// `bola.window_secs` the baseline was learned with: it counts distinct
    /// IDs per window.
    #[serde(default)]
    bola_window_secs: u64,
    #[serde(default)]
    bola: BTreeMap<String, EndpointBaseline>,
    #[serde(default)]
    excessive: BTreeMap<String, EwmaBaseline>,
}

/// Where a site's learned state is kept (`<state_dir>/api-state/<site>.json`).
pub fn state_path(state_dir: Option<&Path>, site: &str) -> Option<PathBuf> {
    let path = super::persist_path(state_dir, site)?;
    let name = path.file_name()?;
    Some(state_dir?.join("api-state").join(name))
}

impl SiteApi {
    fn export_state(&self) -> State {
        State {
            version: VERSION,
            inventory: self.inventory.export(),
            bola_window_secs: self.bola.as_ref().map_or(0, |b| b.config.window_secs),
            bola: self
                .bola
                .as_ref()
                .map(|b| b.export_baselines())
                .unwrap_or_default(),
            excessive: self
                .sensitive
                .as_ref()
                .map(|s| s.export_baselines())
                .unwrap_or_default(),
        }
    }

    fn import_state(&self, state: State) {
        self.inventory
            .import(state.inventory, self.config.max_endpoints);
        if let Some(bola) = &self.bola
            && bola.config.window_secs == state.bola_window_secs
        {
            bola.import_baselines(state.bola);
        }
        if let Some(sensitive) = &self.sensitive {
            sensitive.import_baselines(state.excessive);
        }
    }

    /// Take over what the instance being replaced has learned.
    pub(super) fn adopt(&self, previous: &SiteApi) {
        self.import_state(previous.export_state());
    }

    /// Restore the saved state, if any; a file that cannot be read is
    /// reported and learning starts afresh.
    pub(super) fn load_state(&self) {
        let Some(path) = &self.state_path else {
            return;
        };
        match read_state(path) {
            Ok(Some(state)) => self.import_state(state),
            Ok(None) => {}
            Err(e) => tracing::warn!(
                file = %path.display(),
                error = %format!("{e:#}"),
                "saved API state not restored"
            ),
        }
    }

    /// Write the state file if what it holds changed.
    pub fn save_state(&self) -> anyhow::Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let bytes = encode(self.export_state(), MAX_FILE as usize)?;
        let digest = wafi_common::sha256::Sha256::digest(&bytes);
        let mut saved = self.saved.lock().unwrap();
        if *saved == digest {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        wafi_common::util::atomic_write(path, &bytes, 0o600)
            .with_context(|| format!("writing {}", path.display()))?;
        *saved = digest;
        Ok(())
    }
}

/// `state` as it is saved: without its least called endpoints where all of
/// them would make it larger than `max`, which a restart would not read.
fn encode(mut state: State, max: usize) -> anyhow::Result<Vec<u8>> {
    let bytes = wafi_common::json::to_vec(&state)?;
    if bytes.len() <= max {
        return Ok(bytes);
    }
    let endpoints = state.inventory.take();
    let rest = wafi_common::json::to_vec(&state)?.len();
    state
        .inventory
        .keep_within(endpoints, max.saturating_sub(rest))?;
    Ok(wafi_common::json::to_vec(&state)?)
}

fn read_state(path: &Path) -> anyhow::Result<Option<State>> {
    let size = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(size <= MAX_FILE, "{size} bytes is more than {MAX_FILE}");
    let state: State = wafi_common::json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        state.version == VERSION,
        "unknown version {}",
        state.version
    );
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use super::*;
    use crate::api::{ApiConfig, Mode};

    fn config(max_endpoints: usize) -> ApiConfig {
        ApiConfig {
            discover: true,
            max_endpoints,
            bola: Some(crate::api::BolaConfig {
                mode: Mode::Detect,
                ..Default::default()
            }),
            sensitive_data: Some(Default::default()),
            ..Default::default()
        }
    }

    fn learn(api: &SiteApi) {
        let ip = IpAddr::from([198, 51, 100, 7]);
        for i in 0..30 {
            api.inventory.record_detailed(
                100,
                "GET",
                &format!("/users/{}", 4000 + i),
                &format!("account={}", 90_000 + i),
                None,
                &["authorization".to_string()],
                Some(ip),
                true,
                200,
                1_000,
            );
        }
        api.inventory
            .record_detailed(100, "GET", "/once", "", None, &[], None, false, 500, 1_000);
        api.bola
            .as_ref()
            .unwrap()
            .record_baseline_sample("GET", "/users/{id}", 4);
        api.sensitive
            .as_ref()
            .unwrap()
            .observe_record_count("GET", "/users/{id}", "a", 3);
    }

    /// Clients choose the names an endpoint is saved with: however long the
    /// table of them is, the file is one a restart reads.
    #[test]
    fn a_full_table_of_long_names_is_saved_within_the_limit() {
        let api = SiteApi::reuse_or_build(&config(200), None, None, None).unwrap();
        let long = "n".repeat(250);
        for i in 0..200 {
            // The later the endpoint, the more often it is called.
            for _ in 0..=i / 100 {
                api.inventory.record_detailed(
                    200,
                    "GET",
                    &format!("/e{i}/{long}"),
                    "",
                    Some(&long),
                    &[format!("x-{long}")],
                    None,
                    true,
                    200,
                    1_000,
                );
            }
        }
        let whole = encode(api.export_state(), usize::MAX).unwrap();
        let max = whole.len() / 4;
        let bytes = encode(api.export_state(), max).unwrap();
        assert!(bytes.len() <= max, "{} of {max}", bytes.len());
        let state: State = wafi_common::json::from_slice(&bytes).unwrap();
        let restored = SiteApi::reuse_or_build(&config(200), None, None, None).unwrap();
        restored.import_state(state);
        let list = restored.inventory.list();
        let kept = list["endpoints"].as_array().unwrap();
        assert!((20..100).contains(&kept.len()), "{}", kept.len());
        assert!(kept.iter().all(|e| e["calls"] == 2), "{kept:?}");
    }

    #[test]
    fn state_is_kept_over_a_restart_and_a_rebuild() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-api-state");
        let path = state_path(Some(&dir), "shop").unwrap();
        assert_eq!(path, dir.join("api-state/shop.json"));
        let build = |config: &ApiConfig, previous: Option<&Arc<SiteApi>>| {
            SiteApi::reuse_or_build(config, None, Some(path.clone()), previous).unwrap()
        };
        let first = build(&config(100), None);
        learn(&first);
        first.save_state().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        // Values are not kept, only what they were like.
        assert!(!text.contains("90029") && !text.contains("4029"), "{text}");

        let restarted = build(&config(100), None);
        let list = restarted.inventory.list();
        assert_eq!(list["endpoints"][0]["path"], "/users/{id}");
        assert_eq!(list["endpoints"][0]["calls"], 30);
        assert_eq!(list["endpoints"][0]["distinct_sources"], 1);
        assert_eq!(restarted.bola.as_ref().unwrap().export_baselines().len(), 1);
        assert_eq!(
            restarted
                .sensitive
                .as_ref()
                .unwrap()
                .export_baselines()
                .len(),
            1
        );

        // A rebuild for a changed `api` takes over what was learned, within
        // the new bounds.
        let rebuilt = build(&config(1), Some(&first));
        assert!(!Arc::ptr_eq(&first, &rebuilt));
        let list = rebuilt.inventory.list();
        assert_eq!(list["endpoints"].as_array().unwrap().len(), 1);
        assert_eq!(list["endpoints"][0]["calls"], 30);

        // A file that is not ours starts afresh.
        std::fs::write(&path, "{\"version\": 9}").unwrap();
        assert_eq!(
            build(&config(100), None).inventory.list()["endpoints"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }
}
