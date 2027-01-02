//! What a policy from disk may name on the host, and the check that one sent
//! over the admin API adds nothing to it.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::{Context, ensure};

use super::PolicyFile;

/// Host-trusted local filesystem paths (scoped strictly by role), secret-bearing
/// feeds, and endpoints loaded from the local on-disk `policy_file`. Remote HTTP
/// policy submissions (`POST /admin/v1/security/policy/validate` and
/// `POST /admin/v1/security/policy`) may keep these unchanged in their original
/// role, but cannot introduce new local filesystem paths, reuse a path across
/// roles (e.g. `intel.export_token_file` as an `ip_sets.*.file`), redirect
/// `bearer_token_file` to a different URL, mutate `antivirus.clamd`, or alter
/// extension endpoints/credential files.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrustedPolicyRefs {
    #[serde(default)]
    pub ip_set_files: HashSet<PathBuf>,
    #[serde(default)]
    pub geo_country_db: Option<PathBuf>,
    #[serde(default)]
    pub geo_asn_db: Option<PathBuf>,
    /// `sites.*.api.openapi`.
    #[serde(default)]
    pub api_openapi_files: HashSet<PathBuf>,
    /// `sites.*.api.grpc.descriptor_set`.
    #[serde(default)]
    pub api_descriptor_sets: HashSet<PathBuf>,
    #[serde(default)]
    pub intel_export_token_file: Option<PathBuf>,
    #[serde(default)]
    pub bearer_token_feeds: HashSet<(String, PathBuf)>,
    #[serde(default)]
    pub feed_urls: HashSet<String>,
    #[serde(default)]
    pub antivirus_clamd: Option<String>,
    #[serde(default)]
    pub ext_sensitive: BTreeMap<String, toml::Value>,
}

fn collect_ext_sensitive(
    prefix: &str,
    value: &toml::Value,
    out: &mut BTreeMap<String, toml::Value>,
) {
    match value {
        toml::Value::Table(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if matches!(
                    k.as_str(),
                    "endpoint" | "auth" | "model_dir" | "url" | "clamd"
                ) || k.ends_with("_file")
                    || k.ends_with("_dir")
                    || k.ends_with("_path")
                    || k.ends_with("_database")
                {
                    out.insert(path, v.clone());
                } else {
                    collect_ext_sensitive(&path, v, out);
                }
            }
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_ext_sensitive(&format!("{prefix}[{idx}]"), item, out);
            }
        }
        _ => {}
    }
}

impl PolicyFile {
    /// Extract the set of host-trusted local file references, secret-bearing
    /// feeds, and sensitive endpoints from a policy loaded from local disk.
    pub fn extract_trusted_refs(&self) -> TrustedPolicyRefs {
        let mut refs = TrustedPolicyRefs::default();
        for source in self.ip_sets.values() {
            if let Some(p) = &source.file {
                refs.ip_set_files.insert(p.clone());
            }
            if let Some(url) = &source.url {
                refs.feed_urls.insert(url.clone());
                if let Some(tok) = &source.bearer_token_file {
                    refs.bearer_token_feeds.insert((url.clone(), tok.clone()));
                }
            }
        }
        refs.geo_country_db = self.geo.country_database.clone();
        refs.geo_asn_db = self.geo.asn_database.clone();
        for (_, openapi, descriptor_set) in self.api_files() {
            refs.api_openapi_files.extend(openapi);
            refs.api_descriptor_sets.extend(descriptor_set);
        }
        refs.intel_export_token_file = self.intel.as_ref().map(|i| i.export_token_file.clone());
        if let Some(av) = &self.antivirus {
            refs.antivirus_clamd = Some(av.clamd.clone());
        }
        for (section, value) in self.ext_values() {
            collect_ext_sensitive(&section, &value, &mut refs.ext_sensitive);
        }
        refs
    }

    /// Verify that a policy submitted over the HTTP admin API does not
    /// introduce arbitrary host filesystem paths, swap paths across roles,
    /// redirect secret token files to new URLs, target private/internal SSRF
    /// destinations, or alter host-only sockets/endpoints.
    pub fn validate_remote_submission(&self, trusted: &TrustedPolicyRefs) -> anyhow::Result<()> {
        for (name, source) in &self.ip_sets {
            if let Some(path) = &source.file {
                ensure!(
                    trusted.ip_set_files.contains(path),
                    "ip_sets.{name}.file cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
            if let Some(tok) = &source.bearer_token_file {
                let url = source.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("ip_sets.{name}.bearer_token_file requires a trusted url")
                })?;
                ensure!(
                    trusted
                        .bearer_token_feeds
                        .contains(&(url.to_string(), tok.clone())),
                    "ip_sets.{name}.bearer_token_file cannot reference a new file or redirect to a different url via HTTP policy API"
                );
            }
            if let Some(url) = &source.url
                && !trusted.feed_urls.contains(url)
            {
                crate::security::feeds::validate_public_feed_url(url)
                    .with_context(|| format!("ip_sets.{name}.url"))?;
            }
        }
        if let Some(path) = &self.geo.country_database {
            ensure!(
                trusted.geo_country_db.as_ref() == Some(path),
                "geo.country_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(path) = &self.geo.asn_database {
            ensure!(
                trusted.geo_asn_db.as_ref() == Some(path),
                "geo.asn_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        for (at, openapi, descriptor_set) in self.api_files() {
            if let Some(path) = &openapi {
                ensure!(
                    trusted.api_openapi_files.contains(path),
                    "{at}.api.openapi cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
            if let Some(path) = &descriptor_set {
                ensure!(
                    trusted.api_descriptor_sets.contains(path),
                    "{at}.api.grpc.descriptor_set cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
        }
        if let Some(intel) = &self.intel {
            ensure!(
                trusted.intel_export_token_file.as_ref() == Some(&intel.export_token_file),
                "intel.export_token_file cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(av) = &self.antivirus {
            ensure!(
                trusted.antivirus_clamd.as_deref() == Some(av.clamd.as_str()),
                "antivirus.clamd cannot introduce or change local socket/TCP endpoints via HTTP policy API"
            );
        }
        let mut incoming_ext = BTreeMap::new();
        for (section, value) in self.ext_values() {
            collect_ext_sensitive(&section, &value, &mut incoming_ext);
        }
        for (key, value) in &incoming_ext {
            ensure!(
                trusted.ext_sensitive.get(key) == Some(value),
                "extension field `{key}` cannot introduce or change local files/endpoints via HTTP policy API"
            );
        }
        Ok(())
    }
}
