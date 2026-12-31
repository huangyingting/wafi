//! What ships in the repository loads with the full product: the example
//! configuration and the security policies (their `llm` settings belong to
//! the LLM module).

use std::path::PathBuf;

use wafi_core::config::Config;
use wafi_core::security::feeds::Feeds;
use wafi_core::security::policy::Policy;

fn compile(text: &str, config: &Config) -> anyhow::Result<Policy> {
    Policy::compile(Policy::parse(text)?, &Feeds::new(None), config)
}

/// The standalone example configuration (its sites and routes are what
/// the example policy attaches to).
fn example_config() -> Config {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/standalone/gateway.example.toml");
    Config::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn shipped_example_is_valid() {
    wafi_gateway::install();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/standalone/gateway.example.toml");
    let text = std::fs::read_to_string(path).unwrap();
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    assert!(config.security.policy_file.is_some());
    assert!(
        config.ext.contains("keys_file"),
        "the auth module's settings"
    );
}

#[test]
fn shipped_policies_compile() {
    wafi_gateway::install();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The LLM gateway policy serves the LLM API alone (no sites); the
    // standalone example policy names the example configuration's sites.
    for (file, config) in [
        ("deploy/gateway/security.toml", Config::default()),
        ("deploy/standalone/security.example.toml", example_config()),
    ] {
        let mut text = std::fs::read_to_string(root.join(file)).unwrap();
        // The probes rule refuses Spring Boot Actuator paths (`/actuator/env`
        // and the like); a bulk rename once turned it into `fleet/actuator/`.
        assert!(text.contains(r"xmlrpc\.php|actuator/|"), "{file}");
        // The model the WaFi policy names exists only on gateways: use
        // the test model, or leave the section out.
        let deployed = "/var/lib/wafi/models/prompt-injection";
        match wafi_common::test_env::require("WAFI_TEST_GUARD_MODEL") {
            Some(model) => {
                text = text.replace(
                    &format!("model_dir = \"{deployed}\""),
                    &format!("model_dir = \"{model}\""),
                )
            }
            None => {
                if let Some(at) = text.find("\n[defaults.llm.injection_model]") {
                    let end = text[at + 1..]
                        .find("\n[")
                        .map_or(text.len(), |e| at + 1 + e);
                    text.replace_range(at..end, "");
                }
            }
        }
        let policy = compile(&text, &config).unwrap_or_else(|e| panic!("{file}: {e:#}"));
        assert!(
            policy.auto_ban.is_some() && !policy.rules.is_empty(),
            "{file}"
        );
        assert_eq!(policy.feed_urls.len(), 2, "{file}");
    }
}

/// The example policy's commented API protection parses as it reads.
#[test]
fn shipped_api_example_parses() {
    // Installed here too: parsing a policy reads the installed modules, and
    // without them it would install the bare core for the whole binary, the
    // other tests' installs then ignored (they failed when this ran first).
    wafi_gateway::install();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text =
        std::fs::read_to_string(root.join("deploy/standalone/security.example.toml")).unwrap();
    let example: String = text
        .lines()
        .skip_while(|l| !l.starts_with("# [sites.app.api]"))
        .take_while(|l| *l != "#")
        .map(|l| format!("{}\n", l.trim_start_matches("# ")))
        .collect();
    let file = Policy::parse(&example).unwrap_or_else(|e| panic!("{example}: {e:#}"));
    let api: wafi_core::api::ApiConfig = toml::Value::Table(file.sites["app"].api.clone().unwrap())
        .try_into()
        .unwrap();
    assert!(api.openapi.is_some() && api.bola.is_some() && !api.policy.is_empty());
}
