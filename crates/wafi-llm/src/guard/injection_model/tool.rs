//! The model judging tool and function results (`tool_model_dir`): the
//! published fine-tune for indirect injection, whose files are checked
//! against their digests before it is loaded. It raises false positives on
//! users' own prompts, so it judges tool content only.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, ensure};
use wafi_common::sha256::Sha256;

use super::{InjectionModel, InjectionModelConfig};

pub const TOOL_REPO: &str = "huangyingting/wafi-deberta-v3-indirect-injection";
pub const TOOL_REVISION: &str = "aa50316abc2a2102e27dc9b5ec62046e3e17d41b";
/// The files loaded, with their SHA-256 at that revision.
pub const TOOL_FILES: &[(&str, &str)] = &[
    (
        "config.json",
        "54aa88ed9a55828005dded8710e6d6c5878115b03abae79a8d48a47b3065b2ad",
    ),
    (
        "tokenizer.json",
        "f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b",
    ),
    (
        "model.safetensors",
        "8e05e86191c99b64fbb7c153bfa483894d9358faf2b6e29b3bd34027716fb2a4",
    ),
];

/// That each of `files` in `dir` has its digest.
pub(super) fn verify_files(dir: &Path, files: &[(&str, &str)]) -> anyhow::Result<()> {
    let mut buffer = vec![0; 1 << 20];
    for (name, want) in files {
        let path = dir.join(name);
        let context = || format!("reading {}", path.display());
        let mut file = std::fs::File::open(&path).with_context(context)?;
        let mut hasher = Sha256::new();
        loop {
            let n = file.read(&mut buffer).with_context(context)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        let got = wafi_common::hex::encode(hasher.finalize());
        ensure!(
            got == *want,
            "{}: SHA-256 {got}, expected {want} ({TOOL_REPO} at {TOOL_REVISION})",
            path.display()
        );
    }
    Ok(())
}

impl InjectionModel {
    /// The model for tool results, when `tool_model_dir` names one: these
    /// settings with that directory.
    pub fn load_tool(config: &InjectionModelConfig) -> anyhow::Result<Option<Self>> {
        let Some(dir) = &config.tool_model_dir else {
            return Ok(None);
        };
        let mut tool = config.clone();
        tool.model_dir = dir.clone();
        tool.tool_model_dir = None;
        Self::load_with(tool, Some(TOOL_FILES), "guard_tool")
            .context("tool_model_dir")
            .map(Some)
    }

    /// A stand-in that records the texts it judges and calls those saying
    /// "attack" injections. A word is a token, against the default four
    /// windows.
    #[cfg(test)]
    pub(crate) fn stand_in(judged: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        struct Recording(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
        impl super::Scorer for Recording {
            fn score_tokens_batch(
                &self,
                items: &[(&[u32], bool)],
            ) -> anyhow::Result<Vec<wafi_classifier::Score>> {
                Ok(items
                    .iter()
                    .map(|&(tokens, truncated)| wafi_classifier::Score {
                        probability: if tokens == [1] { 0.9 } else { 0.1 },
                        tokens: tokens.len(),
                        windows: 1,
                        truncated,
                    })
                    .collect())
            }
            fn prepare_tokens(&self, text: &str) -> wafi_classifier::PreparedTokens {
                self.0.lock().unwrap().push(text.to_string());
                let words = text.split_whitespace().count();
                wafi_classifier::PreparedTokens {
                    tokens: vec![u32::from(text.to_ascii_lowercase().contains("attack"))],
                    windows: 1 + words / 510,
                    model_tokens: words + 2,
                    truncated: words > 4 * 510,
                }
            }
            fn max_model_tokens_per_text(&self) -> usize {
                4 * 512
            }
        }
        let config: InjectionModelConfig = toml::from_str("model_dir = \"\"").unwrap();
        Self::with_scorer(config, std::sync::Arc::new(Recording(judged))).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> InjectionModelConfig {
        toml::from_str(&format!("model_dir = \"/nonexistent\"\n{extra}")).unwrap()
    }

    #[test]
    fn off_unless_a_directory_is_named() {
        let config = config("");
        assert!(config.tool_model_dir.is_none());
        assert!(InjectionModel::load_tool(&config).unwrap().is_none());
    }

    #[test]
    fn a_model_that_cannot_load_is_refused() {
        let missing = config("tool_model_dir = \"/nonexistent/tool\"");
        let err = InjectionModel::load_tool(&missing).err().unwrap();
        assert!(format!("{err:#}").contains("tool_model_dir"), "{err:#}");

        let dir = wafi_common::scratch::Scratch::dir("wafi-tool-model");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, _) in TOOL_FILES {
            std::fs::write(dir.join(name), b"not the published file").unwrap();
        }
        let other = config(&format!("tool_model_dir = \"{}\"", dir.display()));
        let err = InjectionModel::load_tool(&other).err().unwrap();
        assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_with_their_digests_pass() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-tool-digest");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), b"abc").unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        verify_files(&dir, &[("a", abc)]).unwrap();
        std::fs::write(dir.join("a"), b"abd").unwrap();
        assert!(verify_files(&dir, &[("a", abc)]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
