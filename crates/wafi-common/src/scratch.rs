//! Scratch directories and files for tests: under the system's temp
//! directory, named apart for each process and call, and removed when the
//! guard is dropped (so also when the test fails and unwinds).

use std::path::{Path, PathBuf};

/// A scratch directory or file, removed on drop.
#[derive(Debug)]
pub struct Scratch(PathBuf);

/// A fresh name under the temp directory: `prefix-<pid>-<random><ext>`.
fn name(prefix: &str, ext: &str) -> PathBuf {
    name_in(&std::env::temp_dir(), prefix, ext)
}

fn name_in(parent: &Path, prefix: &str, ext: &str) -> PathBuf {
    parent.join(format!(
        "{prefix}-{}-{:x}{ext}",
        std::process::id(),
        crate::rand::u64(..)
    ))
}

impl Scratch {
    /// A new, empty directory.
    pub fn dir(prefix: &str) -> Self {
        Self::dir_in(&std::env::temp_dir(), prefix)
    }

    /// A new, empty directory in `parent` (a test that needs a path
    /// relative to the working directory).
    pub fn dir_in(parent: &Path, prefix: &str) -> Self {
        let path = name_in(parent, prefix, "");
        std::fs::create_dir_all(&path).expect("create a scratch directory");
        Self(path)
    }

    /// A path for a file (not created), ending in `.ext`.
    pub fn file(prefix: &str, ext: &str) -> Self {
        Self(name(prefix, &format!(".{ext}")))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.0.is_dir() {
            let _ = std::fs::remove_dir_all(&self.0);
        } else {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Scratch;

    #[test]
    fn scratch_paths_go_when_dropped() {
        let dir = Scratch::dir("wafi-scratch-test");
        std::fs::write(dir.join("x"), "1").unwrap();
        let file = Scratch::file("wafi-scratch-test", "txt");
        std::fs::write(&file, "1").unwrap();
        let inner = Scratch::dir_in(&dir, "inner");
        assert!(inner.starts_with(&*dir) && inner.is_dir());
        let (d, f) = (dir.to_path_buf(), file.to_path_buf());
        assert!(d.is_dir() && f.is_file());
        drop((inner, dir, file));
        assert!(!d.exists() && !f.exists());
    }
}
