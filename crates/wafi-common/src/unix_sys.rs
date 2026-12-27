//! Small, safe Unix OS wrappers for process-group termination and TOCTOU-free
//! directory-descriptor (`openat`/`mkdirat` + `O_NOFOLLOW`) filesystem access.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Send `SIGKILL` to the entire process group led by `pid` (`kill(-pid, SIGKILL)`).
///
/// Only valid when the child was spawned as its own process group leader
/// (e.g., via `CommandExt::process_group(0)`). Ignores invalid PIDs (0 or > i32::MAX).
pub fn kill_process_group(pid: u32) {
    if pid == 0 || pid > i32::MAX as u32 {
        return;
    }
    let pgid = -(pid as libc::pid_t);
    // SAFETY: `pgid` is strictly negative (`-pid` where `1 <= pid <= i32::MAX`),
    // targeting only the child's dedicated process group, never pid 0 or -1.
    unsafe {
        let _ = libc::kill(pgid, libc::SIGKILL);
    }
}

/// An open Unix directory descriptor pinned with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[derive(Debug)]
pub struct DirFd {
    fd: OwnedFd,
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn c_single_component(name: &str) -> io::Result<CString> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.as_bytes().contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid directory entry name",
        ));
    }
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL byte"))
}

fn open_dir_path_nofollow(path: &Path) -> io::Result<DirFd> {
    let c = c_path(path)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c` is a valid NUL-terminated path string; returned fd is checked >= 0
    // before transferring ownership into `OwnedFd`.
    let raw = unsafe { libc::open(c.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened, valid file descriptor owned exclusively here.
    Ok(DirFd {
        fd: unsafe { OwnedFd::from_raw_fd(raw) },
    })
}

impl DirFd {
    /// Open `path` as a real directory (refusing a symlink at `path`), creating
    /// any missing trailing components via `mkdirat` + `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
    ///
    /// `explicit_mode` is applied via `fchmod` only on newly created directories;
    /// when `None`, `default_mode` is passed to `mkdirat` so the process `umask` applies.
    pub fn open_or_create_nofollow(
        path: &Path,
        default_mode: u32,
        explicit_mode: Option<u32>,
    ) -> io::Result<Self> {
        match open_dir_path_nofollow(path) {
            Ok(dir) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Walk back to the nearest existing ancestor, collecting missing normal
        // components to create step-by-step via `mkdirat` + `openat(O_NOFOLLOW)`.
        let mut cur = path.to_path_buf();
        let mut missing: Vec<String> = Vec::new();
        loop {
            match std::fs::symlink_metadata(&cur) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let Some(name) = cur.file_name() else {
                        return Err(e);
                    };
                    let Some(name_str) = name.to_str() else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "non-UTF-8 directory component",
                        ));
                    };
                    missing.push(name_str.to_owned());
                    if !cur.pop() || cur.as_os_str().is_empty() {
                        cur = if path.is_absolute() {
                            PathBuf::from("/")
                        } else {
                            PathBuf::from(".")
                        };
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }

        // Reject any `..` components in the target path so traversal stays canonical.
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "parent directory traversal not allowed",
                ));
            }
        }

        // Pin the nearest existing ancestor with `O_DIRECTORY | O_NOFOLLOW` so an
        // attacker-controlled symlink ancestor cannot redirect creation.
        let mut dir = open_dir_path_nofollow(&cur)?;
        for name in missing.into_iter().rev() {
            dir = dir.mkdir_open(&name, default_mode, explicit_mode)?;
        }
        Ok(dir)
    }

    /// Ensure single-component subdirectory `name` exists beneath `self` and open
    /// it with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    pub fn mkdir_open(
        &self,
        name: &str,
        default_mode: u32,
        explicit_mode: Option<u32>,
    ) -> io::Result<Self> {
        let c = c_single_component(name)?;
        let mode = explicit_mode.unwrap_or(default_mode) as libc::mode_t;
        // SAFETY: `self.fd` is a valid directory fd and `c` is a NUL-terminated component.
        let mk = unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), mode) };
        let created = if mk == 0 {
            true
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                false
            } else {
                return Err(err);
            }
        };
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `self.fd` is a valid directory fd and `c` is a NUL-terminated component.
        let raw = unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened valid file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if let Some(m) = explicit_mode.filter(|_| created) {
            // SAFETY: `fd` is open and valid; `fchmod` sets only the explicit mode.
            unsafe {
                let _ = libc::fchmod(fd.as_raw_fd(), m as libc::mode_t);
            }
        }
        Ok(Self { fd })
    }

    /// Atomically create a new regular file `name` inside `self` with
    /// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
    ///
    /// When `explicit_mode` is `None`, `default_mode` is passed to `openat` so
    /// the process `umask` is honored; when `Some(m)`, `fchmod` enforces `m`.
    pub fn create_new_file(
        &self,
        name: &str,
        default_mode: u32,
        explicit_mode: Option<u32>,
    ) -> io::Result<File> {
        let c = c_single_component(name)?;
        let mode = explicit_mode.unwrap_or(default_mode) as libc::c_uint;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `self.fd` is a valid directory fd, `c` is a NUL-terminated component,
        // and `mode` is passed as `c_uint` matching C variadic promotion rules.
        let raw = unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags, mode) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened, valid file descriptor owned exclusively here.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        if let Some(m) = explicit_mode {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(m));
        }
        Ok(file)
    }
}
