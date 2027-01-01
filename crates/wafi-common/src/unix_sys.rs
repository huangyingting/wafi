//! Small, safe Unix OS wrappers for process-group termination and TOCTOU-free
//! directory-descriptor (`openat`/`mkdirat` + `O_NOFOLLOW`) filesystem access.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

/// Send `SIGKILL` to the entire process group led by `pid` (`kill(-pid, SIGKILL)`).
///
/// Only valid when the child was spawned as its own process group leader
/// (e.g., via `CommandExt::process_group(0)`). Ignores invalid PIDs (<= 1 or > pid_t::MAX).
pub fn kill_process_group(pid: u32) {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return;
    };
    if pid_t <= 1 {
        return;
    }
    let pgid = -pid_t;
    // SAFETY: `pgid` is guaranteed `<= -2` (never 0 or -1), targeting only
    // the child's dedicated process group.
    unsafe {
        let _ = libc::kill(pgid, libc::SIGKILL);
    }
}

/// An open Unix directory descriptor pinned with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[derive(Debug)]
pub struct DirFd {
    fd: OwnedFd,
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

fn open_anchor_dir(root: bool) -> io::Result<DirFd> {
    let anchor = if root { c"/" } else { c"." };
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `anchor` is a static NUL-terminated C string (`"/"` or `"."`);
    // returned fd is checked >= 0 before transferring ownership into `OwnedFd`.
    let raw = unsafe { libc::open(anchor.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DirFd {
        // SAFETY: `raw` is a newly opened, valid file descriptor owned exclusively here.
        fd: unsafe { OwnedFd::from_raw_fd(raw) },
    })
}

impl DirFd {
    /// Open `path` as a real directory by stepping through every component from
    /// `/` or `.` via `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and
    /// creating any missing trailing components via `mkdirat` + `openat`.
    ///
    /// Rejects empty paths, NUL bytes, `..` traversal components, and any
    /// symlink at intermediate or final components (including paths with
    /// trailing `/` or `/.`). `explicit_mode` is applied via `fchmod` only on
    /// newly created directories; when `None`, `default_mode` is passed to
    /// `mkdirat` so the process `umask` applies.
    pub fn open_or_create_nofollow(
        path: &Path,
        default_mode: u32,
        explicit_mode: Option<u32>,
    ) -> io::Result<Self> {
        let raw_bytes = path.as_os_str().as_bytes();
        if raw_bytes.is_empty() || raw_bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid directory path",
            ));
        }

        let mut is_absolute = false;
        let mut normals: Vec<&str> = Vec::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => is_absolute = true,
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "parent directory traversal not allowed",
                    ));
                }
                Component::Normal(name) => {
                    let s = name.to_str().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 directory component")
                    })?;
                    normals.push(s);
                }
                Component::Prefix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported path prefix",
                    ));
                }
            }
        }

        let mut dir = open_anchor_dir(is_absolute)?;
        let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        for name in normals {
            let c = c_single_component(name)?;
            // SAFETY: `dir.fd` is a valid directory fd and `c` is a NUL-terminated single component.
            let raw = unsafe { libc::openat(dir.fd.as_raw_fd(), c.as_ptr(), open_flags) };
            if raw >= 0 {
                dir = DirFd {
                    // SAFETY: `raw` is a newly opened valid file descriptor.
                    fd: unsafe { OwnedFd::from_raw_fd(raw) },
                };
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    dir = dir.mkdir_open(name, default_mode, explicit_mode)?;
                } else {
                    return Err(err);
                }
            }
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
