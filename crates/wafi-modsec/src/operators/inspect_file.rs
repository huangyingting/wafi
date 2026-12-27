//! `@inspectFile`: an external program approves the value (ModSecurity v3's
//! `operators/inspect_file.cc`). The program gets the value as its one
//! argument; output starting with `1` approves it (no match); any other
//! output, none, or a program that cannot run is a match (the value is not
//! approved). A value with a NUL byte cannot be passed whole and is not
//! approved either. CRS-era rules run it on `FILES_TMPNAMES` to scan
//! uploads.
//!
//! Beyond v3: the program is killed after [`TIMEOUT`] (no verdict, a
//! match), and at most [`MAX_OUTPUT`] bytes of its output are read. The
//! program runs in the request's thread, as in v3: a rule set that uses it
//! is choosing to wait for it. v3's Lua approvers are not supported (the
//! rule is refused at load).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};

/// How long a program may take.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// How much of its output is read.
pub const MAX_OUTPUT: u64 = 4096;

/// The `@inspectFile` operator.
pub struct InspectFileOperator {
    program: PathBuf,
}

impl InspectFileOperator {
    /// The operator running `program` (resolved beside the rule file).
    pub fn new(program: &str) -> Result<Self> {
        let path = PathBuf::from(program.trim());
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lua"))
        {
            return Err(Error::parse(
                format!("@inspectFile {program}: Lua scripts are not supported"),
                "",
            ));
        }
        if !path.is_file() {
            return Err(Error::parse(
                format!("@inspectFile: failed to open file: {program}"),
                "",
            ));
        }
        Ok(Self { program: path })
    }

    /// The program's verdict on `value`: `true` for a match (not approved).
    fn rejects(&self, value: &[u8]) -> bool {
        self.rejects_with_timeout(value, TIMEOUT)
    }

    fn rejects_with_timeout(&self, value: &[u8], timeout: Duration) -> bool {
        if value.contains(&0) {
            return true;
        }
        #[cfg(unix)]
        let mut cmd = {
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::process::CommandExt;
            let argument = std::ffi::OsStr::from_bytes(value).to_os_string();
            let mut cmd = Command::new(&self.program);
            // Put the child in its own process group so timeout termination can
            // SIGKILL wrapper scripts AND any grandchild scanners holding stdout open.
            cmd.arg(argument).process_group(0);
            cmd
        };
        #[cfg(not(unix))]
        let mut cmd = {
            let argument = String::from_utf8_lossy(value).into_owned();
            let mut cmd = Command::new(&self.program);
            cmd.arg(argument);
            cmd
        };
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            return true;
        };
        let kill_and_reap = |child: &mut std::process::Child| {
            #[cfg(unix)]
            wafi_common::unix_sys::kill_process_group(child.id());
            let _ = child.kill();
            let _ = child.wait();
        };
        let Some(stdout) = child.stdout.take() else {
            kill_and_reap(&mut child);
            return true;
        };
        let deadline = Instant::now() + timeout;
        // Read in a thread, so the wait can end at the timeout.
        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut output = Vec::new();
            let read = stdout.take(MAX_OUTPUT).read_to_end(&mut output);
            let _ = sender.send(read.map(|_| output));
        });
        match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(output)) => {
                let verdict = loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break output.first() != Some(&b'1'),
                        Ok(None) => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if remaining.is_zero() {
                                kill_and_reap(&mut child);
                                break true;
                            }
                            std::thread::sleep(remaining.min(Duration::from_millis(5)));
                        }
                        Err(_) => {
                            kill_and_reap(&mut child);
                            break true;
                        }
                    }
                };
                let _ = reader.join();
                verdict
            }
            _ => {
                kill_and_reap(&mut child);
                let _ = reader.join();
                true
            }
        }
    }
}

impl Operator for InspectFileOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        if self.rejects(&bytes) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "inspectFile"
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn timeout_kills_entire_process_group_including_grandchildren() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-inspect-pgid");
        let script = dir.join("hang.sh");
        let pidfile = dir.join("grandchild.pid");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nsleep 30 &\necho $! > {}\nwait\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let data = dir.join("payload.bin");
        std::fs::write(&data, b"hello").unwrap();

        let op = InspectFileOperator::new(script.to_str().unwrap()).unwrap();
        let start = Instant::now();
        let rejected = op.rejects_with_timeout(
            data.to_str().unwrap().as_bytes(),
            Duration::from_millis(250),
        );
        assert!(rejected, "@inspectFile timeout must fail closed");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "@inspectFile must not hang waiting on grandchild holding stdout open"
        );
        if let Ok(text) = std::fs::read_to_string(&pidfile) {
            if let Ok(pid) = text.trim().parse::<u32>() {
                // Wait briefly for kernel process teardown after SIGKILL.
                std::thread::sleep(Duration::from_millis(50));
                assert!(
                    !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                    "grandchild process {pid} survived process-group SIGKILL"
                );
            }
        }
    }
}
