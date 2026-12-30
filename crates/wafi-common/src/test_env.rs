//! What a test needs from outside the repository: a variable naming test
//! data or a service, a program, a kernel feature. Without it a test passes
//! without running, which a plain `cargo test` on a laptop wants; the gate
//! sets `WAFI_TEST_STRICT=1`, and then a missing dependency fails the test
//! instead, so a green gate means every test ran
//! (docs/development/testing.md).

/// Whether missing dependencies fail tests (`WAFI_TEST_STRICT` set, and not
/// to `0` or empty).
pub fn strict() -> bool {
    std::env::var_os("WAFI_TEST_STRICT").is_some_and(|v| !v.is_empty() && v != "0")
}

/// The value of `var`, which names something a test needs. Unset (or
/// empty): `None`, after saying the test is skipped; in strict mode a
/// panic, "<var> is not set (WAFI_TEST_STRICT)".
pub fn require(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(value) if !value.is_empty() => Some(value),
        _ => {
            missing(&format!("{var} is not set"));
            None
        }
    }
}

/// Reports a dependency the test cannot run without (`what` says which):
/// in strict mode a panic, otherwise a note that the test is skipped. The
/// test returns after it.
pub fn missing(what: &str) {
    if strict() {
        panic!("{what} (WAFI_TEST_STRICT)");
    }
    eprintln!("{what}: skipping");
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_set_variable_is_returned() {
        // PATH is set wherever tests run.
        assert!(super::require("PATH").is_some());
    }

    #[test]
    fn an_unset_variable_skips_or_fails() {
        let var = "WAFI_TEST_ENV_NEVER_SET";
        if super::strict() {
            let caught = std::panic::catch_unwind(|| super::require(var));
            let message = caught.unwrap_err();
            let message = message.downcast_ref::<String>().unwrap();
            assert_eq!(message, &format!("{var} is not set (WAFI_TEST_STRICT)"));
        } else {
            assert_eq!(super::require(var), None);
        }
    }
}
