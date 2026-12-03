pub mod certgen;
pub mod connection;
pub mod packet_codec;

pub fn get_test_timeout() -> u64 {
    if cfg!(target_arch = "riscv64") {
        5000
    } else {
        2000
    }
}

/// Whether a test that needs expresslane should be skipped because this
/// CPU cannot run it (see [`lightway_core::aes_gcm_accelerated`]).
///
/// The skip is written straight to stderr rather than with `eprintln!`,
/// which the test harness captures, so it shows up in test logs.
pub fn skip_without_expresslane() -> bool {
    use std::io::Write as _;

    let skip = !lightway_core::aes_gcm_accelerated();
    if skip {
        let thread = std::thread::current();
        let test = thread.name().unwrap_or("<unknown>");
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: CPU lacks AES-GCM acceleration, expresslane is disabled"
        );
    }
    skip
}
