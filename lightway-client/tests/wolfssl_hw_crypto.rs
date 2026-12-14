//! Confirms wolfSSL's run-time CPU detection on AArch64 - in particular on
//! Windows arm64, where the MSVC build only reaches the AArch64 assembly
//! because `settings.h` maps `_M_ARM64` onto `__aarch64__`, and where nothing
//! else tells us whether `-p:WolfSSLAarch64Asm=true` produced a binary that
//! actually takes the crypto-extension path at run time.
//!
//! Run it on an arm64 host with `--nocapture` to see the flags:
//!
//! ```text
//! cargo test -p lightway-client --test wolfssl_hw_crypto -- --nocapture
//! ```
#![cfg(all(feature = "wolfssl", target_arch = "aarch64"))]

/// wolfSSL and Rust read the same source for these bits (`HWCAP` on Linux,
/// `IsProcessorFeaturePresent` on Windows), so a disagreement means wolfSSL's
/// detection did not run - the `Aes` object kept its zeroed flags and AES-GCM
/// is quietly using the table-based C code.
#[test]
fn wolfssl_agrees_with_the_cpu() {
    let hw = lightway_core::wolfssl_hw_crypto().expect("wolfSSL AES-GCM context setup failed");

    let cpu_aes = std::arch::is_aarch64_feature_detected!("aes");
    let cpu_pmull = std::arch::is_aarch64_feature_detected!("pmull");

    println!(
        "wolfSSL: use_aes_hw_crypto={} use_pmull_hw_crypto={} use_sha3_hw_crypto={}",
        hw.aes, hw.pmull, hw.sha3
    );
    println!("CPU:     aes={cpu_aes} pmull={cpu_pmull}");

    assert_eq!(hw.aes, cpu_aes, "use_aes_hw_crypto disagrees with the CPU");
    assert_eq!(
        hw.pmull, cpu_pmull,
        "use_pmull_hw_crypto disagrees with the CPU"
    );
}
