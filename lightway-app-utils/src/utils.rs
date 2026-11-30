use std::path::Path;

use anyhow::Result;
use fs_mistrust::Mistrust;
#[cfg(any(linux, macos))]
use fs_mistrust::TrustedGroup;

/// Specifies the limits which `validate_configuration_file_path`
/// should enforce.
pub enum Validate {
    /// Ensure that only the file's owner can access (read or write)
    OwnerOnly,
    /// Ensure that only the file's owner can write but allow anyone
    /// to read
    AllowWorldRead,
}

impl Validate {
    /// Checks `path` against these limits, with `mistrust` deciding
    /// which owners and groups are acceptable.
    fn check(&self, mistrust: &Mistrust, path: &Path) -> Result<()> {
        let verifier = mistrust.verifier().require_file();
        let verifier = match self {
            Validate::OwnerOnly => verifier,
            Validate::AllowWorldRead => verifier.permit_readable(),
        };

        verifier.check(path)?;
        Ok(())
    }
}

/// Verifies whether input `path` points to a valid configuration file
/// present in filesystem. Validates that the ownership permissions
/// are acceptable.
pub fn validate_configuration_file_path(path: &Path, validate: Validate) -> Result<()> {
    let mut mistrust = Mistrust::builder();
    mistrust.controlled_by_env_var("LW_DANGEROUSLY_DISABLE_PERMISSIONS_CHECKS");

    // Mistrust trusts a single group, by default the running user's own.
    let own_group = mistrust.build()?;

    // Newer systemd sets credentials with extended ACLs. Since mistrust doesn't support ACLs,
    // mistrust will read the ACL mask (mask::r--) as regular group bits (g=r on root group).
    // We work around this by "trusting the root group", even if that's not what it means.
    #[cfg(any(linux, macos))]
    {
        let root_group = mistrust.trust_group(TrustedGroup::Id(0)).build()?;
        if validate.check(&root_group, path).is_ok() {
            return Ok(());
        }
    }

    validate.check(&own_group, path)
}
