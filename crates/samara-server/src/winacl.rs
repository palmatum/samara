// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who can change the server's database on Windows (B10): the owner and
//! DACL of the database, its directory and that directory's ancestors.
//! The parsing and the policy are shared with the agent
//! ([`samara_common::winacl`]); this adds the database's error messages.

pub use samara_common::winacl::Kind;

/// The owner and DACL of a path, checked for `kind`, as an error that says
/// what's wrong and how to fix it.
#[cfg(windows)]
pub fn check_path(path: &std::path::Path, me: &str, kind: Kind) -> anyhow::Result<()> {
    use anyhow::Context;
    let what = match kind {
        Kind::File => "database",
        Kind::Dir => "database directory",
        Kind::Ancestor | Kind::Shared => "database directory ancestor",
    };
    let (owner, dacl) = samara_common::winacl::read_path(path)
        .with_context(|| format!("{what} {}", path.display()))?;
    samara_common::winacl::check(&owner, dacl.as_deref(), me, kind).map_err(|why| {
        let fix = match kind {
            Kind::File => format!(
                "fix the directory, then reset the file to inherit from it: \
                 icacls \"{}\" /reset",
                path.display()
            ),
            Kind::Dir => format!(
                "restrict it to SYSTEM, Administrators and the service account: \
                 icacls \"{}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F \
                 *S-1-5-32-544:(OI)(CI)F *{me}:(OI)(CI)F (if someone else owns it, \
                 delete it and create it again as an administrator)",
                path.display()
            ),
            Kind::Ancestor | Kind::Shared => {
                "move the database somewhere else, or remove the access".into()
            }
        };
        anyhow::anyhow!("{what} {} {why}; {fix}", path.display())
    })
}

/// The `S-1-...` SID of the account the server runs as.
#[cfg(windows)]
pub fn current_user() -> anyhow::Result<String> {
    use anyhow::Context;
    samara_common::winacl::current_user().context("reading the server's account")
}
