//! The Omarchy hook that keeps the presence lock current.
//!
//! The lock is a copy of Omarchy's, so an Omarchy update that fixes the stock
//! lock does not reach it until setup generates it again. `omarchy update`
//! runs everything in `post-update.d` once the new packages are in place,
//! which is the moment to do that.

use super::paths;
use crate::atomic::write_atomic;
use std::{fs, path::Path};

/// Runs in the user's session, inside `omarchy update`. A failure must reach
/// the user: they would otherwise keep a lock screen without upstream's fixes.
const HOOK: &str = r#"#!/bin/bash
# Installed by `omarchy-presence-unlock setup`, removed by its uninstall.
# Regenerates the presence lock when an Omarchy update changed the stock one.
[[ -x /usr/bin/omarchy-presence-unlock ]] || exit 0
/usr/bin/omarchy-presence-unlock setup --if-outdated && exit 0
omarchy-notification-send -u critical "Presence Unlock needs attention" \
  "The lock screen could not be updated. Run: omarchy-presence-unlock doctor" || true
exit 1
"#;

/// # Errors
///
/// Returns an error when the hook cannot be written.
pub(super) fn install() -> Result<(), String> {
    install_at(&paths::update_hook_path()?)
}

fn install_at(path: &Path) -> Result<(), String> {
    let directory = path.parent().ok_or("invalid hook path")?;
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    write_atomic(path, HOOK, 0o755)
}

/// # Errors
///
/// Returns an error when the hook exists and cannot be removed.
pub(super) fn remove() -> Result<(), String> {
    paths::remove_if_present(&paths::update_hook_path()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// Omarchy creates `post-update.d` itself, but a user may have removed it.
    #[test]
    fn installing_creates_the_directory_and_replaces_an_older_hook() {
        let root = std::env::temp_dir().join(format!("opu-hook-{}", std::process::id()));
        let path = root.join("post-update.d/omarchy-presence-unlock");

        install_at(&path).unwrap();
        fs::write(&path, "older").unwrap();
        install_at(&path).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), HOOK);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_dir_all(root).unwrap();
    }
}
