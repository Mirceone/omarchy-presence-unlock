# Changelog

## v0.2.1

Apple Watch unlocking is more reliable, and an ARM64 package is available.

### Fixed

- The Watch is recognized on Bluetooth adapters that report it only once per
  scan, which left Presence Unlock refusing a Watch that was in range. Thanks to
  @brianmerchant for finding the cause and writing the new scanner (#14).
- Every unlock decision now relies on live Bluetooth signals, never on values
  BlueZ has cached, and only on signals sent by BlueZ itself (#14, #17).

### Changed

- Prebuilt packages are published for aarch64 as well as x86_64.
- serde_json and tokio are updated for security advisories (#16).

### If you installed from `main`

These problems were never in a release, but a build made with `install.sh` can
have them. Run the installer again to replace it.

- From 18 October to 27 December 2026, setup failed on Omarchy 4.5 and newer.
  Thanks to @brianmerchant for the fix (#15).
- For about half an hour on 27 December 2026, the daemon accepted Bluetooth
  signals forged by another program on the same computer (#17).

### Upgrading

Install the package for your machine, then run `omarchy-presence-unlock setup`
inside your Omarchy session. Enrolled devices are kept.

### Known limits

- While another app is scanning for Bluetooth devices, some adapters may report
  the Watch too rarely to unlock. The password always works.
- Right after waking from sleep, it can take several seconds before the Watch is
  heard again.
