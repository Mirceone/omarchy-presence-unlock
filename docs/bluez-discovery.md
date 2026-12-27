# Sparse Apple Watch evidence on BlueZ

## Findings

The reported HCI trace shows advertising reports in bursts about 10 seconds
apart with controller duplicate filtering enabled. That cannot satisfy the
unchanged default policy: two qualifying samples in 3000 ms, latest no older
than 2500 ms, with at least 50 ms between counted samples. Strong RSSI and an
active discovery session do not establish sufficient fresh evidence.

`DuplicateData=true` requests repeated BlueZ ManufacturerData / ServiceData
notifications. It does not promise to disable controller duplicate filtering.
The inspected Aurora kernel source (`hci_active_scan_sync` in
`net/bluetooth/hci_sync.c`) defaults to controller duplicate filtering and only
disables it for specific conditions, including advertisement monitoring and a
strict-duplicate-filter quirk with result filtering. The application should not
assume a discovery filter overrides that controller setting.

The previous `discover_devices_with_changes` path also replayed cached devices,
converted every Device1 property change into DeviceAdded, and read cached RSSI
and payloads with a newly generated timestamp. A 50 ms spacing rule cannot
establish packet provenance. Besides causing misleading diagnostics, that path
could turn unrelated cached property updates into authorization evidence.

References:

- [BlueZ 5.87 Adapter API](https://github.com/bluez/bluez/blob/5.87/doc/org.bluez.Adapter.rst)
- [bluer discovery implementation](https://github.com/bluez/bluer/blob/master/bluer/src/adapter.rs)
- [Linux active discovery implementation](https://github.com/torvalds/linux/blob/master/net/bluetooth/hci_sync.c)

## Scanner design

The scanner uses stable Adapter1 methods on a private D-Bus connection and holds
one discovery session for as long as it runs. No adapter power cycling, Bluetooth
service restart, experimental monitor registration, direct HCI commands, or added
privileges are involved. Cancelling the scanner closes its connection and
releases its session.

### Restarting the scan

Once per second the scanner checks how often each enrolled device was heard. If a
device heard in the last 30 seconds was not heard repeatedly in the last one, the
scanner changes its discovery filter between two RSSI floors, -127 and -126 dBm.
Neither filters anything out, but BlueZ restarts the scan when its merged filter
changes (`update_discovery_filter` in `src/adapter.c`), which gives the
controller a new scan period instead of waiting for the next burst. An absent
device causes no restarts, and neither does a controller that repeats reports.

Stopping and starting discovery would restart the scan too, but ending the last
session has side effects: BlueZ deletes temporary non-connectable devices,
invalidates every RSSI, and turns `Discovering` off, which makes an open Omarchy
Bluetooth panel start its own discovery at the same moment.

While another client scans without an RSSI floor, BlueZ ignores ours, so changing
it does not disturb that scan. The other client's scan periods then set the pace.

### What counts as evidence

- **Sender.** Only signals from the unique name that owns `org.bluez` are
  believed. The system bus delivers a signal addressed directly to the scanner
  whoever sent it, so match rules alone do not establish this.
- **Provenance.** RSSI and payload must come from one signal: a Device1
  PropertiesChanged, or the InterfacesAdded that announces a new device in
  response to its advertisement. Cached values are never evidence.
- **Names and service UUIDs.** BlueZ announces these when they change, not with
  each advertisement, so the last known value is remembered until BlueZ forgets
  the device. They identify a device; they never show that it is present.
- **Lock assertions.** One without RSSI, including when RSSI was invalidated in
  the same signal, revokes previous evidence but never adds a sample.

A Watch sample requires live RSSI and ManufacturerData together. Equal payload
bytes in separate reports are permitted; an unchanged unlocked Watch is expected
to repeat its payload. Spacing, signal threshold, identity matching, lock-state
evaluation, sample window, freshness, PAM protocol, and password fallback are
unchanged.

Signals from devices that are not enrolled are discarded before the bounded
queue. Signal receipt time is retained through that queue rather than replaced at
policy evaluation. Queue overflow, transport failure, a BlueZ restart, or the end
of the discovery session stops the scanner, and the daemon loop then invalidates
all evidence and starts again.

Every 30 seconds, diagnostics report scan restarts, interested signals, missing
RSSI, report gaps, and per-profile counted samples, last qualifying age and
decision. No keys, addresses, names, or advertising bytes are logged. `doctor`
remains a setup check; passing it does not establish that packet cadence can
satisfy the policy.

## Validation

Regression tests use real D-Bus message marshalling and the existing fleet policy.
They cover repeated identical live payloads, unrelated or partial signals, forged
senders, new and already known devices, wrong adapters, invalid RSSI, 10-second
bursts, weak signal, identity mismatch, lock revocation, expiry, the end of
discovery, and when a scan restart is due.

The scanner was also run against a simulated BlueZ on a private bus that reports
each device once per scan. The restart method follows from the source of BlueZ
5.66, 5.87 and 5.88.

Hardware testing of the current scanner, with an Apple Watch on one x86_64 PC
running Omarchy 4.6.3:

- The unlocked Watch authorized an unlock on the first attempt, 4 out of 4 times.
- With the Watch locked, all 11 attempts were refused. Unlocking the Watch
  restored authorization.
- Over six minutes awake, the longest gap between reports was 1.6 seconds, with
  0 to 3 scan restarts per 30 seconds.
- After a 10-second suspend, the scanner recovered by itself. The first two
  attempts were refused and the third, 9 seconds after waking, succeeded.
- Omarchy's Bluetooth panel worked normally and still found other devices.

Hardware testing reported by the contributor, for the first version of this
scanner, which stopped and started discovery once per second:

- MacBook Pro 14-inch (2021), Apple M1 Pro.
- Native Omarchy 4.5 on aarch64.
- Aurora kernel 7.2.11-14-1-ARCH; BlueZ 5.87-2.
- Before the patch: alternating `DENY stale` and `DENY insufficient-samples`.
  HCI capture showed controller duplicate filtering and advertising reports in
  approximately 10-second bursts.
- With the patched daemon: consistent `ALLOW`; the installed version passed
  all doctor checks and an actual Watch unlock succeeded.
- Removing and locking the Watch correctly prevented unlocking.
- The combined working tree passed 159 workspace tests, including six new
  scanner regressions; Clippy passed for the daemon and protocol crates.

These results establish working authorization on the tested setup. They do not
prove that the controller filter was explicitly disabled, explain the exact
controller/firmware cause, or establish continuous reliability on other systems.
No IRKs, Bluetooth identifiers, or raw captures accompany this report.

## Remaining limitations

Only one short suspend has been tested. Longer sleep and reboot behavior have not
been verified. The clock and fail-closed transport handling are not substitutes
for those hardware tests.

While another client scans, the scanner cannot always restart the scan, so a
controller that filters duplicates may deliver too few reports to authorize.
Restarts also create short scan gaps and add controller work while a device is
near; radio load and power use need measurement.

BlueZ can coalesce notifications, and the scanner denies when a signal lacks
required fields. Signals are live host notifications, not HCI packet IDs or radio
timestamps. This change never counts a cached property read, but cannot recover
reports suppressed below D-Bus. A future packet transport would need separately
reviewed access and packet timestamp handling if this conservative stable API
path is insufficient.

On another system, compare HCI scan periods and fresh Watch report cadence with
the diagnostic counters. Verify authorization, locked/off-wrist denial, stale
evidence denial, and password fallback independently. If qualifying reports
remain roughly 10 seconds apart, retain denial and investigate the
controller/driver path; do not widen evidence lifetimes or reduce sample counts.

The scanner branch is independent of the Omarchy 4.5 setup compatibility fix.
Hardware testing used the working installation with both changes; standalone
branch checks are documented in the pull request. Automated tests do not
establish radio behavior, installation behavior, sleep/wake, or reboot reliability.
