//! Stable `BlueZ` discovery, with live signal evidence rather than cached devices.
//!
//! `DuplicateData` affects host notifications, not the controller duplicate
//! filter. Restart the scan when an enrolled device goes quiet, to obtain new
//! reports on controllers that otherwise deliver identical advertisements just
//! once per scan period.

use crate::{clock::boottime_ms, control::Service};
use dbus::{
    Message,
    arg::{PropMap, RefArg},
    channel::MatchingReceiver,
    message::MatchRule,
    nonblock::{Proxy, SyncConnection, stdintf::org_freedesktop_dbus::ObjectManager},
};
use omarchy_presence_unlock_protocol::{
    Advertisement, Needs, Policy, ble::parse_address, identity::Identities,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use thiserror::Error;
use uuid::Uuid;

const BLUEZ: &str = "org.bluez";
const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";
const BUS: &str = "org.freedesktop.DBus";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";

const RENEW_AFTER: Duration = Duration::from_secs(1);
const CALL_TIMEOUT: Duration = Duration::from_secs(2);
const DIAGNOSTIC_INTERVAL: Duration = Duration::from_secs(30);
/// How long a silent device is still worth restarting the scan for. Longer than
/// the kernel's own 10.24 s scan period, so a device in range is always heard
/// again before this runs out.
const HEARD_WINDOW_MS: u64 = 30_000;
/// Two RSSI floors that filter nothing. Any floor makes `BlueZ` publish every
/// RSSI change rather than steps of 8 dB, and swapping one for the other is what
/// restarts the scan; see [`Cadence`]. -127 is the lowest value it accepts.
const RSSI_FLOORS_DBM: [i16; 2] = [-127, -126];

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("BlueZ operation failed: {0}")]
    Bluez(#[from] bluer::Error),
    #[error("Bluetooth D-Bus operation failed: {0}")]
    Dbus(#[from] dbus::Error),
    #[error("Bluetooth adapter is not powered")]
    AdapterNotPowered,
    #[error("Bluetooth signal connection ended")]
    Disconnected,
    #[error("Bluetooth discovery ended: {0}")]
    Ended(&'static str),
    #[error("Bluetooth signal queue overflowed; evidence invalidated")]
    Overflow,
}

// Dropping a scan future (including on cancellation) closes its private bus
// connection, releasing its discovery session without affecting other clients.
struct BusTask(tokio::task::JoinHandle<dbus_tokio::connection::IOResourceError>);
impl Drop for BusTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Streams live evidence into the fleet using non-experimental `BlueZ` APIs.
///
/// # Errors
/// Returns transport errors, signal loss, the end of discovery, or an unpowered
/// adapter. The caller must invalidate accumulated evidence on any return.
pub async fn scan(adapter_name: Option<&str>, service: Arc<Service>) -> Result<(), ScanError> {
    let session = bluer::Session::new().await?;
    let adapter = match adapter_name {
        Some(name) => session.adapter(name)?,
        None => session.default_adapter().await?,
    };
    if !adapter.is_powered().await? {
        return Err(ScanError::AdapterNotPowered);
    }
    let adapter_path = format!("/org/bluez/{}", adapter.name());
    let (resource, connection) = dbus_tokio::connection::new_system_sync()?;
    let mut bus_task = BusTask(tokio::spawn(resource));

    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let overflow = Arc::new(AtomicBool::new(false));
    let tracker = {
        let fleet = service.fleet.lock().await;
        Arc::new(Mutex::new(Tracker::new(
            adapter_path.clone(),
            fleet.identities(),
            fleet.needs(),
        )))
    };
    let deliver = {
        let (tracker, overflow) = (Arc::clone(&tracker), Arc::clone(&overflow));
        move |message: &Message| {
            let Some(event) = lock(&tracker).accept(message) else {
                return;
            };
            if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) =
                tx.try_send((boottime_ms(), event))
            {
                overflow.store(true, Ordering::Relaxed);
            }
        }
    };

    let owner = listen(&connection, &tracker, deliver).await?;
    let proxy = Proxy::new(&owner, adapter_path, CALL_TIMEOUT, Arc::clone(&connection));
    let mut floors = RSSI_FLOORS_DBM.into_iter().cycle();
    let mut set_filter = || {
        let floor = floors.next().unwrap_or(RSSI_FLOORS_DBM[0]);
        proxy.method_call::<(), _, _, _>(ADAPTER, "SetDiscoveryFilter", (discovery_filter(floor),))
    };
    set_filter().await?;
    let () = proxy.method_call(ADAPTER, "StartDiscovery", ()).await?;
    lock(&tracker).discovering = true;
    eprintln!(
        "presence scan: live signals only; a quiet device restarts the scan every 1000ms; controller duplicate filtering is independent of DuplicateData; another client's discovery may prevent restarts"
    );
    let mut renew =
        tokio::time::interval_at(tokio::time::Instant::now() + RENEW_AFTER, RENEW_AFTER);
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut diagnostics = tokio::time::interval_at(
        tokio::time::Instant::now() + DIAGNOSTIC_INTERVAL,
        DIAGNOSTIC_INTERVAL,
    );
    let mut cadence = Cadence::default();
    let mut counts = Counts::default();
    loop {
        if overflow.load(Ordering::Relaxed) {
            return Err(ScanError::Overflow);
        }
        tokio::select! {
            _ = &mut bus_task.0 => return Err(ScanError::Disconnected),
            _ = renew.tick() => {
                if cadence.renewal_due(boottime_ms()) {
                    set_filter().await?;
                    counts.renewals += 1;
                }
            }
            _ = diagnostics.tick() => {
                let fleet = service.fleet.lock().await;
                counts.log(&fleet, boottime_ms());
                counts.reset();
            }
            item = rx.recv() => {
                let Some((received_ms, event)) = item else { return Err(ScanError::Disconnected); };
                let report = match event {
                    Event::Report(report) => report,
                    Event::Ended(reason) => return Err(ScanError::Ended(reason)),
                };
                let mut fleet = service.fleet.lock().await;
                if overflow.load(Ordering::Relaxed) { return Err(ScanError::Overflow); }
                counts.interested += 1;
                if let Some(advertisement) = report.advertisement() {
                    cadence.record(report.address, received_ms);
                    counts.record(received_ms);
                    fleet.observe(received_ms, &advertisement);
                } else {
                    counts.incomplete += 1;
                    // A lock assertion must revoke even without an RSSI. This
                    // path never adds samples or updates RSSI.
                    fleet.observe_revocations(received_ms, &report.view(-127));
                }
            }
        }
    }
}

fn lock(tracker: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
    tracker.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Identifies `BlueZ` and routes its signals to `deliver`, returning its unique
/// name.
async fn listen(
    connection: &Arc<SyncConnection>,
    tracker: &Mutex<Tracker>,
    deliver: impl Fn(&Message) + Clone + Send + 'static,
) -> Result<String, dbus::Error> {
    // Watch for a restart of BlueZ before asking who it is, so that no change of
    // owner can fall between the two.
    let mut rule = MatchRule::new_signal(BUS, "NameOwnerChanged");
    rule.sender = Some(BUS.into());
    subscribe(connection, rule, ",arg0='org.bluez'", deliver.clone()).await?;
    let (owner,): (String,) = Proxy::new(BUS, "/", CALL_TIMEOUT, Arc::clone(connection))
        .method_call(BUS, "GetNameOwner", (BLUEZ,))
        .await?;
    lock(tracker).owner = Some(owner.clone());

    // Subscribe before discovery. Keep signal fields together: bluer's changes
    // stream splits a signal into properties and erases the evidence provenance.
    let mut rule = MatchRule::new_signal(PROPERTIES, "PropertiesChanged");
    rule.sender = Some(owner.clone().into());
    subscribe(connection, rule, "", deliver.clone()).await?;
    let mut rule = MatchRule::new();
    rule.msg_type = Some(dbus::MessageType::Signal);
    rule.interface = Some(OBJECT_MANAGER.into());
    rule.sender = Some(owner.clone().into());
    subscribe(connection, rule, "", deliver).await?;

    if lock(tracker).needs_metadata() {
        let objects = Proxy::new(&owner, "/", CALL_TIMEOUT, Arc::clone(connection))
            .get_managed_objects()
            .await?;
        lock(tracker).seed(&objects);
    }
    Ok(owner)
}

/// Routes signals matching `rule` to `deliver`. `narrow` adds bus-side terms that
/// [`MatchRule`] cannot express.
async fn subscribe(
    connection: &SyncConnection,
    rule: MatchRule<'static>,
    narrow: &str,
    deliver: impl Fn(&Message) + Send + 'static,
) -> Result<(), dbus::Error> {
    connection
        .add_match_no_cb(&format!("{}{narrow}", rule.match_str()))
        .await?;
    connection.start_receive(
        rule,
        Box::new(move |message, _| {
            deliver(&message);
            true
        }),
    );
    Ok(())
}

fn discovery_filter(rssi_floor: i16) -> PropMap {
    fn value(value: impl RefArg + 'static) -> dbus::arg::Variant<Box<dyn RefArg>> {
        dbus::arg::Variant(Box::new(value))
    }
    HashMap::from([
        ("Transport".into(), value("le".to_string())),
        ("DuplicateData".into(), value(true)),
        ("RSSI".into(), value(rssi_floor)),
    ])
}

/// Decides when the scan has to be restarted to hear a device again.
///
/// A controller that filters duplicates reports an unchanged advertisement once
/// per scan period. Changing our discovery filter makes `BlueZ` restart the scan
/// in place. Stopping and starting discovery would too, but ending the last
/// session also deletes non-connectable devices, invalidates RSSI, and flips
/// `Discovering`, which desktop Bluetooth panels react to. `BlueZ` ignores our
/// floor while a client without one is scanning, so its scan is left alone.
#[derive(Default)]
struct Cadence {
    heard: HashMap<[u8; 6], Heard>,
}

struct Heard {
    last_ms: u64,
    this_period: u32,
}

impl Cadence {
    fn record(&mut self, address: [u8; 6], now: u64) {
        let heard = self.heard.entry(address).or_insert(Heard {
            last_ms: now,
            this_period: 0,
        });
        // The same spacing policy applies to samples, so a burst from one
        // advertisement does not pass for a controller that repeats itself.
        if heard.this_period == 0
            || now.saturating_sub(heard.last_ms) >= Policy::MIN_SAMPLE_SPACING_MS
        {
            heard.this_period += 1;
            heard.last_ms = now;
        }
    }

    /// Call once per [`RENEW_AFTER`]. True when a device heard recently was not
    /// heard repeatedly since the last call. An absent device never asks for a
    /// restart, and neither does one the controller already reports freely.
    fn renewal_due(&mut self, now: u64) -> bool {
        self.heard
            .retain(|_, heard| now.saturating_sub(heard.last_ms) <= HEARD_WINDOW_MS);
        let mut due = false;
        for heard in self.heard.values_mut() {
            due |= heard.this_period < 2;
            heard.this_period = 0;
        }
        due
    }
}

#[derive(Default)]
struct Counts {
    renewals: u64,
    interested: u64,
    incomplete: u64,
    evidence: u64,
    last_ms: Option<u64>,
    max_gap_ms: u64,
}
impl Counts {
    fn record(&mut self, now: u64) {
        if let Some(last) = self.last_ms {
            self.max_gap_ms = self.max_gap_ms.max(now.saturating_sub(last));
        }
        self.last_ms = Some(now);
        self.evidence += 1;
    }
    fn log(&self, fleet: &omarchy_presence_unlock_protocol::Fleet, now: u64) {
        eprintln!(
            "presence scan (30s): renewals={} interested-signals={} missing-rssi-signals={} rssi-signals={} max-evidence-gap-ms={}; sparse evidence can indicate controller filtering or shared discovery; doctor checks setup, not packet cadence",
            self.renewals, self.interested, self.incomplete, self.evidence, self.max_gap_ms
        );
        for device in fleet.devices() {
            eprintln!(
                "presence evidence: profile={} samples={}/{} last-qualifying-age-ms={:?} decision={:?}",
                device.spec.profile.id(),
                device.qualifying_samples(now),
                device.spec.policy.minimum_samples,
                device.last_qualifying_age_ms(now),
                device.check(now)
            );
        }
    }
    fn reset(&mut self) {
        *self = Self {
            last_ms: self.last_ms,
            ..Self::default()
        };
    }
}

enum Event {
    Report(Report),
    /// Our discovery session is gone, so silence no longer means absence.
    Ended(&'static str),
}

/// Turns bus signals into reports about enrolled devices.
///
/// Runs in the signal callback, so strangers' advertisements never reach the
/// bounded queue.
struct Tracker {
    adapter: String,
    identities: Identities,
    needs: Needs,
    /// The unique name that owns `org.bluez`. The bus stamps every message with
    /// its real sender, but delivers a signal addressed to us whoever sent it, so
    /// match rules alone cannot establish that a report came from `BlueZ`.
    owner: Option<String>,
    /// Set once our own discovery session is running.
    discovering: bool,
    metadata: HashMap<[u8; 6], Metadata>,
}

/// Fields `BlueZ` announces when they change rather than with every
/// advertisement. They say which device this is, never that it is here: only the
/// RSSI and payload of a single signal are evidence.
#[derive(Default)]
struct Metadata {
    name: Option<String>,
    service_uuids: Option<HashSet<Uuid>>,
}

impl Tracker {
    fn new(adapter: String, identities: Identities, needs: Needs) -> Self {
        Self {
            adapter,
            identities,
            needs,
            owner: None,
            discovering: false,
            metadata: HashMap::new(),
        }
    }

    fn accept(&mut self, message: &Message) -> Option<Event> {
        let sender = message.sender()?;
        let member = message.member()?;
        if *sender == *BUS {
            let (name, ..): (String, String, String) = message.read3().ok()?;
            return (*member == *"NameOwnerChanged" && name == BLUEZ)
                .then_some(Event::Ended("BlueZ stopped or restarted"));
        }
        if self.owner.as_deref() != Some(&*sender) {
            return None;
        }
        match &*member {
            "PropertiesChanged" => {
                let path = message.path()?;
                let (interface, fields, invalidated): (String, PropMap, Vec<String>) =
                    message.read3().ok()?;
                match interface.as_str() {
                    ADAPTER if *path == *self.adapter => self.adapter_changed(&fields),
                    // `BlueZ` batches properties, so one that became invalid can
                    // share a signal with a payload that is still live.
                    DEVICE => self.device_changed(&path, &fields, &invalidated),
                    _ => None,
                }
            }
            // Announced in response to an advertisement, whose fields it carries.
            "InterfacesAdded" => {
                let (path, interfaces): (dbus::Path<'_>, HashMap<String, PropMap>) =
                    message.read2().ok()?;
                self.device_changed(&path, interfaces.get(DEVICE)?, &[])
            }
            "InterfacesRemoved" => {
                let (path, interfaces): (dbus::Path<'_>, Vec<String>) = message.read2().ok()?;
                if *path == *self.adapter && interfaces.iter().any(|name| name == ADAPTER) {
                    return Some(Event::Ended("adapter removed"));
                }
                if interfaces.iter().any(|name| name == DEVICE)
                    && let Some(address) = self.device_address(&path)
                {
                    self.metadata.remove(&address);
                }
                None
            }
            _ => None,
        }
    }

    fn adapter_changed(&self, fields: &PropMap) -> Option<Event> {
        let is_false = |name| dbus::arg::prop_cast::<bool>(fields, name) == Some(&false);
        if is_false("Powered") {
            return Some(Event::Ended("adapter powered off"));
        }
        // It stays true for as long as any client, ourselves included, is scanning.
        (self.discovering && is_false("Discovering"))
            .then_some(Event::Ended("BlueZ stopped scanning"))
    }

    fn device_changed(
        &mut self,
        path: &str,
        fields: &PropMap,
        invalidated: &[String],
    ) -> Option<Event> {
        let address = self.device_address(path)?;
        if !self.identities.is_interested(&address) {
            return None;
        }
        let mut report = Report::from_fields(address, fields);
        if self.needs_metadata() {
            let known = self.metadata.entry(address).or_default();
            if invalidated.iter().any(|field| field == "Name") {
                known.name = None;
            }
            if report.name.is_some() {
                known.name = report.name.take();
            }
            if report.service_uuids.is_some() {
                known.service_uuids = report.service_uuids.take();
            }
            report.name.clone_from(&known.name);
            report.service_uuids.clone_from(&known.service_uuids);
        }
        let live = report.rssi.is_some()
            || report.manufacturer_data.is_some()
            || report.service_data.is_some();
        (live && self.identities.matches(&report.view(-127))).then_some(Event::Report(report))
    }

    fn needs_metadata(&self) -> bool {
        self.needs.name || self.needs.service_uuids
    }

    /// Learns the names and services of devices `BlueZ` already knew. Their
    /// cached RSSI and payload are not evidence and are never read.
    fn seed(&mut self, objects: &HashMap<dbus::Path<'_>, HashMap<String, PropMap>>) {
        for (path, interfaces) in objects {
            let Some((address, fields)) = self.device_address(path).zip(interfaces.get(DEVICE))
            else {
                continue;
            };
            if !self.identities.is_interested(&address) {
                continue;
            }
            // A signal that arrived meanwhile is at least as recent.
            let cached = Report::from_fields(address, fields);
            let known = self.metadata.entry(address).or_default();
            known.name = known.name.take().or(cached.name);
            known.service_uuids = known.service_uuids.take().or(cached.service_uuids);
        }
    }

    fn device_address(&self, path: &str) -> Option<[u8; 6]> {
        let suffix = path.strip_prefix(&self.adapter)?.strip_prefix("/dev_")?;
        parse_address(&suffix.replace('_', ":")).ok()
    }
}

#[derive(Default)]
struct Report {
    address: [u8; 6],
    rssi: Option<i16>,
    manufacturer_data: Option<HashMap<u16, Vec<u8>>>,
    service_data: Option<HashMap<Uuid, Vec<u8>>>,
    service_uuids: Option<HashSet<Uuid>>,
    name: Option<String>,
}
impl Report {
    fn from_fields(address: [u8; 6], fields: &PropMap) -> Self {
        Self {
            address,
            rssi: dbus::arg::prop_cast::<i16>(fields, "RSSI")
                .copied()
                .filter(|r| (-127..=20).contains(r)),
            manufacturer_data: fields
                .get("ManufacturerData")
                .and_then(|v| dictionary(&*v.0, |k| u16::try_from(k.as_u64()?).ok())),
            service_data: fields
                .get("ServiceData")
                .and_then(|v| dictionary(&*v.0, |k| Uuid::parse_str(k.as_str()?).ok())),
            service_uuids: fields.get("UUIDs").and_then(|v| {
                v.0.as_iter()?
                    .map(|s| Uuid::parse_str(s.as_str()?).ok())
                    .collect()
            }),
            name: dbus::arg::prop_cast::<String>(fields, "Name").cloned(),
        }
    }

    fn advertisement(&self) -> Option<Advertisement<'_>> {
        Some(self.view(self.rssi?))
    }

    fn view(&self, rssi: i16) -> Advertisement<'_> {
        let mut ad = Advertisement::new(self.address, rssi);
        ad.manufacturer_data = self.manufacturer_data.as_ref();
        ad.service_data = self.service_data.as_ref();
        ad.service_uuids = self.service_uuids.as_ref();
        ad.name = self.name.as_deref();
        ad
    }
}

fn dictionary<K: Eq + std::hash::Hash>(
    value: &dyn RefArg,
    key: impl Fn(&dyn RefArg) -> Option<K>,
) -> Option<HashMap<K, Vec<u8>>> {
    let mut iter = value.as_iter()?;
    let mut result = HashMap::new();
    while let Some(k) = iter.next() {
        let value = iter.next()?;
        let bytes = value.as_iter()?.next()?;
        let bytes = bytes
            .as_iter()?
            .map(|b| u8::try_from(b.as_u64()?).ok())
            .collect::<Option<Vec<_>>>()?;
        result.insert(key(k)?, bytes);
    }
    Some(result)
}

/// Fields not needed by any configured identity or profile (diagnostic only).
#[must_use]
pub fn skipped_reads(needs: Needs) -> Vec<&'static str> {
    let mut skipped = Vec::new();
    if !needs.manufacturer_data {
        skipped.push("manufacturer-data");
    }
    if !needs.service_data {
        skipped.push("service-data");
    }
    if !needs.service_uuids {
        skipped.push("service-uuids");
    }
    if !needs.name {
        skipped.push("name");
    }
    skipped
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbus::arg::Variant;
    use omarchy_presence_unlock_protocol::{
        Decision, DeviceSpec, Fleet, Identity, MultiDeviceAuth, Policy, profile, wire,
    };

    fn fields(rssi: Option<i16>, flags: Option<u8>) -> PropMap {
        let mut fields: PropMap = HashMap::new();
        if let Some(rssi) = rssi {
            fields.insert("RSSI".into(), Variant(Box::new(rssi)));
        }
        if let Some(flags) = flags {
            fields.insert(
                "ManufacturerData".into(),
                Variant(Box::new(HashMap::from([(
                    0x004c_u16,
                    Variant(vec![0x10_u8, 3, 0, flags, 0]),
                )]))),
            );
        }
        fields
    }

    const OWNER: &str = ":1.7";
    const DEVICE_PATH: &str = "/org/bluez/hci0/dev_01_02_03_04_05_06";

    fn signal(sender: &str, path: &str, interface: &str, member: &str) -> Message {
        let mut msg = Message::new_signal(path, interface, member).unwrap();
        msg.set_sender(Some(sender.to_string().into()));
        msg
    }

    // Exercise real D-Bus marshalling, including a{qv} and its byte arrays.
    fn changed(path: &str, interface: &str, fields: PropMap, invalidated: &[&str]) -> Message {
        let invalidated: Vec<String> = invalidated.iter().map(ToString::to_string).collect();
        signal(OWNER, path, PROPERTIES, "PropertiesChanged").append3(
            interface.to_string(),
            fields,
            invalidated,
        )
    }

    fn message(fields: PropMap) -> Message {
        changed(DEVICE_PATH, DEVICE, fields, &[])
    }

    fn added(fields: PropMap) -> Message {
        signal(OWNER, "/", OBJECT_MANAGER, "InterfacesAdded").append2(
            dbus::Path::from(DEVICE_PATH),
            HashMap::from([(DEVICE.to_string(), fields)]),
        )
    }

    fn removed(path: &'static str, interface: &str) -> Message {
        signal(OWNER, "/", OBJECT_MANAGER, "InterfacesRemoved")
            .append2(dbus::Path::from(path), vec![interface.to_string()])
    }

    fn tracker_for(identity: Identity) -> Tracker {
        let needs = identity.needs();
        let mut tracker = Tracker::new(
            "/org/bluez/hci0".into(),
            std::iter::once(identity).collect(),
            needs,
        );
        tracker.owner = Some(OWNER.into());
        tracker
    }

    fn tracker() -> Tracker {
        tracker_for(Identity::from_address([1, 2, 3, 4, 5, 6]))
    }

    fn accept(tracker: &mut Tracker, message: &Message) -> Option<Report> {
        match tracker.accept(message)? {
            Event::Report(report) => Some(report),
            Event::Ended(reason) => panic!("unexpected end of discovery: {reason}"),
        }
    }

    fn ended(tracker: &mut Tracker, message: &Message) -> bool {
        matches!(tracker.accept(message), Some(Event::Ended(_)))
    }

    fn report(rssi: Option<i16>, flags: Option<u8>) -> Report {
        accept(&mut tracker(), &message(fields(rssi, flags))).unwrap()
    }

    fn fleet() -> Fleet {
        Fleet::new(
            vec![DeviceSpec {
                id: "watch".into(),
                identity: Identity::from_address([1, 2, 3, 4, 5, 6]),
                profile: profile::APPLE_CONTINUITY,
                policy: Policy::default(),
            }],
            MultiDeviceAuth::Any,
        )
    }
    fn feed(fleet: &mut Fleet, now: u64, report: &Report) {
        if let Some(ad) = report.advertisement() {
            fleet.observe(now, &ad);
        } else {
            fleet.observe_revocations(now, &report.view(-127));
        }
    }

    #[test]
    fn two_live_reports_with_identical_payload_can_authorize() {
        let report = report(Some(-45), Some(0x98));
        assert_eq!(
            report.manufacturer_data.as_ref().unwrap()[&0x4c],
            [0x10, 3, 0, 0x98, 0]
        );
        let mut fleet = fleet();
        feed(&mut fleet, 100, &report);
        assert_eq!(
            fleet.check(100),
            Decision::Deny(wire::DENY_INSUFFICIENT_SAMPLES)
        );
        feed(&mut fleet, 1100, &report);
        assert_eq!(fleet.check(1100), Decision::Allow);
        assert_eq!(fleet.check(3601), Decision::Deny(wire::DENY_STALE));
    }

    #[test]
    fn cached_properties_and_unrelated_changes_cannot_refresh_watch_evidence() {
        let mut fleet = fleet();
        let live = report(Some(-45), Some(0x98));
        feed(&mut fleet, 100, &live);
        // Former scanner would read cached ManufacturerData and RSSI for each.
        for now in [200, 1100, 2100, 3100] {
            feed(&mut fleet, now, &report(None, Some(0x98)));
            feed(&mut fleet, now, &report(Some(-45), None));
            assert!(accept(&mut tracker(), &message(fields(None, None))).is_none());
        }
        assert_eq!(fleet.check(3100), Decision::Deny(wire::DENY_STALE));
    }

    #[test]
    fn ten_second_bursts_do_not_weaken_the_policy() {
        let mut fleet = fleet();
        let live = report(Some(-41), Some(0x98));
        for now in [100, 10100, 20100] {
            feed(&mut fleet, now, &live);
            feed(&mut fleet, now + 1, &live);
            assert_eq!(
                fleet.check(now + 1),
                Decision::Deny(wire::DENY_INSUFFICIENT_SAMPLES)
            );
            assert_eq!(fleet.check(now + 2501), Decision::Deny(wire::DENY_STALE));
        }
    }

    #[test]
    fn lock_weak_signal_and_identity_checks_remain_enforced() {
        let mut fleet = fleet();
        let live = report(Some(-45), Some(0x98));
        feed(&mut fleet, 100, &live);
        feed(&mut fleet, 1100, &live);
        assert_eq!(fleet.check(1100), Decision::Allow);
        feed(&mut fleet, 1200, &report(Some(-45), Some(0xb8)));
        assert_eq!(fleet.check(1200), Decision::Deny(wire::DENY_DEVICE_LOCKED));
        feed(&mut fleet, 1300, &live);
        feed(&mut fleet, 1400, &report(Some(-100), Some(0x98)));
        let mut stranger = report(Some(-45), Some(0x98));
        stranger.address = [9; 6];
        feed(&mut fleet, 1500, &stranger);
        assert_eq!(
            fleet.check(1500),
            Decision::Deny(wire::DENY_INSUFFICIENT_SAMPLES)
        );
        assert!(report(Some(127), Some(0x98)).advertisement().is_none());
    }

    #[test]
    fn live_lock_assertion_without_rssi_revokes_but_unlock_cannot_qualify() {
        let mut fleet = fleet();
        let live = report(Some(-45), Some(0x98));
        feed(&mut fleet, 100, &live);
        feed(&mut fleet, 1100, &live);
        feed(&mut fleet, 1200, &report(None, Some(0xb8)));
        assert_eq!(fleet.check(1200), Decision::Deny(wire::DENY_DEVICE_LOCKED));
        assert_eq!(fleet.devices()[0].last_rssi(), Some(-45));
        feed(&mut fleet, 1300, &report(None, Some(0x98)));
        assert_eq!(fleet.check(1300), Decision::Deny(wire::DENY_DEVICE_LOCKED));
        assert_eq!(fleet.devices()[0].qualifying_samples(1300), 0);
    }

    #[test]
    fn only_devices_on_the_selected_adapter_are_accepted() {
        let live = || fields(Some(-45), Some(0x98));
        for path in [
            "/org/bluez/hci1/dev_01_02_03_04_05_06",
            "/org/bluez/hci0/dev_09_09_09_09_09_09",
            "/org/bluez/hci0/dev_01_02_03_04_05_06/service0001",
        ] {
            assert!(accept(&mut tracker(), &changed(path, DEVICE, live(), &[])).is_none());
        }
        let other = changed(DEVICE_PATH, "org.bluez.Battery1", live(), &[]);
        assert!(accept(&mut tracker(), &other).is_none());
        assert!(accept(&mut tracker(), &message(live())).is_some());
    }

    #[test]
    fn signals_not_sent_by_bluez_are_ignored() {
        let mut tracker = tracker();
        let live = || fields(Some(-45), Some(0x98));
        for mut forged in [message(live()), added(live())] {
            forged.set_sender(Some(":1.4242".into()));
            // The library lets a unique sender through a rule naming a
            // well-known one, so the tracker has to be what refuses it.
            assert!(tracker.accept(&forged).is_none());
        }
        let restart = |sender: &str, name: &str| {
            signal(sender, "/org/freedesktop/DBus", BUS, "NameOwnerChanged").append3(
                name.to_string(),
                OWNER.to_string(),
                String::new(),
            )
        };
        assert!(tracker.accept(&restart(":1.4242", BLUEZ)).is_none());
        assert!(tracker.accept(&restart(BUS, "org.example")).is_none());
        assert!(ended(&mut tracker, &restart(BUS, BLUEZ)));
        // Before BlueZ is identified nothing is believed.
        tracker.owner = None;
        assert!(tracker.accept(&message(live())).is_none());
    }

    #[test]
    fn a_new_device_is_heard_from_its_announcement() {
        let mut fleet = fleet();
        let mut tracker = tracker();
        let first = accept(&mut tracker, &added(fields(Some(-45), Some(0x98)))).unwrap();
        feed(&mut fleet, 100, &first);
        assert_eq!(
            fleet.check(100),
            Decision::Deny(wire::DENY_INSUFFICIENT_SAMPLES)
        );
        let next = accept(&mut tracker, &message(fields(Some(-45), Some(0x98)))).unwrap();
        feed(&mut fleet, 1100, &next);
        assert_eq!(fleet.check(1100), Decision::Allow);
        // A remembered device that is not advertising has no RSSI or payload.
        assert!(accept(&mut tracker, &added(fields(None, None))).is_none());
    }

    #[test]
    fn a_lock_assertion_survives_an_rssi_invalidated_in_the_same_signal() {
        let mut fleet = fleet();
        let live = report(Some(-45), Some(0x98));
        feed(&mut fleet, 100, &live);
        feed(&mut fleet, 1100, &live);
        let locked = changed(
            DEVICE_PATH,
            DEVICE,
            fields(None, Some(0xb8)),
            &["RSSI", "TxPower"],
        );
        feed(&mut fleet, 1200, &accept(&mut tracker(), &locked).unwrap());
        assert_eq!(fleet.check(1200), Decision::Deny(wire::DENY_DEVICE_LOCKED));
    }

    fn named(name: &str) -> PropMap {
        HashMap::from([(
            "Name".to_string(),
            Variant(Box::new(name.to_string()) as Box<dyn RefArg>),
        )])
    }

    #[test]
    fn a_name_announced_once_identifies_later_reports() {
        let identity = || Identity {
            name_prefix: Some("Fob".into()),
            ..Identity::default()
        };
        let live = || message(fields(Some(-45), None));
        let mut tracker = tracker_for(identity());
        assert!(
            accept(&mut tracker, &live()).is_none(),
            "name not known yet"
        );
        // The name alone is not evidence that the device is here.
        assert!(accept(&mut tracker, &message(named("Fob 1"))).is_none());
        let known = accept(&mut tracker, &live()).unwrap();
        assert_eq!(known.name.as_deref(), Some("Fob 1"));
        assert!(accept(&mut tracker, &message(named("Other"))).is_none());
        assert!(accept(&mut tracker, &live()).is_none(), "renamed");
        // A device BlueZ forgot must identify itself again.
        assert!(accept(&mut tracker, &message(named("Fob 1"))).is_none());
        assert!(tracker.accept(&removed(DEVICE_PATH, DEVICE)).is_none());
        assert!(accept(&mut tracker, &live()).is_none(), "forgotten");
    }

    #[test]
    fn devices_bluez_already_knew_are_identified_but_not_counted() {
        let uuid = Uuid::from_u128(0x180d);
        let mut tracker = tracker_for(Identity {
            service_uuid: Some(uuid),
            ..Identity::default()
        });
        let mut cached = fields(Some(-45), Some(0x98));
        cached.insert(
            "UUIDs".into(),
            Variant(Box::new(vec![uuid.to_string()]) as Box<dyn RefArg>),
        );
        tracker.seed(&HashMap::from([(
            dbus::Path::from(DEVICE_PATH),
            HashMap::from([(DEVICE.to_string(), cached)]),
        )]));
        let live = accept(&mut tracker, &message(fields(Some(-60), None))).unwrap();
        assert_eq!(live.rssi, Some(-60));
        assert!(live.manufacturer_data.is_none(), "cached payload leaked");
    }

    #[test]
    fn losing_the_discovery_session_ends_the_scan() {
        let adapter = |field: &str, value: bool| {
            changed(
                "/org/bluez/hci0",
                ADAPTER,
                HashMap::from([(
                    field.to_string(),
                    Variant(Box::new(value) as Box<dyn RefArg>),
                )]),
                &[],
            )
        };
        let mut tracker = tracker();
        // Someone else's scan ending before ours began is not our concern.
        assert!(tracker.accept(&adapter("Discovering", false)).is_none());
        tracker.discovering = true;
        assert!(tracker.accept(&adapter("Discovering", true)).is_none());
        assert!(ended(&mut tracker, &adapter("Discovering", false)));
        assert!(ended(&mut tracker, &adapter("Powered", false)));
        assert!(ended(&mut tracker, &removed("/org/bluez/hci0", ADAPTER)));
        assert!(
            tracker
                .accept(&removed("/org/bluez/hci1", ADAPTER))
                .is_none()
        );
    }

    #[test]
    fn the_scan_restarts_only_for_a_device_that_went_quiet() {
        let watch = [1; 6];
        let mut cadence = Cadence::default();
        assert!(
            !cadence.renewal_due(1000),
            "nothing heard, nothing to renew"
        );
        // One report per scan period: the controller filters duplicates. The
        // echo a few milliseconds later is the same advertisement.
        cadence.record(watch, 1500);
        cadence.record(watch, 1503);
        assert!(cadence.renewal_due(2000));
        assert!(cadence.renewal_due(3000), "still silent");
        // A controller that repeats reports needs no help.
        for now in [3100, 3400, 3700] {
            cadence.record(watch, now);
        }
        assert!(!cadence.renewal_due(4000));
        assert!(cadence.renewal_due(5000));
        assert!(!cadence.renewal_due(3700 + HEARD_WINDOW_MS + 1), "gone");
    }

    #[test]
    fn both_rssi_floors_admit_every_signal_and_differ() {
        assert_ne!(RSSI_FLOORS_DBM[0], RSSI_FLOORS_DBM[1]);
        for floor in RSSI_FLOORS_DBM {
            assert!(floor < Policy::default().threshold_dbm);
            let filter = discovery_filter(floor);
            assert_eq!(
                dbus::arg::prop_cast::<i16>(&filter, "RSSI").copied(),
                Some(floor)
            );
        }
    }
}
