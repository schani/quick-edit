//! Hegel (`hegel.dev`) stateful & concurrent tests for QuickEdit's sync protocol
//! running over real TCP sockets + `tokio-netem` network emulation + in-process S3.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use futures::channel::mpsc::{self, UnboundedReceiver};
use hegel::{TestCase, generators as gs, stateful::machine};
use loro::{ExportMode, LoroDoc, VersionRange, VersionVector};

use crate::{
    bucket::{Batch, Command, DocKey, Event, Head, Seen, Status, Sync, Worker, log_key},
    state::{State, TabState, WindowState},
    store::{open_with, seal_with},
    tests::netem_s3::{NetemLink, S3Bucket, ServerFault},
    workspace::Workspace,
};

const TEST_BUCKET: &str = "quickedit-test";
const TEST_PREFIX: &str = "qe/";
const TEST_KEY: [u8; 32] = [0x42; 32];
const NOTE_IDS: [u64; 3] = [1, 2, 3];

/// Simulated device mirroring `src/model/sync.rs` + real `bucket::Worker` + `tokio-netem` link.
struct Device {
    id: u64,
    prefix: String,
    key: [u8; 32],
    link: NetemLink,
    worker: Worker,
    events: UnboundedReceiver<Event>,
    worker_status: Option<Status>,
    last_status: Option<Status>,
    notes: BTreeMap<u64, LoroDoc>,
    workspace: Workspace,
    ws_state: State,
    epoch: u64,
    seen: Seen,
    uploaded: u64,
    generation: u64,
    known: HashMap<DocKey, VersionVector>,
    sent: HashMap<DocKey, VersionVector>,
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    snapshot_after: u64,
}

impl Device {
    fn new(id: u64, bucket: &S3Bucket, seed: u64, snapshot_after: u64) -> Self {
        Self::new_with_config(id, bucket, TEST_PREFIX, TEST_KEY, seed, snapshot_after)
    }

    fn new_with_config(
        id: u64,
        bucket: &S3Bucket,
        prefix: &str,
        key: [u8; 32],
        seed: u64,
        snapshot_after: u64,
    ) -> Self {
        let link = bucket.new_netem_link(seed);
        let code = link.sync_code(TEST_BUCKET, prefix, key);
        let (tx, events) = mpsc::unbounded();
        let worker = Worker::new_for_test(
            &code,
            id,
            Seen::new(),
            0,
            0,
            tx,
            snapshot_after,
            Duration::from_secs(2),
        )
        .expect("create test worker");

        let mut notes = BTreeMap::new();
        for note_id in NOTE_IDS {
            let doc = LoroDoc::new();
            doc.set_peer_id(id * 100 + note_id).unwrap();
            notes.insert(note_id, doc);
        }

        let workspace = Workspace::load(None).unwrap();
        workspace.doc().set_peer_id(id * 100 + 99).unwrap();

        Self {
            id,
            prefix: prefix.to_string(),
            key,
            link,
            worker,
            events,
            worker_status: None,
            last_status: None,
            notes,
            workspace,
            ws_state: State::default(),
            epoch: 0,
            seen: Seen::new(),
            uploaded: 0,
            generation: 0,
            known: HashMap::new(),
            sent: HashMap::new(),
            in_flight: VecDeque::new(),
            snapshot_after,
        }
    }

    /// Exports incremental updates for `key` since `sent[key]` and enqueues `Command::Upload`.
    fn enqueue_upload(&mut self, key: DocKey) {
        let doc = match key {
            DocKey::Workspace => self.workspace.doc(),
            DocKey::Note(id) => self.notes.get(&id).expect("note exists"),
        };
        let from = self.sent.get(&key).cloned().unwrap_or_default();
        let to = doc.oplog_vv();
        if from.includes_vv(&to) {
            return;
        }
        let bytes = doc
            .export(ExportMode::updates(&from))
            .expect("export updates");
        self.sent.insert(key, to.clone());
        self.in_flight.push_back(vec![(key, to)]);
        self.worker.push_command(Command::Upload {
            batch: Batch(vec![(key, bytes)]),
            generation: self.generation,
        });
    }

    /// Runs one sync step (`flush` + `poll`) and drains all resulting events just like `Model::sync_event`.
    fn step(&mut self) -> Status {
        let st = self.worker.step_once(&mut self.worker_status);
        self.drain_events();
        st
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            self.handle_event(event, true);
        }
    }

    /// Handles a single worker event. Returns true if it was `Event::WantSnapshot`.
    fn handle_event(&mut self, event: Event, auto_snapshot: bool) -> bool {
        match event {
            Event::Uploaded { seq, epoch } => {
                let batch = self.in_flight.pop_front().unwrap_or_default();
                let prev_epoch = self.epoch;
                let wiped = (prev_epoch != 0 && epoch != 0 && epoch != prev_epoch)
                    || (prev_epoch == 0
                        && epoch != 0
                        && (self.uploaded > 0 || !self.seen.is_empty()))
                    || seq <= self.uploaded;
                if wiped {
                    self.epoch = epoch;
                    self.uploaded = seq;
                    self.seen.clear();
                    self.known.clear();
                    self.sent.clear();
                    for entry in &mut self.in_flight {
                        entry.clear();
                    }
                    self.enqueue_upload(DocKey::Workspace);
                    for note_id in NOTE_IDS {
                        self.enqueue_upload(DocKey::Note(note_id));
                    }
                } else {
                    for (key, vv) in batch {
                        self.known.entry(key).or_default().merge(&vv);
                    }
                    self.uploaded = seq;
                    if self.epoch == 0 && epoch != 0 {
                        self.epoch = epoch;
                    }
                }
            }
            Event::UploadDropped => {
                self.in_flight.pop_front();
            }
            Event::Remote {
                batches,
                seen,
                epoch,
                generation,
            } => {
                let wiped = generation != self.generation;
                if wiped {
                    self.epoch = epoch;
                    self.uploaded = 0;
                    self.generation = generation;
                    self.known.clear();
                    self.sent.clear();
                    for entry in &mut self.in_flight {
                        entry.clear();
                    }
                } else if epoch != 0 {
                    self.epoch = epoch;
                }
                self.apply_remote(batches);
                self.seen = seen;
                if wiped {
                    self.enqueue_upload(DocKey::Workspace);
                    for note_id in NOTE_IDS {
                        self.enqueue_upload(DocKey::Note(note_id));
                    }
                }
            }
            Event::WantSnapshot => {
                if auto_snapshot {
                    self.enqueue_snapshot();
                }
                return true;
            }
            Event::Status(status) => {
                self.last_status = Some(status);
            }
        }
        false
    }

    fn note_received(&mut self, key: DocKey, range: &VersionRange) {
        crate::model::record_received_range(self.known.entry(key).or_default(), range);
        let sent_gap =
            crate::model::record_received_range(self.sent.entry(key).or_default(), range);
        if sent_gap {
            self.enqueue_upload(key);
        }
    }

    fn apply_remote(&mut self, batches: Vec<Batch>) {
        let mut ws_updates = Vec::new();
        let mut note_updates: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
            match key {
                DocKey::Workspace => ws_updates.push(bytes),
                DocKey::Note(id) => note_updates.entry(id).or_default().push(bytes),
            }
        }
        for (id, updates) in note_updates {
            // Mirror `Model::apply_to_stored_note`: load stored snapshot into a fresh
            // LoroDoc, import the incoming batch, export Snapshot, and persist.
            let stored = self
                .notes
                .get(&id)
                .map(|d| d.export(ExportMode::Snapshot).expect("export stored note"));
            let fresh = LoroDoc::new();
            fresh.set_peer_id(self.id * 100 + id).unwrap();
            if let Some(bytes) = stored {
                fresh.import(&bytes).expect("import stored snapshot");
            }
            let status = fresh.import_batch(&updates).expect("import note updates");
            let persisted = fresh
                .export(ExportMode::Snapshot)
                .expect("export persisted snapshot");
            let reloaded = LoroDoc::new();
            reloaded.set_peer_id(self.id * 100 + id).unwrap();
            reloaded
                .import(&persisted)
                .expect("reload persisted snapshot");
            self.notes.insert(id, reloaded);
            self.note_received(DocKey::Note(id), &status.success);
        }
        if !ws_updates.is_empty() {
            self.workspace.update(&self.ws_state).unwrap();
            let (range, has_pending) = self.workspace.import(&ws_updates).expect("import ws updates");
            assert!(!has_pending, "unexpected pending workspace updates");
            self.note_received(DocKey::Workspace, &range);
            let local = std::mem::take(&mut self.ws_state);
            self.ws_state = self.workspace.project(local);
        }
    }

    fn build_snapshot_batch(&self) -> Batch {
        let mut batch = Batch::default();
        batch.0.push((
            DocKey::Workspace,
            self.workspace
                .doc()
                .export(ExportMode::Snapshot)
                .expect("export ws snapshot"),
        ));
        for (&id, doc) in &self.notes {
            if !doc.oplog_vv().is_empty() {
                batch.0.push((
                    DocKey::Note(id),
                    doc.export(ExportMode::Snapshot).expect("export note snapshot"),
                ));
            }
        }
        batch
    }

    fn enqueue_snapshot(&mut self) {
        let batch = self.build_snapshot_batch();
        let mut covers = self.seen.clone();
        covers.insert(self.id, self.uploaded);
        self.worker.push_command(Command::Snapshot {
            batch,
            covers,
            epoch: self.epoch,
            generation: self.generation,
        });
    }

    /// Simulates quitting/crashing and restarting the device from persisted `seen`, `epoch`, and `known`.
    fn restart(&mut self) {
        let code = self.link.sync_code(TEST_BUCKET, &self.prefix, self.key);
        let (tx, events) = mpsc::unbounded();
        self.worker = Worker::new_for_test(
            &code,
            self.id,
            self.seen.clone(),
            self.epoch,
            self.uploaded,
            tx,
            self.snapshot_after,
            Duration::from_secs(2),
        )
        .expect("recreate worker");
        self.events = events;
        self.worker_status = None;
        self.last_status = None;
        self.generation = 0;
        self.in_flight.clear();
        self.sent = self.known.clone();

        // Just like `Model::start_sync`, re-queue any local doc changes not yet in `known`.
        self.enqueue_upload(DocKey::Workspace);
        for note_id in NOTE_IDS {
            self.enqueue_upload(DocKey::Note(note_id));
        }
    }

    fn note_text(&self, note_id: u64) -> String {
        self.notes
            .get(&note_id)
            .map(|d| d.get_text("text").to_string())
            .unwrap_or_default()
    }

    fn canonical_workspace(&self) -> Vec<(u64, Vec<u64>)> {
        let mut ws: Vec<(u64, Vec<u64>)> = self
            .ws_state
            .windows
            .iter()
            .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
            .collect();
        ws.sort_by_key(|(id, _)| *id);
        ws
    }
}

struct Cluster {
    bucket: S3Bucket,
    devices: Vec<Device>,
    oracle_notes: BTreeMap<u64, LoroDoc>,
    oracle_workspace: Workspace,
    next_id: u64,
    any_restart: bool,
    trace: Vec<String>,
}

impl Cluster {
    fn new(num_devices: usize, seed: u64, snapshot_after: u64) -> Self {
        let bucket = S3Bucket::start();
        let devices = (0..num_devices)
            .map(|i| {
                Device::new(
                    (i + 1) as u64,
                    &bucket,
                    seed.wrapping_add((i as u64).wrapping_mul(1000)),
                    snapshot_after,
                )
            })
            .collect();
        let mut oracle_notes = BTreeMap::new();
        for id in NOTE_IDS {
            oracle_notes.insert(id, LoroDoc::new());
        }
        let oracle_workspace = Workspace::load(None).unwrap();
        Self {
            bucket,
            devices,
            oracle_notes,
            oracle_workspace,
            next_id: 100,
            any_restart: false,
            trace: Vec::new(),
        }
    }

    fn check_bucket_integrity(&self) {
        let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
        let objects = self.bucket.objects();
        for (full_key, obj) in &objects {
            assert!(
                obj.body.starts_with(b"QE1\0"),
                "bucket object {full_key} is not sealed with QE1 magic"
            );
            let rel_key = full_key
                .strip_prefix(TEST_PREFIX)
                .unwrap_or(full_key.as_str());
            let plain = open_with(&cipher, &obj.body, rel_key.as_bytes())
                .unwrap_or_else(|e| panic!("failed to decrypt bucket object {full_key}: {e:#}"));
            if rel_key == "head" {
                let head: Head = serde_json::from_slice(&plain)
                    .expect("head object must be valid Head JSON");
                if let Some(snap) = &head.snapshot {
                    let snap_full = format!("{TEST_PREFIX}{}", snap.key);
                    assert!(
                        objects.contains_key(&snap_full),
                        "head references missing snapshot {snap_full}; trace={:?}",
                        self.trace
                    );
                }
                for (&dev, &n) in &head.logs {
                    let covered = head
                        .snapshot
                        .as_ref()
                        .and_then(|s| s.covers.get(&dev).copied())
                        .unwrap_or(0);
                    for k in (covered + 1)..=n {
                        let log_full = format!("{TEST_PREFIX}{}", log_key(dev, k));
                        assert!(
                            objects.contains_key(&log_full),
                            "head references missing uncovered log {log_full} (covered={covered}, head.logs[{dev}]={n}); trace={:?}",
                            self.trace
                        );
                    }
                }
            }
        }
    }

    fn check_no_leaked_objects(&self) {
        let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
        let objects = self.bucket.objects();
        let Some(head_obj) = objects.get(&format!("{TEST_PREFIX}head")) else {
            return;
        };
        let head: Head =
            serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
        let snap_keys: Vec<_> = objects
            .keys()
            .filter(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
            .collect();
        match &head.snapshot {
            Some(snap) => {
                assert_eq!(
                    snap_keys,
                    vec![&format!("{TEST_PREFIX}{}", snap.key)],
                    "orphaned snapshot objects leaked in bucket: {snap_keys:?}; trace={:?}",
                    self.trace
                );
                for (&dev, &cov) in &snap.covers {
                    for k in 1..=cov {
                        let key = format!("{TEST_PREFIX}{}", log_key(dev, k));
                        assert!(
                            !objects.contains_key(&key),
                            "leaked covered log {key} remained in bucket (covers={:?}, logs={:?}); trace={:?}",
                            snap.covers,
                            head.logs,
                            self.trace
                        );
                    }
                }
            }
            None => {
                assert!(
                    snap_keys.is_empty(),
                    "snapshot objects exist without head.snapshot: {snap_keys:?}; trace={:?}",
                    self.trace
                );
            }
        }
    }

    /// Heals all `tokio-netem` links & server faults, drives all devices until quiescent,
    /// and asserts full convergence to the Oracle across all notes and workspace state.
    fn heal_and_verify_convergence(&mut self) {
        self.bucket.clear_faults();
        for d in &self.devices {
            d.link.heal();
        }

        // Run bounded sync rounds so all pending uploads, snapshots, and remote polls settle.
        for _round in 0..16 {
            for d in &mut self.devices {
                let status = d.step();
                assert_eq!(
                    status,
                    Status::Reached,
                    "device {} did not reach Status::Reached after healing netem (got {status:?}); trace={:?}",
                    d.id,
                    self.trace
                );
            }
            if self.devices.iter().all(|d| d.worker.pending_len() == 0) {
                // One extra poll pass for every device to pick up anything just uploaded.
                for d in &mut self.devices {
                    let status = d.step();
                    assert_eq!(status, Status::Reached);
                }
                if self.devices.iter().all(|d| d.worker.pending_len() == 0) {
                    break;
                }
            }
        }

        self.check_bucket_integrity();
        if !self.any_restart {
            self.check_no_leaked_objects();
        }

        // Check every note on every device matches the ground-truth Oracle.
        for note_id in NOTE_IDS {
            let expected = self.oracle_notes[&note_id].get_text("text").to_string();
            for d in &self.devices {
                let actual = d.note_text(note_id);
                assert_eq!(
                    actual, expected,
                    "CONVERGENCE FAILURE on note {note_id} for device {} (seen={:?}, uploaded={}, head_objects={:?}); trace={:?}",
                    d.id,
                    d.seen,
                    d.uploaded,
                    self.bucket.objects().keys().collect::<Vec<_>>(),
                    self.trace
                );
            }
        }

        // Check workspace convergence across all devices against the Oracle.
        let oracle_proj = self.oracle_workspace.project(State::default());
        let mut expected_ws: Vec<(u64, Vec<u64>)> = oracle_proj
            .windows
            .iter()
            .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
            .collect();
        expected_ws.sort_by_key(|(id, _)| *id);
        let expected_archived: BTreeSet<u64> = oracle_proj.archived.iter().map(|a| a.id).collect();
        for d in &self.devices {
            assert_eq!(
                d.canonical_workspace(),
                expected_ws,
                "WORKSPACE CONVERGENCE FAILURE for device {}; trace={:?}",
                d.id,
                self.trace
            );
            let actual_archived: BTreeSet<u64> =
                d.ws_state.archived.iter().map(|a| a.id).collect();
            assert_eq!(
                actual_archived, expected_archived,
                "ARCHIVE CONVERGENCE FAILURE for device {}; trace={:?}",
                d.id,
                self.trace
            );
        }
    }
}

struct SyncNetemMachine {
    cluster: Arc<Mutex<Cluster>>,
}

#[hegel::state_machine]
impl SyncNetemMachine {
    #[rule(weight = 4)]
    fn edit_note(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(NOTE_IDS.len() - 1))];
        let do_delete = tc.draw(gs::booleans());

        let (desc, update) = {
            let dev = &mut c.devices[dev_idx];
            let doc = dev.notes.get(&note_id).unwrap();
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let desc = if do_delete && len > 0 {
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                let del_len = tc.draw(gs::integers::<usize>().min_value(1).max_value((len - pos).min(6)));
                text.delete(pos, del_len).unwrap();
                format!("-{del_len}@{pos}")
            } else {
                let s = tc.draw(
                    gs::text()
                        .alphabet("abc123 \n🚀é")
                        .min_size(1)
                        .max_size(6),
                );
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                text.insert(pos, &s).unwrap();
                format!("+{s:?}@{pos}")
            };
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            dev.enqueue_upload(DocKey::Note(note_id));
            (desc, upd)
        };
        c.oracle_notes.get(&note_id).unwrap().import(&update).unwrap();
        c.trace.push(format!("edit_note(dev={}, note={note_id}, {desc})", dev_idx + 1));
    }

    #[rule(weight = 2)]
    fn edit_workspace(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        c.next_id += 2;
        let wid = c.next_id - 1;
        let tid = c.next_id;
        let op = tc.draw(gs::integers::<u8>().min_value(0).max_value(4));

        let update = {
            let dev = &mut c.devices[dev_idx];
            match op {
                0 => {
                    dev.ws_state.windows.push(WindowState {
                        id: wid,
                        tabs: vec![TabState {
                            id: tid,
                            ..Default::default()
                        }],
                        active_tab: tid,
                        open: true,
                        bounds: None,
                        last_activated: 0,
                    });
                }
                1 if !dev.ws_state.windows.is_empty() => {
                    let wi = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(dev.ws_state.windows.len() - 1),
                    );
                    dev.ws_state.windows[wi].tabs.push(TabState {
                        id: tid,
                        ..Default::default()
                    });
                }
                2 if !dev.ws_state.windows.is_empty() => {
                    let wi = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(dev.ws_state.windows.len() - 1),
                    );
                    let len = dev.ws_state.windows[wi].tabs.len();
                    if len >= 2 {
                        let from = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                        let to = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                        let tab = dev.ws_state.windows[wi].tabs.remove(from);
                        dev.ws_state.windows[wi].tabs.insert(to, tab);
                    }
                }
                3 if !dev.ws_state.windows.is_empty() => {
                    let wi = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(dev.ws_state.windows.len() - 1),
                    );
                    if dev.ws_state.windows[wi].tabs.len() >= 2 {
                        let ti = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(dev.ws_state.windows[wi].tabs.len() - 1),
                        );
                        let tab = dev.ws_state.windows[wi].tabs.remove(ti);
                        dev.ws_state.archived.push(crate::state::ArchivedTab {
                            id: tab.id,
                            archived_at: 1000 + tab.id,
                        });
                    }
                }
                _ if dev.ws_state.windows.len() >= 2 => {
                    let from_w = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(dev.ws_state.windows.len() - 1),
                    );
                    let to_w = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(dev.ws_state.windows.len() - 1),
                    );
                    if from_w != to_w && dev.ws_state.windows[from_w].tabs.len() >= 2 {
                        let ti = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(dev.ws_state.windows[from_w].tabs.len() - 1),
                        );
                        let tab = dev.ws_state.windows[from_w].tabs.remove(ti);
                        dev.ws_state.windows[to_w].tabs.push(tab);
                    }
                }
                _ => {
                    dev.ws_state.windows.push(WindowState {
                        id: wid,
                        tabs: vec![TabState {
                            id: tid,
                            ..Default::default()
                        }],
                        active_tab: tid,
                        open: true,
                        bounds: None,
                        last_activated: 0,
                    });
                }
            }
            dev.workspace.update(&dev.ws_state).unwrap();
            let upd = dev.workspace.doc().export(ExportMode::all_updates()).unwrap();
            dev.enqueue_upload(DocKey::Workspace);
            upd
        };
        c.oracle_workspace.import(&[update]).unwrap();
        c.trace.push(format!("edit_ws(dev={}, op={op})", dev_idx + 1));
    }

    #[rule(weight = 6)]
    fn sync_step(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        let st = c.devices[dev_idx].step();
        c.trace.push(format!("step(dev={}) -> {st:?}", dev_idx + 1));
    }

    #[rule(weight = 2)]
    fn set_netem_profile(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(3));
        let slice_choice = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
        let slice = match slice_choice {
            0 => 0,
            1 => 16,
            _ => 64,
        };
        let throttle_choice = tc.draw(gs::integers::<u8>().min_value(0).max_value(1));
        let rate = if throttle_choice == 0 { 0 } else { 64 * 1024 };

        let link = &c.devices[dev_idx].link;
        link.delay.set(Duration::from_millis(delay_ms));
        link.slice_bytes.set(slice);
        link.rate_bps.set(rate);
        c.trace.push(format!(
            "netem(dev={}, delay={delay_ms}ms, slice={slice}, rate={rate})",
            dev_idx + 1
        ));
    }

    #[rule(weight = 2)]
    fn toggle_partition(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        let offline = tc.draw(gs::booleans());
        c.devices[dev_idx].link.set_partitioned(offline);
        c.trace.push(format!("partition(dev={}, offline={offline})", dev_idx + 1));
    }

    #[rule(weight = 3)]
    fn inject_fault(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(9));
        match kind {
            0 => {
                // Ambiguous write: server commits PUT head, then resets TCP before 200 OK!
                c.bucket.inject_fault(ServerFault::DropAfterCommit {
                    key_prefix: format!("{TEST_PREFIX}head"),
                });
                c.trace.push("fault(DropAfterCommit head)".into());
            }
            1 => {
                // Ambiguous write: server commits PUT log, then resets TCP before 200 OK!
                c.bucket.inject_fault(ServerFault::DropAfterCommit {
                    key_prefix: format!("{TEST_PREFIX}log/"),
                });
                c.trace.push("fault(DropAfterCommit log/)".into());
            }
            2 => {
                // Ambiguous write: server commits PUT snap, then resets TCP before 200 OK!
                c.bucket.inject_fault(ServerFault::DropAfterCommit {
                    key_prefix: format!("{TEST_PREFIX}snap/"),
                });
                c.trace.push("fault(DropAfterCommit snap/)".into());
            }
            3 => {
                // Mid-body TCP reset while downloading a remote log or snapshot!
                let prefix = if tc.draw(gs::booleans()) { "log/" } else { "snap/" };
                c.bucket.inject_fault(ServerFault::TruncateGetBody {
                    key_prefix: format!("{TEST_PREFIX}{prefix}"),
                });
                c.trace.push(format!("fault(TruncateGetBody {prefix})"));
            }
            4 => {
                // Transient HTTP 503 on GET log/
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("GET"),
                    key_prefix: format!("{TEST_PREFIX}log/"),
                    status: 503,
                });
                c.trace.push("fault(503 GET log/)".into());
            }
            5 => {
                // Transient HTTP 429 on PUT head
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("PUT"),
                    key_prefix: format!("{TEST_PREFIX}head"),
                    status: 429,
                });
                c.trace.push("fault(429 PUT head)".into());
            }
            6 => {
                // S3 409 Conflict on conditional PUT head
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("PUT"),
                    key_prefix: format!("{TEST_PREFIX}head"),
                    status: 409,
                });
                c.trace.push("fault(409 PUT head)".into());
            }
            7 => {
                // Transient HTTP 500 on DELETE (e.g. during snapshot compaction)
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("DELETE"),
                    key_prefix: TEST_PREFIX.into(),
                    status: 500,
                });
                c.trace.push("fault(500 DELETE)".into());
            }
            8 => {
                // Probabilistic wire bit-flips via `tokio-netem::Corrupter`.
                let dev_idx =
                    tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
                let prob = if tc.draw(gs::booleans()) { 0.15 } else { 0.0 };
                let _ = c.devices[dev_idx].link.corrupt_prob.set(prob);
                c.trace.push(format!("netem_corrupt(dev={}, p={prob})", dev_idx + 1));
            }
            _ => {
                // Probabilistic TCP termination via `tokio-netem::Terminator`.
                let dev_idx =
                    tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
                let prob = if tc.draw(gs::booleans()) { 0.3 } else { 0.0 };
                let _ = c.devices[dev_idx].link.terminate_prob.set(prob);
                c.trace.push(format!("netem_term(dev={}, p={prob})", dev_idx + 1));
            }
        }
    }

    #[rule(weight = 1)]
    fn restart_device(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        c.any_restart = true;
        c.devices[dev_idx].restart();
        c.trace.push(format!("restart(dev={})", dev_idx + 1));
    }

    #[invariant(always_run)]
    fn bucket_integrity(&self, _: TestCase) {
        self.cluster.lock().unwrap().check_bucket_integrity();
    }
}

#[hegel::test(test_cases = 40)]
fn hegel_state_machine_sync_under_netem(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let snapshot_after = tc.draw(gs::integers::<u64>().min_value(2).max_value(4));
    let cluster = Arc::new(Mutex::new(Cluster::new(3, seed, snapshot_after)));
    let m = SyncNetemMachine {
        cluster: cluster.clone(),
    };
    machine(m).steps(30).run(tc);
    cluster.lock().unwrap().heal_and_verify_convergence();
}

/// Verifies `tokio-netem::Corrupter` + server-side body bit-flips never silently corrupt notes:
/// XChaCha20-Poly1305 rejects tampered ciphertexts, and once the wire clears, sync converges.
#[hegel::test(test_cases = 15)]
fn hegel_netem_wire_corruption_rejected_and_recovers(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let payload = tc.draw(gs::text().alphabet("hello world 123\n🦀").min_size(1).max_size(40));
    let use_stream_corrupter = tc.draw(gs::booleans());

    let mut cluster = Cluster::new(2, seed, 50);

    // Device 1 edits note 1 and uploads cleanly.
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &payload).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
    }

    // Corrupt Device 2's download either at TCP stream level (`tokio-netem::Corrupter`)
    // or inside the sealed S3 object body (`ServerFault::CorruptGetBody`).
    if use_stream_corrupter {
        let _ = cluster.devices[1].link.corrupt_prob.set(0.5);
    } else {
        cluster.bucket.inject_fault(ServerFault::CorruptGetBody {
            key_prefix: format!("{TEST_PREFIX}log/"),
        });
    }

    // Device 2 polls under corruption: must either fail cleanly (never import garbage)
    // or succeed only if uncorrupted; in either case note text is either "" or `payload`.
    let _ = cluster.devices[1].step();
    let mid_text = cluster.devices[1].note_text(1);
    assert!(
        mid_text.is_empty() || mid_text == payload,
        "corrupted wire data leaked into note: {mid_text:?}"
    );

    // Once the wire heals, Device 2 MUST converge cleanly to `payload`!
    cluster.heal_and_verify_convergence();
}

/// Verifies snapshot event ordering (`Uploaded` before `WantSnapshot`) and that
/// transient `DELETE` failures or ambiguous `PUT head` commits during snapshot
/// compaction never leave covered logs or stale snapshots leaked in the bucket.
#[hegel::test(test_cases = 15)]
fn hegel_snapshot_compaction_under_netem_faults(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let num_uploads = tc.draw(gs::integers::<usize>().min_value(3).max_value(6));
    let fail_delete = tc.draw(gs::booleans());
    let drop_head_commit = tc.draw(gs::booleans());

    let mut cluster = Cluster::new(2, seed, 2);

    // Device 1 makes several edits and uploads, triggering `WantSnapshot`.
    for i in 0..num_uploads {
        {
            let dev1 = &mut cluster.devices[0];
            let doc = dev1.notes.get(&1).unwrap();
            let text = doc.get_text("text");
            let pos = text.to_string().chars().count();
            text.insert(pos, &format!("{i}")).unwrap();
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
            dev1.enqueue_upload(DocKey::Note(1));
        }

        if i == 1 && drop_head_commit {
            cluster.bucket.inject_fault(ServerFault::DropAfterCommit {
                key_prefix: format!("{TEST_PREFIX}head"),
            });
        }
        if i == 2 && fail_delete {
            cluster.bucket.inject_fault(ServerFault::HttpStatus {
                method: Some("DELETE"),
                key_prefix: format!("{TEST_PREFIX}log/"),
                status: 500,
            });
        }
        let _ = cluster.devices[0].step();
    }

    cluster.heal_and_verify_convergence();

    // Inspect bucket `head`: snapshot must cover Device 1's uploads AND no covered
    // logs or orphaned snapshots should remain leaked in the bucket.
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objects = cluster.bucket.objects();
    let head_obj = objects
        .get(&format!("{TEST_PREFIX}head"))
        .expect("head exists");
    let head: Head =
        serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
    let snap = head.snapshot.expect("snapshot must have been created");

    // Because `Uploaded` must precede `WantSnapshot`, when a single device triggers
    // the snapshot, the triggering upload must be covered by the snapshot (not off-by-one).
    let covered_dev1 = snap.covers.get(&1).copied().unwrap_or(0);
    assert!(
        covered_dev1 >= 2,
        "snapshot should cover at least the triggering upload (got covers={:?}, head.logs={:?})",
        snap.covers,
        head.logs
    );

    // Every log covered by the snapshot must have been deleted (no leaks!).
    for (&dev, &cov) in &snap.covers {
        for k in 1..=cov {
            let key = format!("{TEST_PREFIX}{}", log_key(dev, k));
            assert!(
                !objects.contains_key(&key),
                "leaked covered log {key} remained in bucket after snapshot compaction (covers={:?})",
                snap.covers
            );
        }
    }
    // Only the live snapshot object should exist under `snap/`.
    let snap_keys: Vec<_> = objects
        .keys()
        .filter(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
        .collect();
    assert_eq!(
        snap_keys,
        vec![&format!("{TEST_PREFIX}{}", snap.key)],
        "orphaned snapshot objects leaked in bucket: {snap_keys:?}"
    );
}

/// Verifies S3 HTTP 409 Conflict on a conditional PUT (returned by AWS S3 on concurrent
/// conditional writes) is retried as a lost race instead of transitioning to permanent `Failed`.
#[hegel::test(test_cases = 5)]
fn hegel_s3_409_conflict_retries_cleanly(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text = tc.draw(gs::text().alphabet("abc123").min_size(1).max_size(20));

    let mut cluster = Cluster::new(2, seed, 50);
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &text).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
    }
    cluster.bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status: 409,
    });
    let st = cluster.devices[0].step();
    assert_ne!(
        matches!(st, Status::Failed(_)),
        true,
        "HTTP 409 on conditional PUT head should be treated as a lost race, not permanent Failed: {st:?}"
    );
    cluster.heal_and_verify_convergence();
}

/// Reproduces a causal compaction race in `Worker::poll`:
/// Device 3 uploads `log/3/1`; Device 2 pulls it, appends a causally-dependent edit, and
/// uploads `log/2/1`. Device 1 starts polling `head = { 2: 1, 3: 1 }`: it downloads `log/2/1`
/// first (`BTreeMap` order), then Device 3 compacts `{ 3: 1 }` and deletes `log/3/1` right
/// before Device 1 requests `log/3/1` (returning 404).
///
/// If `Worker::poll` emits the partial `[log/2/1]` cut and advances `seen[2] = 1`,
/// `Model::apply_to_stored_note` drops Device 2's causally-blocked edit when exporting
/// `ExportMode::Snapshot`, causing permanent silent data loss even after Device 1 later
/// pulls Device 3's snapshot!
#[hegel::test(test_cases = 10)]
fn hegel_causal_compaction_race_preserves_dependent_updates(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let base = tc.draw(gs::text().alphabet("abc123 ").min_size(1).max_size(16));
    let suffix = tc.draw(gs::text().alphabet("xyz789!").min_size(1).max_size(16));

    let mut cluster = Cluster::new(3, seed, 50);

    // 1. Device 3 creates the base edit and uploads `log/3/1`.
    {
        let dev3 = &mut cluster.devices[2];
        let doc = dev3.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &base).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev3.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev3.step(), Status::Reached);
    }

    // 2. Device 2 pulls `log/3/1`, then makes a causally-dependent edit (`base + suffix`)
    //    and uploads `log/2/1`.
    assert_eq!(cluster.devices[1].step(), Status::Reached);
    assert_eq!(cluster.devices[1].note_text(1), base);
    {
        let dev2 = &mut cluster.devices[1];
        let doc = dev2.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let end = text.to_string().chars().count();
        text.insert(end, &suffix).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev2.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev2.step(), Status::Reached);
    }

    // 3. Stage Device 3's snapshot covering `{ 3: 1 }` and fire it right before Device 1
    //    fetches `log/3/1` (after Device 1 has already fetched `log/2/1`).
    let mut dev3 = cluster.devices.pop().unwrap();
    dev3.enqueue_snapshot();
    let dev3_shared = Arc::new(Mutex::new(dev3));
    let dev3_hook = dev3_shared.clone();
    cluster.bucket.inject_fault(ServerFault::BeforeGet {
        key_prefix: format!("{TEST_PREFIX}{}", log_key(3, 1)),
        hook: Arc::new(move || {
            let st = dev3_hook.lock().unwrap().step();
            assert_eq!(st, Status::Reached, "device 3 compaction step failed");
        }),
    });

    // 4. Device 1 polls across the compaction race.
    let _ = cluster.devices[0].step();

    // Reclaim Device 3, heal everything, and verify full convergence to `base + suffix`.
    let dev3 = Arc::try_unwrap(dev3_shared)
        .ok()
        .expect("reclaim dev3")
        .into_inner()
        .unwrap();
    cluster.devices.push(dev3);
    cluster.heal_and_verify_convergence();
}

/// Reproduces a permanent log leak when `PUT head` suffers an ambiguous `DropAfterCommit`
/// TCP reset and another device compacts that committed log before the writer retries:
/// if `replace_head` doesn't invalidate cached `self.head` on error, the retry computes
/// the old sequence number `n` and re-PUTs an already-covered log that is never deleted.
#[hegel::test(test_cases = 10)]
fn hegel_ambiguous_upload_after_compaction_no_leaked_logs(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let part1 = tc.draw(gs::text().alphabet("abc123").min_size(1).max_size(12));
    let part2 = tc.draw(gs::text().alphabet("xyz789").min_size(1).max_size(12));

    let mut cluster = Cluster::new(2, seed, 50);

    // 1. Device 1 uploads `log/1/1` cleanly so it caches `self.head` (`logs[1] = 1`).
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &part1).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
    }

    // 2. Device 1 writes `part2` and attempts `log/1/2`, but `PUT head` drops TCP after commit.
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let end = text.to_string().chars().count();
        text.insert(end, &part2).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
    }
    cluster.bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    let st = cluster.devices[0].step();
    assert_eq!(st, Status::Unreachable);

    // 3. Device 2 pulls `log/1/1` and `log/1/2`, then compacts them into a snapshot.
    assert_eq!(cluster.devices[1].step(), Status::Reached);
    cluster.devices[1].enqueue_snapshot();
    assert_eq!(cluster.devices[1].step(), Status::Reached);

    // 4. Device 1 retries its pending upload and everything converges.
    cluster.heal_and_verify_convergence();

    // 5. Verify no log already covered by `head.snapshot.covers` was leaked back into the bucket.
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objects = cluster.bucket.objects();
    let head_obj = objects
        .get(&format!("{TEST_PREFIX}head"))
        .expect("head exists");
    let head: Head =
        serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
    let snap = head.snapshot.expect("snapshot exists");
    for (&dev, &cov) in &snap.covers {
        for k in 1..=cov {
            let key = format!("{TEST_PREFIX}{}", log_key(dev, k));
            assert!(
                !objects.contains_key(&key),
                "leaked covered log {key} remained in bucket after ambiguous upload + compaction (covers={:?}, logs={:?})",
                snap.covers,
                head.logs
            );
        }
    }
}

/// Reproduces Bug F: when a device replaces an existing snapshot `snap/OLD` with `snap/NEW`
/// and `PUT head` suffers an ambiguous `DropAfterCommit` TCP reset, the retry sees
/// `head.snapshot.key == snap/NEW` and returns without ever deleting `snap/OLD`,
/// permanently leaking `snap/OLD` in the bucket.
#[hegel::test(test_cases = 10)]
fn hegel_snapshot_replace_drop_after_commit_no_leaked_old_snapshot(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let s1 = tc.draw(gs::text().alphabet("abc123").min_size(1).max_size(10));
    let s2 = tc.draw(gs::text().alphabet("xyz789").min_size(1).max_size(10));

    let mut cluster = Cluster::new(2, seed, 50);

    // 1. Device 1 uploads `log/1/1` and commits snapshot #1 (`snap/OLD`).
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &s1).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
        dev1.enqueue_snapshot();
        assert_eq!(dev1.step(), Status::Reached);
    }

    // 2. Device 1 uploads `log/1/2` and attempts snapshot #2 (`snap/NEW`),
    //    but `PUT head` commits and drops TCP before returning 200 OK!
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let end = text.to_string().chars().count();
        text.insert(end, &s2).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
        dev1.enqueue_snapshot();
    }
    cluster.bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    assert_eq!(cluster.devices[0].step(), Status::Unreachable);

    // 3. Heal and let Device 1 retry and everything converge.
    cluster.heal_and_verify_convergence();

    // 4. Only the live snapshot should remain under `snap/` (no leaked `snap/OLD`).
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objects = cluster.bucket.objects();
    let head_obj = objects
        .get(&format!("{TEST_PREFIX}head"))
        .expect("head exists");
    let head: Head =
        serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
    let snap = head.snapshot.expect("snapshot exists");
    let snap_keys: Vec<_> = objects
        .keys()
        .filter(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
        .collect();
    assert_eq!(
        snap_keys,
        vec![&format!("{TEST_PREFIX}{}", snap.key)],
        "old snapshot leaked after DropAfterCommit on snapshot replacement: {snap_keys:?}"
    );
}

/// Reproduces Bug G: if an existing snapshot's `covers` contains `(dev, 0)` (for a device
/// that hasn't uploaded yet), a subsequent snapshot from another device whose `covers`
/// omits `dev` must NOT be falsely rejected as superseded, or compaction stalls forever.
#[hegel::test(test_cases = 10)]
fn hegel_snapshot_covers_zero_does_not_stall_compaction(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let s1 = tc.draw(gs::text().alphabet("abc123").min_size(1).max_size(10));
    let s2 = tc.draw(gs::text().alphabet("xyz789").min_size(1).max_size(10));

    let mut cluster = Cluster::new(2, seed, 50);

    // 1. Device 1 uploads `log/1/1`.
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &s1).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
    }

    // 2. Device 2 (never uploaded, `uploaded == 0`) polls and writes a snapshot
    //    with `covers = { 1: 1, 2: 0 }`.
    assert_eq!(cluster.devices[1].step(), Status::Reached);
    cluster.devices[1].enqueue_snapshot();
    assert_eq!(cluster.devices[1].step(), Status::Reached);

    // 3. Device 1 (never saw any upload from Device 2, so key `2` is absent from its `seen`)
    //    uploads `log/1/2` and writes a newer snapshot covering `{ 1: 2 }`.
    {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let end = text.to_string().chars().count();
        text.insert(end, &s2).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
        dev1.enqueue_snapshot();
        assert_eq!(dev1.step(), Status::Reached);
    }

    cluster.heal_and_verify_convergence();

    // 4. Verify Device 1's snapshot replaced Device 2's (`covers[1] == 2`) and deleted `log/1/2`.
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objects = cluster.bucket.objects();
    let head_obj = objects
        .get(&format!("{TEST_PREFIX}head"))
        .expect("head exists");
    let head: Head =
        serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
    let snap = head.snapshot.expect("snapshot exists");
    assert_eq!(
        snap.covers.get(&1).copied(),
        Some(2),
        "compaction stalled because old snapshot had (2, 0) in covers: {snap:?}"
    );
    assert!(
        !objects.contains_key(&format!("{TEST_PREFIX}{}", log_key(1, 2))),
        "log/1/2 was not compacted"
    );
}

/// Reproduces Bug H: Device 1's snapshot (`covers = { 1: 2 }`) hits `DropAfterCommit` on
/// `PUT head` (committing `head.snapshot = snap/A`, while `log/1/1` and `log/1/2` are still
/// in the bucket). Before Device 1 retries, Device 2 polls `snap/A`, uploads `log/2/1`, and
/// commits `snap/B` (`covers = { 1: 2, 2: 1 }`). Device 2 sees `old_covers[1] == 2` so it
/// doesn't delete `log/1/1..=2`. When Device 1 retries, `superseded` is true — if Device 1
/// returns without cleaning up the covered logs it had attempted to compact, `log/1/1..=2`
/// are permanently leaked in the bucket!
#[hegel::test(test_cases = 10)]
fn hegel_snapshot_drop_after_commit_superseded_no_leaked_logs(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let s1 = tc.draw(gs::text().alphabet("abc123").min_size(1).max_size(10));
    let s2 = tc.draw(gs::text().alphabet("def456").min_size(1).max_size(10));
    let s3 = tc.draw(gs::text().alphabet("xyz789").min_size(1).max_size(10));

    let mut cluster = Cluster::new(2, seed, 50);

    // 1. Device 1 uploads `log/1/1` and `log/1/2`.
    for s in [&s1, &s2] {
        let dev1 = &mut cluster.devices[0];
        let doc = dev1.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let end = text.to_string().chars().count();
        text.insert(end, s).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev1.step(), Status::Reached);
    }

    // 2. Device 1 enqueues Snapshot(covers = { 1: 2 }), and `PUT head` commits then resets TCP.
    cluster.devices[0].enqueue_snapshot();
    cluster.bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    assert_eq!(cluster.devices[0].step(), Status::Unreachable);

    // 3. Before Device 1 retries, Device 2 polls Device 1's committed snapshot, uploads
    //    `log/2/1`, and commits a newer snapshot covering `{ 1: 2, 2: 1 }`.
    assert_eq!(cluster.devices[1].step(), Status::Reached);
    {
        let dev2 = &mut cluster.devices[1];
        let doc = dev2.notes.get(&2).unwrap();
        doc.get_text("text").insert(0, &s3).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&2).unwrap().import(&upd).unwrap();
        dev2.enqueue_upload(DocKey::Note(2));
        assert_eq!(dev2.step(), Status::Reached);
        dev2.enqueue_snapshot();
        assert_eq!(dev2.step(), Status::Reached);
    }

    // 4. Now heal and let Device 1 retry its pending snapshot; `check_no_leaked_objects`
    //    inside `heal_and_verify_convergence` verifies zero leaked logs or snapshots!
    cluster.heal_and_verify_convergence();
}

/// Concurrent Hegel state machine driving 3 REAL background `bucket::Sync` threads
/// simultaneously against one shared S3 bucket through `tokio-netem` proxies with
/// latency, TCP slicing, throttling, partitions, and transient HTTP 503s.
struct LiveDeviceState {
    events: UnboundedReceiver<Event>,
    notes: BTreeMap<u64, LoroDoc>,
    sent: HashMap<DocKey, VersionVector>,
    known: HashMap<DocKey, VersionVector>,
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    epoch: u64,
    seen: Seen,
    uploaded: u64,
    generation: u64,
    last_status: Option<Status>,
}

struct LiveDevice {
    id: u64,
    link: NetemLink,
    sync: Sync,
    state: Mutex<LiveDeviceState>,
}

impl LiveDevice {
    fn new(id: u64, bucket: &S3Bucket, seed: u64) -> Self {
        let link = bucket.new_netem_link(seed);
        let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
        let (tx, rx) = mpsc::unbounded();
        let sync = Sync::start_for_test(
            &code,
            id,
            Seen::new(),
            0,
            0,
            tx,
            3,
            Duration::from_millis(15),
            Duration::from_millis(20),
            Duration::from_secs(2),
        )
        .expect("start concurrent Sync thread");
        let mut notes = BTreeMap::new();
        for note_id in NOTE_IDS {
            let doc = LoroDoc::new();
            doc.set_peer_id(id * 100 + note_id).unwrap();
            notes.insert(note_id, doc);
        }
        Self {
            id,
            link,
            sync,
            state: Mutex::new(LiveDeviceState {
                events: rx,
                notes,
                sent: HashMap::new(),
                known: HashMap::new(),
                in_flight: VecDeque::new(),
                epoch: 0,
                seen: Seen::new(),
                uploaded: 0,
                generation: 0,
                last_status: None,
            }),
        }
    }

    fn drain_locked(&self, st: &mut LiveDeviceState) {
        while let Ok(event) = st.events.try_recv() {
            match event {
                Event::Uploaded { seq, epoch } => {
                    let batch = st.in_flight.pop_front().unwrap_or_default();
                    for (key, vv) in batch {
                        st.known.entry(key).or_default().merge(&vv);
                    }
                    st.uploaded = seq;
                    if st.epoch == 0 && epoch != 0 {
                        st.epoch = epoch;
                    }
                }
                Event::UploadDropped => {
                    st.in_flight.pop_front();
                }
                Event::Remote {
                    batches,
                    seen,
                    epoch,
                    generation,
                } => {
                    if generation != st.generation {
                        st.generation = generation;
                        st.epoch = epoch;
                        st.uploaded = 0;
                    } else if epoch != 0 {
                        st.epoch = epoch;
                    }
                    let mut grouped: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
                    for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                        if let DocKey::Note(id) = key {
                            grouped.entry(id).or_default().push(bytes);
                        }
                    }
                    for (id, updates) in grouped {
                        let stored = st
                            .notes
                            .get(&id)
                            .map(|d| d.export(ExportMode::Snapshot).unwrap());
                        let fresh = LoroDoc::new();
                        fresh.set_peer_id(self.id * 100 + id).unwrap();
                        if let Some(bytes) = stored {
                            fresh.import(&bytes).unwrap();
                        }
                        let status = fresh.import_batch(&updates).expect("import remote");
                        assert!(
                            status.pending.is_none(),
                            "device {} received causally incomplete remote updates for note {id}: {:?}",
                            self.id,
                            status.pending
                        );
                        let persisted = fresh.export(ExportMode::Snapshot).unwrap();
                        let reloaded = LoroDoc::new();
                        reloaded.set_peer_id(self.id * 100 + id).unwrap();
                        reloaded.import(&persisted).unwrap();
                        st.notes.insert(id, reloaded);
                        for map in [&mut st.known, &mut st.sent] {
                            let vv = map.entry(DocKey::Note(id)).or_default();
                            for (&peer, &(_, end)) in status.success.iter() {
                                if vv.get(&peer).is_none_or(|&c| c < end) {
                                    vv.insert(peer, end);
                                }
                            }
                        }
                    }
                    st.seen = seen;
                }
                Event::WantSnapshot => {
                    let mut batch = Batch::default();
                    for (&id, doc) in &st.notes {
                        if !doc.oplog_vv().is_empty() {
                            batch.0.push((
                                DocKey::Note(id),
                                doc.export(ExportMode::Snapshot).unwrap(),
                            ));
                        }
                    }
                    let mut covers = st.seen.clone();
                    covers.insert(self.id, st.uploaded);
                    self.sync.send(Command::Snapshot {
                        batch,
                        covers,
                        epoch: st.epoch,
                        generation: st.generation,
                    });
                }
                Event::Status(s) => {
                    st.last_status = Some(s);
                }
            }
        }
    }

    fn drain(&self) {
        let mut st = self.state.lock().unwrap();
        self.drain_locked(&mut st);
    }
}

struct ConcurrentNetemSync {
    bucket: S3Bucket,
    devices: Vec<LiveDevice>,
    oracle: Mutex<BTreeMap<u64, LoroDoc>>,
}

impl ConcurrentNetemSync {
    fn new(seed: u64) -> Self {
        let bucket = S3Bucket::start();
        let devices = (0..3)
            .map(|i| {
                LiveDevice::new(
                    (i + 1) as u64,
                    &bucket,
                    seed.wrapping_add((i as u64).wrapping_mul(1000)),
                )
            })
            .collect();
        let mut oracle = BTreeMap::new();
        for id in NOTE_IDS {
            oracle.insert(id, LoroDoc::new());
        }
        Self {
            bucket,
            devices,
            oracle: Mutex::new(oracle),
        }
    }

    fn verify_convergence(&self) {
        self.bucket.clear_faults();
        for d in &self.devices {
            d.link.heal();
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            for d in &self.devices {
                d.drain();
            }
            let oracle = self.oracle.lock().unwrap();
            let converged = NOTE_IDS.iter().all(|id| {
                let expected = oracle[id].get_text("text").to_string();
                self.devices.iter().all(|d| {
                    let st = d.state.lock().unwrap();
                    st.notes[id].get_text("text").to_string() == expected
                        && st.last_status == Some(Status::Reached)
                })
            });
            drop(oracle);
            if converged {
                return;
            }
            if Instant::now() >= deadline {
                let oracle = self.oracle.lock().unwrap();
                for id in NOTE_IDS {
                    let expected = oracle[&id].get_text("text").to_string();
                    for d in &self.devices {
                        let st = d.state.lock().unwrap();
                        let actual = st.notes[&id].get_text("text").to_string();
                        assert_eq!(
                            actual,
                            expected,
                            "concurrent netem convergence timeout on note {id}, device {} (status={:?}, seen={:?})",
                            d.id,
                            st.last_status,
                            st.seen
                        );
                    }
                }
                panic!("concurrent devices did not reach Status::Reached before deadline");
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

#[hegel::concurrent_state_machine]
impl ConcurrentNetemSync {
    #[rule(groups = ["concurrent"], weight = 4)]
    fn edit_and_upload(&self, tc: TestCase) {
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(self.devices.len() - 1));
        let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(NOTE_IDS.len() - 1))];
        let s = tc.draw(gs::text().alphabet("xyz01 🚀").min_size(1).max_size(4));
        let dev = &self.devices[dev_idx];
        let full_upd = {
            let mut st = dev.state.lock().unwrap();
            dev.drain_locked(&mut st);
            let doc = &st.notes[&note_id];
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
            text.insert(pos, &s).unwrap();
            doc.commit();
            let from = st.sent.get(&DocKey::Note(note_id)).cloned().unwrap_or_default();
            let to = doc.oplog_vv();
            let bytes = doc.export(ExportMode::updates(&from)).unwrap();
            let full = doc.export(ExportMode::all_updates()).unwrap();
            st.sent.insert(DocKey::Note(note_id), to.clone());
            st.in_flight.push_back(vec![(DocKey::Note(note_id), to)]);
            dev.sync.send(Command::Upload {
                batch: Batch(vec![(DocKey::Note(note_id), bytes)]),
                generation: st.generation,
            });
            full
        };
        self.oracle.lock().unwrap()[&note_id].import(&full_upd).unwrap();
    }

    #[rule(groups = ["concurrent"], weight = 3)]
    fn churn_netem(&self, tc: TestCase) {
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(self.devices.len() - 1));
        let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(4));
        let slice = if tc.draw(gs::booleans()) { 24 } else { 0 };
        let link = &self.devices[dev_idx].link;
        link.delay.set(Duration::from_millis(delay_ms));
        link.slice_bytes.set(slice);
        let fault = tc.draw(gs::integers::<u8>().min_value(0).max_value(6));
        match fault {
            0 => {
                self.bucket.inject_fault(ServerFault::HttpStatus {
                    method: None,
                    key_prefix: TEST_PREFIX.into(),
                    status: 503,
                });
            }
            1 => {
                self.bucket.inject_fault(ServerFault::DropAfterCommit {
                    key_prefix: format!("{TEST_PREFIX}head"),
                });
            }
            2 => {
                self.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("PUT"),
                    key_prefix: format!("{TEST_PREFIX}head"),
                    status: 409,
                });
            }
            3 => {
                self.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("DELETE"),
                    key_prefix: TEST_PREFIX.into(),
                    status: 500,
                });
            }
            4 => {
                link.set_partitioned(tc.draw(gs::booleans()));
            }
            5 => {
                let _ = link
                    .terminate_prob
                    .set(if tc.draw(gs::booleans()) { 0.25 } else { 0.0 });
            }
            _ => {
                let _ = link
                    .corrupt_prob
                    .set(if tc.draw(gs::booleans()) { 0.1 } else { 0.0 });
            }
        }
        self.devices[dev_idx].drain();
    }

    #[invariant]
    fn no_plaintext_in_bucket(&self, _: TestCase) {
        let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
        let seen_keys: BTreeSet<String> = self
            .bucket
            .objects()
            .into_iter()
            .map(|(k, obj)| {
                assert!(obj.body.starts_with(b"QE1\0"), "{k} not encrypted");
                let rel = k.strip_prefix(TEST_PREFIX).unwrap_or(k.as_str());
                open_with(&cipher, &obj.body, rel.as_bytes()).expect("bucket object decrypts");
                k
            })
            .collect();
        let _ = seen_keys;
    }
}

#[hegel::test(test_cases = 8)]
fn hegel_concurrent_sync_threads_under_netem(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let harness = Arc::new(ConcurrentNetemSync::new(seed));
    // Note: `run_concurrent` owns the machine; verify convergence via a wrapper check.
    struct Runner(Arc<ConcurrentNetemSync>);
    #[hegel::concurrent_state_machine]
    impl Runner {
        #[rule(groups = ["concurrent"], weight = 4)]
        fn edit_and_upload(&self, tc: TestCase) {
            self.0.edit_and_upload(tc);
        }

        #[rule(groups = ["concurrent"], weight = 3)]
        fn churn_netem(&self, tc: TestCase) {
            self.0.churn_netem(tc);
        }

        #[invariant]
        fn no_plaintext_in_bucket(&self, tc: TestCase) {
            self.0.no_plaintext_in_bucket(tc);
        }
    }

    machine(Runner(harness.clone()))
        .steps(18)
        .min_concurrency(2)
        .max_concurrency(3)
        .run_concurrent(tc);
    harness.verify_convergence();
}

/// Verifies that HTTP 408 Request Timeout and 429 Too Many Requests from an S3 gateway
/// are treated as transient (`Status::Unreachable`), not permanent (`Status::Failed`),
/// and that syncing recovers cleanly once cleared.
#[hegel::test(test_cases = 10)]
fn hegel_netem_http_408_and_429_are_transient_and_recover(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let status_code = if tc.draw(gs::booleans()) { 408 } else { 429 };
    let text_a = tc.draw(gs::text().alphabet("abc123🚀").min_size(1).max_size(12));
    let text_b = tc.draw(gs::text().alphabet("def456✨").min_size(1).max_size(12));

    let mut cluster = Cluster::new(2, seed, 5);
    {
        let dev1 = &mut cluster.devices[0];
        dev1.notes.get(&1).unwrap().get_text("text").insert(0, &text_a).unwrap();
        dev1.notes.get(&1).unwrap().commit();
        let upd = dev1.notes.get(&1).unwrap().export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
        dev1.enqueue_upload(DocKey::Note(1));
    }

    cluster.bucket.inject_fault(ServerFault::HttpStatus {
        method: None,
        key_prefix: TEST_PREFIX.into(),
        status: status_code,
    });
    let st = cluster.devices[0].step();
    assert_eq!(
        st,
        Status::Unreachable,
        "HTTP {status_code} should be classified as transient Status::Unreachable, got {st:?}"
    );

    // Clear fault and verify second device also uploads & both converge cleanly.
    {
        let dev2 = &mut cluster.devices[1];
        dev2.notes.get(&2).unwrap().get_text("text").insert(0, &text_b).unwrap();
        dev2.notes.get(&2).unwrap().commit();
        let upd = dev2.notes.get(&2).unwrap().export(ExportMode::all_updates()).unwrap();
        cluster.oracle_notes.get(&2).unwrap().import(&upd).unwrap();
        dev2.enqueue_upload(DocKey::Note(2));
    }
    cluster.heal_and_verify_convergence();
}

/// Persistent on-disk device backed by a real encrypted `Store` + `Worker` + `NetemLink`,
/// capable of crashing and restarting from disk mid-sync (including with stale `sync.qe`!).
struct PersistentDevice {
    id: u64,
    dir: std::path::PathBuf,
    store: crate::store::Store,
    link: NetemLink,
    code: crate::bucket::SyncCode,
    worker: Worker,
    events: UnboundedReceiver<Event>,
    status: Option<Status>,
    workspace: Workspace,
    ws_state: State,
    epoch: u64,
    seen: Seen,
    uploaded: u64,
    generation: u64,
    known: HashMap<DocKey, VersionVector>,
    sent: HashMap<DocKey, VersionVector>,
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    prev_sync_state: Option<Vec<u8>>,
    snapshot_after: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedSync {
    #[serde(default)]
    epoch: u64,
    seen: Seen,
    uploaded: u64,
    known: Vec<(DocKey, Vec<u8>)>,
}

impl PersistentDevice {
    fn new(id: u64, bucket: &S3Bucket, seed: u64, snapshot_after: u64) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "quick-edit-crash-netem-{}-{}-{}",
            std::process::id(),
            id,
            getrandom::u64().unwrap()
        ));
        let store = crate::store::Store::open_for_test(dir.clone(), TEST_KEY).unwrap();
        let link = bucket.new_netem_link(seed);
        let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
        let (tx, rx) = mpsc::unbounded();
        let worker = Worker::new_for_test(
            &code,
            id,
            Seen::new(),
            0,
            0,
            tx,
            snapshot_after,
            Duration::from_secs(2),
        )
        .unwrap();
        let workspace = Workspace::load(None).unwrap();
        workspace.doc().set_peer_id(id * 1000).unwrap();
        Self {
            id,
            dir,
            store,
            link,
            code,
            worker,
            events: rx,
            status: None,
            workspace,
            ws_state: State::default(),
            epoch: 0,
            seen: Seen::new(),
            uploaded: 0,
            generation: 0,
            known: HashMap::new(),
            sent: HashMap::new(),
            in_flight: VecDeque::new(),
            prev_sync_state: None,
            snapshot_after,
        }
    }

    fn save_sync_state(&mut self) {
        self.prev_sync_state = self.store.read_sync_state();
        let persisted = PersistedSync {
            epoch: self.epoch,
            seen: self.seen.clone(),
            uploaded: self.uploaded,
            known: self
                .known
                .iter()
                .map(|(k, vv)| (*k, vv.encode()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&persisted).unwrap();
        self.store.write_sync_state(&bytes).unwrap();
    }

    fn save_workspace(&mut self) {
        self.workspace.update(&self.ws_state).unwrap();
        let state_bytes = serde_json::to_vec(&self.ws_state).unwrap();
        let ws_bytes = self.workspace.snapshot().unwrap();
        self.store.save_state(&state_bytes, &ws_bytes).unwrap();
    }

    fn loro_doc(&self, key: DocKey) -> LoroDoc {
        match key {
            DocKey::Workspace => self.workspace.doc().clone(),
            DocKey::Note(id) => {
                let doc = LoroDoc::new();
                doc.set_peer_id(self.id * 100 + id).unwrap();
                if let Some(bytes) = self.store.read_doc(id).unwrap() {
                    doc.import(&bytes).unwrap();
                }
                doc
            }
        }
    }

    fn enqueue_upload(&mut self, key: DocKey) {
        let doc = self.loro_doc(key);
        let from = self.sent.get(&key).cloned().unwrap_or_default();
        let to = doc.oplog_vv();
        if from.includes_vv(&to) {
            return;
        }
        let bytes = doc.export(ExportMode::updates(&from)).unwrap();
        self.sent.insert(key, to.clone());
        self.in_flight.push_back(vec![(key, to)]);
        self.worker.push_command(Command::Upload {
            batch: Batch(vec![(key, bytes)]),
            generation: self.generation,
        });
    }

    fn step(&mut self) -> Status {
        let status = self.worker.step_once(&mut self.status);
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Uploaded { seq, epoch } => {
                    let batch = self.in_flight.pop_front().unwrap_or_default();
                    let prev_epoch = self.epoch;
                    let wiped = (prev_epoch != 0 && epoch != 0 && epoch != prev_epoch)
                        || seq <= self.uploaded;
                    if wiped {
                        self.epoch = epoch;
                        self.uploaded = seq;
                        self.seen.clear();
                        self.known.clear();
                        self.sent.clear();
                        for entry in &mut self.in_flight {
                            entry.clear();
                        }
                        let mut keys = vec![DocKey::Workspace];
                        keys.extend(self.store.doc_ids().unwrap().into_iter().map(DocKey::Note));
                        for key in keys {
                            self.enqueue_upload(key);
                        }
                    } else {
                        for (key, vv) in batch {
                            self.known.entry(key).or_default().merge(&vv);
                        }
                        self.uploaded = seq;
                        if self.epoch == 0 && epoch != 0 {
                            self.epoch = epoch;
                        }
                    }
                    self.save_sync_state();
                }
                Event::UploadDropped => {
                    self.in_flight.pop_front();
                }
                Event::Remote {
                    batches,
                    seen,
                    epoch,
                    generation,
                } => {
                    let wiped = generation != self.generation;
                    if wiped {
                        self.epoch = epoch;
                        self.uploaded = 0;
                        self.generation = generation;
                        self.known.clear();
                        self.sent.clear();
                        for entry in &mut self.in_flight {
                            entry.clear();
                        }
                    } else if epoch != 0 {
                        self.epoch = epoch;
                    }
                    let mut ws_updates = Vec::new();
                    let mut notes: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
                    for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                        match key {
                            DocKey::Workspace => ws_updates.push(bytes),
                            DocKey::Note(id) => notes.entry(id).or_default().push(bytes),
                        }
                    }
                    let notes_seen: BTreeSet<u64> = notes.keys().copied().collect();
                    for (id, updates) in notes {
                        let (range, has_pending) =
                            crate::model::apply_to_stored_note(&self.store, id, &updates).unwrap();
                        assert!(!has_pending, "unexpected pending note updates");
                        self.note_received(DocKey::Note(id), &range);
                    }
                    if !ws_updates.is_empty() {
                        let (range, has_pending) = self.workspace.import(&ws_updates).unwrap();
                        assert!(!has_pending, "unexpected pending workspace updates");
                        self.note_received(DocKey::Workspace, &range);
                        let local = std::mem::take(&mut self.ws_state);
                        self.ws_state = self.workspace.project(local);
                        self.ws_state.normalize();
                        for tab in &self.ws_state.archived {
                            self.store.archive_doc(tab.id).unwrap();
                        }
                        for w in &self.ws_state.windows {
                            for t in &w.tabs {
                                self.store.unarchive_doc(t.id).unwrap();
                            }
                        }
                        let state_bytes = serde_json::to_vec(&self.ws_state).unwrap();
                        let ws_bytes = self.workspace.snapshot().unwrap();
                        self.store.save_state(&state_bytes, &ws_bytes).unwrap();
                    }
                    for tab in &self.ws_state.archived {
                        if notes_seen.contains(&tab.id) {
                            self.store.archive_doc(tab.id).unwrap();
                        }
                    }
                    self.seen = seen;
                    if wiped {
                        let mut keys = vec![DocKey::Workspace];
                        keys.extend(self.store.doc_ids().unwrap().into_iter().map(DocKey::Note));
                        for key in keys {
                            self.enqueue_upload(key);
                        }
                    }
                    self.save_sync_state();
                }
                Event::WantSnapshot => {
                    let mut batch = Batch::default();
                    let ws_doc = self.workspace.doc();
                    batch
                        .0
                        .push((DocKey::Workspace, ws_doc.export(ExportMode::Snapshot).unwrap()));
                    for id in self.store.doc_ids().unwrap() {
                        let doc = self.loro_doc(DocKey::Note(id));
                        if !doc.oplog_vv().is_empty() {
                            batch
                                .0
                                .push((DocKey::Note(id), doc.export(ExportMode::Snapshot).unwrap()));
                        }
                    }
                    let mut covers = self.seen.clone();
                    covers.insert(self.id, self.uploaded);
                    self.worker.push_command(Command::Snapshot {
                        batch,
                        covers,
                        epoch: self.epoch,
                        generation: self.generation,
                    });
                }
                Event::Status(_) => {}
            }
        }
        status
    }

    fn note_received(&mut self, key: DocKey, range: &loro::VersionRange) {
        for map in [&mut self.known, &mut self.sent] {
            let vv = map.entry(key).or_default();
            for (&peer, &(_, end)) in range.iter() {
                if vv.get(&peer).is_none_or(|&c| c < end) {
                    vv.insert(peer, end);
                }
            }
        }
    }

    /// Simulates a sudden crash and restart from encrypted disk (`Store`).
    /// `mode`:
    /// - 0: clean restart from disk
    /// - 1: roll `sync.qe` back by 1 step (crash before `sync.qe` flush)
    /// - 2: corrupt `sync.qe` (forces fresh `device_id` rejoin from existing bucket + disk!)
    /// - 3: corrupt `workspace.qe` (forces `Workspace` rebuild from `state.qe` with fresh PeerID!)
    fn crash_and_restart(&mut self, mode: u8, next_device_id: &mut u64) -> Option<Vec<u8>> {
        match mode {
            1 => {
                if let Some(prev) = &self.prev_sync_state {
                    self.store.write_sync_state(prev).unwrap();
                }
            }
            2 => {
                let _ = std::fs::write(self.dir.join("sync.qe"), b"corrupt-sync-state");
            }
            3 => {
                let _ = std::fs::write(self.dir.join("workspace.qe"), b"corrupt-workspace");
            }
            _ => {}
        }
        let store = crate::store::Store::open_for_test(self.dir.clone(), TEST_KEY).unwrap();
        let state = store.load_state().unwrap();
        let (mut workspace, mut ws_state, rebuilt) = match store.read_workspace().unwrap() {
            Some(bytes) => {
                let ws = Workspace::load(Some(&bytes)).unwrap();
                let st = ws.project(state);
                (ws, st, false)
            }
            None => (Workspace::load(None).unwrap(), state, true),
        };
        ws_state.normalize();
        let rebuilt_upd = if rebuilt {
            *next_device_id += 1;
            workspace.doc().set_peer_id(*next_device_id * 1000).unwrap();
            workspace.update(&ws_state).unwrap();
            store.delete_sync_state();
            Some(workspace.doc().export(ExportMode::all_updates()).unwrap())
        } else {
            workspace.doc().set_peer_id(self.id * 1000).unwrap();
            None
        };
        let (device_id, epoch, seen, uploaded, known) = match store
            .read_sync_state()
            .and_then(|b| serde_json::from_slice::<PersistedSync>(&b).ok())
        {
            Some(s) => {
                let known = s
                    .known
                    .into_iter()
                    .filter_map(|(k, v)| Some((k, VersionVector::decode(&v).ok()?)))
                    .collect();
                (self.id, s.epoch, s.seen, s.uploaded, known)
            }
            None => {
                *next_device_id += 1;
                (*next_device_id, 0, Seen::new(), 0, HashMap::new())
            }
        };
        self.id = device_id;
        let (tx, rx) = mpsc::unbounded();
        let worker = Worker::new_for_test(
            &self.code,
            self.id,
            seen.clone(),
            epoch,
            uploaded,
            tx,
            self.snapshot_after,
            Duration::from_secs(2),
        )
        .unwrap();
        self.store = store;
        self.worker = worker;
        self.events = rx;
        self.status = None;
        self.workspace = workspace;
        self.ws_state = ws_state;
        self.epoch = epoch;
        self.seen = seen;
        self.uploaded = uploaded;
        self.generation = 0;
        self.sent = known.clone();
        self.known = known;
        self.in_flight.clear();

        // Mirror `Model::start_sync`: re-enqueue Workspace and all stored notes.
        let mut keys = vec![DocKey::Workspace];
        keys.extend(self.store.doc_ids().unwrap().into_iter().map(DocKey::Note));
        for key in keys {
            self.enqueue_upload(key);
        }
        rebuilt_upd
    }
}

impl Drop for PersistentDevice {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct CrashNetemCluster {
    bucket: S3Bucket,
    devices: Vec<PersistentDevice>,
    oracle_notes: BTreeMap<u64, LoroDoc>,
    oracle_workspace: Workspace,
    ws_file_destroyed: bool,
    next_id: u64,
    next_device_id: u64,
}

fn canonical_ws(state: &State) -> (Vec<(u64, Vec<u64>)>, BTreeSet<(u64, u64)>) {
    let mut windows: Vec<(u64, Vec<u64>)> = state
        .windows
        .iter()
        .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
        .collect();
    windows.sort_by_key(|(id, _)| *id);
    let archived: BTreeSet<(u64, u64)> = state
        .archived
        .iter()
        .map(|a| (a.id, a.archived_at))
        .collect();
    (windows, archived)
}

impl CrashNetemCluster {
    fn new(seed: u64) -> Self {
        let bucket = S3Bucket::start();
        let mut seed_ws = Workspace::load(None).unwrap();
        seed_ws.doc().set_peer_id(999).unwrap();
        let init_state = State {
            windows: vec![WindowState {
                id: 50,
                tabs: NOTE_IDS
                    .iter()
                    .map(|&id| TabState {
                        id,
                        ..Default::default()
                    })
                    .collect(),
                active_tab: NOTE_IDS[0],
                open: true,
                bounds: None,
                last_activated: 1,
            }],
            ..Default::default()
        };
        seed_ws.update(&init_state).unwrap();
        let ws_snap = seed_ws.snapshot().unwrap();

        let devices = (0..3)
            .map(|i| {
                let mut dev = PersistentDevice::new(
                    (i + 1) as u64,
                    &bucket,
                    seed.wrapping_add((i as u64).wrapping_mul(1337)),
                    3,
                );
                dev.workspace = Workspace::load(Some(&ws_snap)).unwrap();
                dev.workspace.doc().set_peer_id(dev.id * 1000).unwrap();
                dev.ws_state = dev.workspace.project(State::default());
                dev.ws_state.normalize();
                dev.save_workspace();
                // Mirror `Model::start_sync`: enqueue initial workspace so the bucket holds it.
                dev.enqueue_upload(DocKey::Workspace);
                dev
            })
            .collect();
        let mut oracle_notes = BTreeMap::new();
        for id in NOTE_IDS {
            oracle_notes.insert(id, LoroDoc::new());
        }
        Self {
            bucket,
            devices,
            oracle_notes,
            oracle_workspace: seed_ws,
            ws_file_destroyed: false,
            next_id: 100,
            next_device_id: 10,
        }
    }

    fn heal_and_verify(&mut self) {
        self.bucket.clear_faults();
        for d in &self.devices {
            d.link.heal();
        }
        for _ in 0..80 {
            let mut all_done = true;
            for d in &mut self.devices {
                let st = d.step();
                if st != Status::Reached || d.worker.pending_len() > 0 {
                    all_done = false;
                }
            }
            if all_done {
                let notes_ok = NOTE_IDS.iter().all(|id| {
                    let expected = self.oracle_notes[id].get_text("text").to_string();
                    self.devices
                        .iter()
                        .all(|d| d.loro_doc(DocKey::Note(*id)).get_text("text").to_string() == expected)
                });
                let ws0 = canonical_ws(&self.devices[0].ws_state);
                let ws_ok = self
                    .devices
                    .iter()
                    .all(|d| canonical_ws(&d.ws_state) == ws0)
                    && (self.ws_file_destroyed
                        || ws0 == canonical_ws(&self.oracle_workspace.project(State::default())));
                if notes_ok && ws_ok {
                    break;
                }
            }
        }
        for id in NOTE_IDS {
            let expected = self.oracle_notes[&id].get_text("text").to_string();
            for d in &self.devices {
                let actual = d.loro_doc(DocKey::Note(id)).get_text("text").to_string();
                assert_eq!(actual, expected, "crash/restart divergence on note {id}, device {}", d.id);
            }
        }
        let expected_ws = if self.ws_file_destroyed {
            canonical_ws(&self.devices[0].ws_state)
        } else {
            canonical_ws(&self.oracle_workspace.project(State::default()))
        };
        for d in &self.devices {
            let mut seen_w = BTreeSet::new();
            let mut seen_t = BTreeSet::new();
            for w in &d.ws_state.windows {
                assert!(
                    seen_w.insert(w.id),
                    "duplicate window {} on device {}",
                    w.id,
                    d.id
                );
                for t in &w.tabs {
                    assert!(
                        seen_t.insert(t.id),
                        "duplicate live tab {} on device {}",
                        t.id,
                        d.id
                    );
                }
            }
            for a in &d.ws_state.archived {
                assert!(
                    !seen_t.contains(&a.id),
                    "tab {} is both live and archived on device {}",
                    a.id,
                    d.id
                );
            }
            assert_eq!(
                canonical_ws(&d.ws_state),
                expected_ws,
                "crash/restart divergence on workspace, device {}",
                d.id
            );
            // Verify Store docs/ vs archive/ placement invariant on every device.
            for w in &d.ws_state.windows {
                for t in &w.tabs {
                    assert!(
                        !d.dir.join("archive").join(format!("{}.qe", t.id)).exists(),
                        "live tab {} still in archive/ on device {}",
                        t.id,
                        d.id
                    );
                }
            }
            for a in &d.ws_state.archived {
                assert!(
                    !d.dir.join("docs").join(format!("{}.qe", a.id)).exists(),
                    "archived tab {} still in docs/ on device {}",
                    a.id,
                    d.id
                );
            }
        }
    }
}

/// Full Hegel + `tokio-netem` state machine combining encrypted on-disk `Store`,
/// crash/restart (with stale `sync.qe` or corrupted `workspace.qe`), extreme 3-byte TCP
/// fragmentation, wire corruption, and `DropAfterCommit` across `head`, `log/`, and `snap/`.
#[hegel::test(test_cases = 20)]
fn hegel_netem_crash_restart_and_extreme_fragmentation_state_machine(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let cluster = Arc::new(Mutex::new(CrashNetemCluster::new(seed)));

    struct Machine(Arc<Mutex<CrashNetemCluster>>);

    #[hegel::state_machine]
    impl Machine {
        #[rule(weight = 4)]
        fn edit_note(&mut self, tc: TestCase) {
            let mut c = self.0.lock().unwrap();
            let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
            let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(NOTE_IDS.len() - 1))];
            if c.devices[di].ws_state.archived.iter().any(|t| t.id == note_id) {
                return;
            }
            let s = tc.draw(gs::text().alphabet("abc01🚀\n").min_size(1).max_size(6));
            let upd = {
                let d = &mut c.devices[di];
                let doc = d.loro_doc(DocKey::Note(note_id));
                let text = doc.get_text("text");
                let len = text.to_string().chars().count();
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                text.insert(pos, &s).unwrap();
                doc.commit();
                d.store
                    .write_doc(note_id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                let upd = doc.export(ExportMode::all_updates()).unwrap();
                d.enqueue_upload(DocKey::Note(note_id));
                upd
            };
            c.oracle_notes.get(&note_id).unwrap().import(&upd).unwrap();
        }

        #[rule(weight = 3)]
        fn edit_workspace(&mut self, tc: TestCase) {
            let mut c = self.0.lock().unwrap();
            let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
            c.next_id += 2;
            let wid = c.next_id - 1;
            let fresh_tid = c.next_id;
            let op = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
            let upd = {
                let d = &mut c.devices[di];
                match op {
                    0 => {
                        d.ws_state.windows.push(WindowState {
                            id: wid,
                            tabs: vec![TabState {
                                id: fresh_tid,
                                ..Default::default()
                            }],
                            active_tab: fresh_tid,
                            open: true,
                            bounds: None,
                            last_activated: 0,
                        });
                    }
                    1 if !d.ws_state.windows.is_empty() => {
                        let wi = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(d.ws_state.windows.len() - 1),
                        );
                        d.ws_state.windows[wi].tabs.push(TabState {
                            id: fresh_tid,
                            ..Default::default()
                        });
                    }
                    2 if !d.ws_state.windows.is_empty() => {
                        let wi = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(d.ws_state.windows.len() - 1),
                        );
                        if d.ws_state.windows[wi].tabs.len() >= 2 {
                            let ti = tc.draw(
                                gs::integers::<usize>()
                                    .min_value(0)
                                    .max_value(d.ws_state.windows[wi].tabs.len() - 1),
                            );
                            let tab = d.ws_state.windows[wi].tabs.remove(ti);
                            d.store.archive_doc(tab.id).unwrap();
                            d.ws_state.archived.push(crate::state::ArchivedTab {
                                id: tab.id,
                                archived_at: 1000 + tab.id,
                            });
                        }
                    }
                    _ if !d.ws_state.archived.is_empty() && !d.ws_state.windows.is_empty() => {
                        let ai = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(d.ws_state.archived.len() - 1),
                        );
                        let wi = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(d.ws_state.windows.len() - 1),
                        );
                        let arch = d.ws_state.archived.remove(ai);
                        d.store.unarchive_doc(arch.id).unwrap();
                        d.ws_state.windows[wi].tabs.push(TabState {
                            id: arch.id,
                            ..Default::default()
                        });
                    }
                    _ => {}
                }
                d.save_workspace();
                let upd = d.workspace.doc().export(ExportMode::all_updates()).unwrap();
                d.enqueue_upload(DocKey::Workspace);
                upd
            };
            c.oracle_workspace.import(&[upd]).unwrap();
        }

        #[rule(weight = 6)]
        fn step_device(&mut self, tc: TestCase) {
            let mut c = self.0.lock().unwrap();
            let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
            let _ = c.devices[di].step();
        }

        #[rule(weight = 2)]
        fn crash_and_restart(&mut self, tc: TestCase) {
            let mut c = self.0.lock().unwrap();
            let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
            let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
            let mut next_dev = c.next_device_id;
            let rebuilt_upd = c.devices[di].crash_and_restart(mode, &mut next_dev);
            c.next_device_id = next_dev;
            if let Some(upd) = rebuilt_upd {
                c.ws_file_destroyed = true;
                c.oracle_workspace.import(&[upd]).unwrap();
            }
        }

        #[rule(weight = 3)]
        fn inject_extreme_netem_or_s3_fault(&mut self, tc: TestCase) {
            let c = self.0.lock().unwrap();
            let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
            let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(7));
            match kind {
                0 => {
                    // Extreme 3-byte TCP slicing!
                    c.devices[di].link.slice_bytes.set(3);
                    c.devices[di].link.delay.set(Duration::from_millis(1));
                }
                1 => {
                    c.devices[di].link.slice_bytes.set(0);
                    c.devices[di].link.delay.set(Duration::ZERO);
                }
                2 => {
                    let p = tc.draw(gs::booleans());
                    c.devices[di].link.set_partitioned(p);
                }
                3 => {
                    let _ = c.devices[di]
                        .link
                        .terminate_prob
                        .set(if tc.draw(gs::booleans()) { 0.35 } else { 0.0 });
                }
                4 => {
                    let _ = c.devices[di]
                        .link
                        .corrupt_prob
                        .set(if tc.draw(gs::booleans()) { 0.15 } else { 0.0 });
                }
                5 => {
                    let target = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
                        0 => format!("{TEST_PREFIX}head"),
                        1 => format!("{TEST_PREFIX}log/"),
                        _ => format!("{TEST_PREFIX}snap/"),
                    };
                    c.bucket.inject_fault(ServerFault::DropAfterCommit {
                        key_prefix: target,
                    });
                }
                6 => {
                    let status = match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
                        0 => 408,
                        1 => 429,
                        2 => 502,
                        _ => 503,
                    };
                    c.bucket.inject_fault(ServerFault::HttpStatus {
                        method: None,
                        key_prefix: TEST_PREFIX.into(),
                        status,
                    });
                }
                _ => {
                    c.bucket.inject_fault(ServerFault::HttpStatus {
                        method: Some("PUT"),
                        key_prefix: format!("{TEST_PREFIX}head"),
                        status: 409,
                    });
                }
            }
        }

        #[invariant(always_run)]
        fn bucket_always_encrypted(&self, _: TestCase) {
            let c = self.0.lock().unwrap();
            let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
            for (k, obj) in c.bucket.objects() {
                assert!(obj.body.starts_with(b"QE1\0"), "{k} not encrypted");
                let rel = k.strip_prefix(TEST_PREFIX).unwrap_or(k.as_str());
                open_with(&cipher, &obj.body, rel.as_bytes()).expect("decrypt bucket obj");
            }
        }
    }

    hegel::stateful::machine(Machine(cluster.clone()))
        .steps(22)
        .run(tc);
    cluster.lock().unwrap().heal_and_verify();
}

/// Computes the exact set of bucket object keys expected for `prefix` given its `head`
/// (zero leaked snapshots or covered logs) and verifies every object decrypts ONLY with `key`.
fn verify_prefix_objects(
    bucket: &S3Bucket,
    prefix: &str,
    key: [u8; 32],
    wrong_key: Option<[u8; 32]>,
) -> BTreeSet<String> {
    let cipher = XChaCha20Poly1305::new(&key.into());
    let wrong_cipher = wrong_key.map(|k| XChaCha20Poly1305::new(&k.into()));
    let objects = bucket.objects();
    let head_key = format!("{prefix}head");
    let mut expected = BTreeSet::new();

    if let Some(head_obj) = objects.get(&head_key) {
        let head_bytes = open_with(&cipher, &head_obj.body, b"head")
            .unwrap_or_else(|e| panic!("decrypt {head_key} failed: {e:#}"));
        if let Some(wc) = &wrong_cipher {
            assert!(
                open_with(wc, &head_obj.body, b"head").is_err(),
                "{head_key} must not decrypt with another group's key"
            );
        }
        let head: Head = serde_json::from_slice(&head_bytes).expect("parse head");
        expected.insert(head_key);

        let covered = if let Some(snap) = &head.snapshot {
            let full = format!("{prefix}{}", snap.key);
            let obj = objects
                .get(&full)
                .unwrap_or_else(|| panic!("missing active snapshot {full}"));
            open_with(&cipher, &obj.body, snap.key.as_bytes())
                .unwrap_or_else(|e| panic!("decrypt {full} failed: {e:#}"));
            if let Some(wc) = &wrong_cipher {
                assert!(
                    open_with(wc, &obj.body, snap.key.as_bytes()).is_err(),
                    "{full} must not decrypt with another group's key"
                );
            }
            expected.insert(full);
            snap.covers.clone()
        } else {
            Seen::new()
        };

        for (&dev, &max_seq) in &head.logs {
            let from = covered.get(&dev).copied().unwrap_or(0) + 1;
            for seq in from..=max_seq {
                let rel = log_key(dev, seq);
                let full = format!("{prefix}{rel}");
                let obj = objects
                    .get(&full)
                    .unwrap_or_else(|| panic!("missing uncovered log {full}"));
                open_with(&cipher, &obj.body, rel.as_bytes())
                    .unwrap_or_else(|e| panic!("decrypt {full} failed: {e:#}"));
                if let Some(wc) = &wrong_cipher {
                    assert!(
                        open_with(wc, &obj.body, rel.as_bytes()).is_err(),
                        "{full} must not decrypt with another group's key"
                    );
                }
                expected.insert(full);
            }
        }
    }

    expected
}

/// Two independent sync groups sharing a single S3 bucket with distinct prefixes
/// (including empty prefix vs nested prefix) and distinct 256-bit keys under `tokio-netem`
/// faults must converge independently with zero cross-contamination and zero leaked objects.
#[hegel::test(test_cases = 12)]
fn hegel_netem_multi_prefix_isolation_same_bucket(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let prefix_a = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => "alpha/",
        1 => "work/",
        _ => "",
    };
    let prefix_b = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => "beta/",
        1 => "personal/",
        _ => "nested/deep/",
    };
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];

    let bucket = S3Bucket::start();
    let mut group_a = vec![
        Device::new_with_config(1, &bucket, prefix_a, key_a, seed.wrapping_add(1), 3),
        Device::new_with_config(2, &bucket, prefix_a, key_a, seed.wrapping_add(2), 3),
    ];
    let mut group_b = vec![
        Device::new_with_config(1, &bucket, prefix_b, key_b, seed.wrapping_add(101), 3),
        Device::new_with_config(2, &bucket, prefix_b, key_b, seed.wrapping_add(102), 3),
    ];
    let mut oracle_a: BTreeMap<u64, LoroDoc> =
        NOTE_IDS.into_iter().map(|id| (id, LoroDoc::new())).collect();
    let mut oracle_b: BTreeMap<u64, LoroDoc> =
        NOTE_IDS.into_iter().map(|id| (id, LoroDoc::new())).collect();

    let steps = tc.draw(gs::integers::<usize>().min_value(12).max_value(24));
    for _ in 0..steps {
        let action = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
        match action {
            0 | 1 => {
                let is_a = action == 0;
                let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
                let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(2))];
                let s = if is_a {
                    tc.draw(gs::text().alphabet("ABC12").min_size(1).max_size(5))
                } else {
                    tc.draw(gs::text().alphabet("xyz89").min_size(1).max_size(5))
                };
                let (devs, oracle) = if is_a {
                    (&mut group_a, &mut oracle_a)
                } else {
                    (&mut group_b, &mut oracle_b)
                };
                let doc = devs[di].notes.get(&note_id).unwrap();
                let text = doc.get_text("text");
                let len = text.to_string().chars().count();
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                text.insert(pos, &s).unwrap();
                doc.commit();
                let upd = doc.export(ExportMode::all_updates()).unwrap();
                oracle.get(&note_id).unwrap().import(&upd).unwrap();
                devs[di].enqueue_upload(DocKey::Note(note_id));
            }
            2 | 3 => {
                let is_a = action == 2;
                let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
                let devs = if is_a { &mut group_a } else { &mut group_b };
                let _ = devs[di].step();
            }
            4 => {
                let dev = if tc.draw(gs::booleans()) {
                    &group_a[tc.draw(gs::integers::<usize>().min_value(0).max_value(1))]
                } else {
                    &group_b[tc.draw(gs::integers::<usize>().min_value(0).max_value(1))]
                };
                dev.link.slice_bytes.set(if tc.draw(gs::booleans()) { 16 } else { 0 });
                dev.link
                    .delay
                    .set(Duration::from_millis(tc.draw(gs::integers::<u64>().min_value(0).max_value(3))));
                dev.link.set_partitioned(tc.draw(gs::booleans()));
            }
            _ => {
                let target_prefix = if tc.draw(gs::booleans()) {
                    prefix_a
                } else {
                    prefix_b
                };
                if tc.draw(gs::booleans()) {
                    bucket.inject_fault(ServerFault::DropAfterCommit {
                        key_prefix: format!("{target_prefix}head"),
                    });
                } else {
                    bucket.inject_fault(ServerFault::HttpStatus {
                        method: None,
                        key_prefix: target_prefix.into(),
                        status: 503,
                    });
                }
            }
        }
    }

    // Heal everything and drive both groups to quiescence.
    bucket.clear_faults();
    for d in group_a.iter().chain(group_b.iter()) {
        d.link.heal();
    }
    for _ in 0..80 {
        let mut idle = true;
        for d in group_a.iter_mut().chain(group_b.iter_mut()) {
            let st = d.step();
            if st != Status::Reached || d.worker.pending_len() > 0 {
                idle = false;
            }
        }
        let a_ok = NOTE_IDS.iter().all(|id| {
            let exp = oracle_a[id].get_text("text").to_string();
            group_a.iter().all(|d| d.note_text(*id) == exp)
        });
        let b_ok = NOTE_IDS.iter().all(|id| {
            let exp = oracle_b[id].get_text("text").to_string();
            group_b.iter().all(|d| d.note_text(*id) == exp)
        });
        if idle && a_ok && b_ok {
            break;
        }
    }

    // Assert exact independent convergence.
    for id in NOTE_IDS {
        let exp_a = oracle_a[&id].get_text("text").to_string();
        let exp_b = oracle_b[&id].get_text("text").to_string();
        for d in &group_a {
            assert_eq!(d.note_text(id), exp_a, "group A note {id} diverged on dev {}", d.id);
        }
        for d in &group_b {
            assert_eq!(d.note_text(id), exp_b, "group B note {id} diverged on dev {}", d.id);
        }
    }

    // Assert cryptographic isolation and zero leaked objects across BOTH prefixes.
    let expected_a = verify_prefix_objects(&bucket, prefix_a, key_a, Some(key_b));
    let expected_b = verify_prefix_objects(&bucket, prefix_b, key_b, Some(key_a));
    assert!(
        expected_a.is_disjoint(&expected_b),
        "prefixes collided: A={expected_a:?}, B={expected_b:?}"
    );
    let mut expected_all = expected_a;
    expected_all.extend(expected_b);
    let actual_all: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_all, expected_all,
        "leaked or unexpected objects in shared multi-prefix bucket"
    );
}

/// A brand-new cold device joining AFTER multiple rounds of snapshot compaction have
/// deleted early logs (while existing devices keep editing and compacting under `tokio-netem`
/// faults) must catch up to the exact full history of every note and workspace.
#[hegel::test(test_cases = 12)]
fn hegel_netem_late_joiner_after_multiple_compactions(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket = S3Bucket::start();
    let mut devices = vec![
        Device::new(1, &bucket, seed.wrapping_add(1), 2),
        Device::new(2, &bucket, seed.wrapping_add(2), 2),
    ];
    let oracle_notes: BTreeMap<u64, LoroDoc> =
        NOTE_IDS.into_iter().map(|id| (id, LoroDoc::new())).collect();
    let mut oracle_ws = Workspace::load(None).unwrap();
    let mut next_wid = 500u64;
    let mut seen_snaps: BTreeSet<String> = BTreeSet::new();

    // Phase 1: drive edits + workspace changes + compaction across 2 devices until at least
    // 2 distinct snapshots have been committed and early logs are deleted.
    for round in 0..10 {
        let di = round % 2;
        let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(2))];
        let s = tc.draw(gs::text().alphabet("abcdef0123🚀").min_size(1).max_size(5));
        {
            let doc = devices[di].notes.get(&note_id).unwrap();
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
            text.insert(pos, &s).unwrap();
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            oracle_notes.get(&note_id).unwrap().import(&upd).unwrap();
            devices[di].enqueue_upload(DocKey::Note(note_id));
        }
        if round % 3 == 0 {
            next_wid += 1;
            let wid = next_wid;
            let tid = next_wid + 1000;
            let dev = &mut devices[di];
            dev.ws_state.windows.push(WindowState {
                id: wid,
                tabs: vec![TabState {
                    id: tid,
                    ..Default::default()
                }],
                active_tab: tid,
                open: true,
                bounds: None,
                last_activated: 0,
            });
            dev.workspace.update(&dev.ws_state).unwrap();
            let upd = dev
                .workspace
                .doc()
                .export(ExportMode::all_updates())
                .unwrap();
            oracle_ws.import(&[upd]).unwrap();
            dev.enqueue_upload(DocKey::Workspace);
        }

        // Inject occasional faults during Phase 1 as well.
        if tc.draw(gs::booleans()) {
            devices[di].link.slice_bytes.set(24);
            bucket.inject_fault(ServerFault::DropAfterCommit {
                key_prefix: format!("{TEST_PREFIX}head"),
            });
        } else {
            devices[di].link.heal();
        }
        for _ in 0..4 {
            for d in &mut devices {
                let _ = d.step();
            }
            for k in bucket.objects().keys() {
                if k.starts_with(&format!("{TEST_PREFIX}snap/")) {
                    seen_snaps.insert(k.clone());
                }
            }
        }
    }

    // Flush Phase 1 deletes so early logs are genuinely gone before the late joiner arrives.
    bucket.clear_faults();
    for d in &devices {
        d.link.heal();
    }
    for _ in 0..20 {
        for d in &mut devices {
            let _ = d.step();
        }
        for k in bucket.objects().keys() {
            if k.starts_with(&format!("{TEST_PREFIX}snap/")) {
                seen_snaps.insert(k.clone());
            }
        }
    }
    assert!(
        seen_snaps.len() >= 2,
        "expected at least 2 distinct snapshots before late joiner arrived, saw {seen_snaps:?}"
    );
    assert!(
        !bucket.objects().contains_key(&format!("{TEST_PREFIX}log/1/1")),
        "early log/1/1 should have been compacted and deleted before late joiner arrived"
    );

    // Phase 2: Device 3 joins cold while Devices 1 & 2 continue editing and compacting under netem!
    let late = Device::new(3, &bucket, seed.wrapping_add(3), 2);
    late.link.slice_bytes.set(16);
    late.link.delay.set(Duration::from_millis(1));
    devices.push(late);

    let extra_steps = tc.draw(gs::integers::<usize>().min_value(8).max_value(16));
    for _ in 0..extra_steps {
        match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
            0 => {
                let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
                let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(2))];
                let s = tc.draw(gs::text().alphabet("XYZ789✨").min_size(1).max_size(4));
                let doc = devices[di].notes.get(&note_id).unwrap();
                let text = doc.get_text("text");
                let len = text.to_string().chars().count();
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                text.insert(pos, &s).unwrap();
                doc.commit();
                let upd = doc.export(ExportMode::all_updates()).unwrap();
                oracle_notes.get(&note_id).unwrap().import(&upd).unwrap();
                devices[di].enqueue_upload(DocKey::Note(note_id));
            }
            1 => {
                let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
                let _ = devices[di].step();
            }
            2 => {
                bucket.inject_fault(ServerFault::HttpStatus {
                    method: None,
                    key_prefix: TEST_PREFIX.into(),
                    status: 503,
                });
            }
            _ => {
                let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
                devices[di].link.set_partitioned(tc.draw(gs::booleans()));
            }
        }
    }

    // Heal and verify all 3 devices (including late joiner) converge identically to oracle.
    bucket.clear_faults();
    for d in &devices {
        d.link.heal();
    }
    for _ in 0..80 {
        let mut idle = true;
        for d in &mut devices {
            let st = d.step();
            if st != Status::Reached || d.worker.pending_len() > 0 {
                idle = false;
            }
        }
        let notes_ok = NOTE_IDS.iter().all(|id| {
            let exp = oracle_notes[id].get_text("text").to_string();
            devices.iter().all(|d| d.note_text(*id) == exp)
        });
        if idle && notes_ok {
            break;
        }
    }

    for id in NOTE_IDS {
        let exp = oracle_notes[&id].get_text("text").to_string();
        for d in &devices {
            assert_eq!(
                d.note_text(id),
                exp,
                "late joiner convergence failure on note {id}, device {}",
                d.id
            );
        }
    }
    let mut expected_ws: Vec<(u64, Vec<u64>)> = oracle_ws
        .project(State::default())
        .windows
        .into_iter()
        .map(|w| (w.id, w.tabs.into_iter().map(|t| t.id).collect()))
        .collect();
    expected_ws.sort_by_key(|(id, _)| *id);
    for d in &devices {
        assert_eq!(
            d.canonical_workspace(),
            expected_ws,
            "late joiner workspace divergence on device {}",
            d.id
        );
    }

    let expected_keys = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_keys: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_keys, expected_keys,
        "leaked objects remain after late joiner compaction"
    );
}

/// Syncing against an existing encrypted bucket with the wrong 256-bit sync key must return
/// permanent `Status::Failed` (not `Reached` or `Unreachable`), must not corrupt local notes,
/// must not pollute the bucket even if local uploads are queued, and must recover cleanly
/// once reconfigured with the real key.
#[hegel::test(test_cases = 10)]
fn hegel_netem_wrong_key_rejected_cleanly(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("alpha123🚀").min_size(1).max_size(12));
    let text_b = tc.draw(gs::text().alphabet("beta456✨").min_size(1).max_size(12));

    let key_a = [0xAAu8; 32];
    let mut key_b = [0xBBu8; 32];
    key_b[0] = tc.draw(gs::integers::<u8>().min_value(0).max_value(255));
    if key_b == key_a {
        key_b[1] ^= 0xFF;
    }

    let bucket = S3Bucket::start();
    let mut dev1 = Device::new_with_config(1, &bucket, TEST_PREFIX, key_a, seed.wrapping_add(1), 5);
    dev1.link.slice_bytes.set(20);
    dev1.notes.get(&1).unwrap().get_text("text").insert(0, &text_a).unwrap();
    dev1.notes.get(&1).unwrap().commit();
    dev1.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev1.step(), Status::Reached);

    let bucket_before: BTreeMap<String, Vec<u8>> = bucket
        .objects()
        .into_iter()
        .map(|(k, v)| (k, v.body))
        .collect();

    // Device 2 has local edits of its own AND the wrong sync key.
    let mut dev2 = Device::new_with_config(2, &bucket, TEST_PREFIX, key_b, seed.wrapping_add(2), 5);
    dev2.link.slice_bytes.set(20);
    dev2.notes.get(&2).unwrap().get_text("text").insert(0, &text_b).unwrap();
    dev2.notes.get(&2).unwrap().commit();
    if tc.draw(gs::booleans()) {
        // Test BOTH poll-only AND upload+poll with the wrong key!
        dev2.enqueue_upload(DocKey::Note(2));
    }

    let st = dev2.step();
    assert!(
        matches!(st, Status::Failed(_)),
        "wrong sync key must fail permanently with Status::Failed, got {st:?}"
    );
    assert_eq!(dev2.note_text(1), "", "wrong key must not alter note 1");
    assert_eq!(dev2.note_text(2), text_b, "wrong key must preserve local note 2");
    assert!(dev2.seen.is_empty(), "wrong key must not advance seen");

    // Bucket must be completely untouched — even when dev2 had a queued upload!
    let bucket_after: BTreeMap<String, Vec<u8>> = bucket
        .objects()
        .into_iter()
        .map(|(k, v)| (k, v.body))
        .collect();
    assert_eq!(
        bucket_after, bucket_before,
        "device with wrong key must not write or overwrite any bucket object"
    );

    // Reconfigure Device 2 with the right key and restart: both devices must converge.
    dev2.key = key_a;
    dev2.restart();
    for _ in 0..20 {
        let s1 = dev1.step();
        let s2 = dev2.step();
        if s1 == Status::Reached
            && s2 == Status::Reached
            && dev1.note_text(2) == text_b
            && dev2.note_text(1) == text_a
        {
            break;
        }
    }
    assert_eq!(dev1.note_text(1), text_a);
    assert_eq!(dev1.note_text(2), text_b);
    assert_eq!(dev2.note_text(1), text_a);
    assert_eq!(dev2.note_text(2), text_b);
}

/// Stresses multi-kilobyte Unicode/Markdown notes and 30–100+ KB compacted snapshots
/// across 3 devices over `tokio-netem` with TCP slicing, latency, mid-stream connection
/// resets, wire corruption, `DropAfterCommit`, and HTTP `429`/`503` faults.
#[hegel::test(test_cases = 8)]
fn hegel_netem_large_multi_chunk_notes_and_snapshots(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket = S3Bucket::start();
    let mut devices = vec![
        Device::new(1, &bucket, seed.wrapping_add(1), 3),
        Device::new(2, &bucket, seed.wrapping_add(2), 3),
        Device::new(3, &bucket, seed.wrapping_add(3), 3),
    ];
    let oracle_notes: BTreeMap<u64, LoroDoc> =
        NOTE_IDS.into_iter().map(|id| (id, LoroDoc::new())).collect();

    // Generate large multi-paragraph Markdown + Unicode chunks (several KB per edit)
    // so both individual `log/` objects and compacted `snap/` bundles span many TCP segments.
    let rounds = tc.draw(gs::integers::<usize>().min_value(8).max_value(14));
    for round in 0..rounds {
        let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
        let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(2))];
        let line = tc.draw(
            gs::text()
                .alphabet("QuickEdit Markdown #*` 0123456789日本語🚀✨\n")
                .min_size(16)
                .max_size(48),
        );
        let repeat = tc.draw(gs::integers::<usize>().min_value(90).max_value(180));
        let mut big_chunk = String::with_capacity(line.len() * repeat + 32);
        big_chunk.push_str(&format!("\n## Section {round}-{di}\n"));
        for _ in 0..repeat {
            big_chunk.push_str(&line);
        }

        {
            let doc = devices[di].notes.get(&note_id).unwrap();
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let pos = if len == 0 {
                0
            } else {
                tc.draw(gs::integers::<usize>().min_value(0).max_value(len))
            };
            text.insert(pos, &big_chunk).unwrap();
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            oracle_notes.get(&note_id).unwrap().import(&upd).unwrap();
            devices[di].enqueue_upload(DocKey::Note(note_id));
        }

        // Apply harsh `tokio-netem` impairments and S3 faults while large transfers are in flight.
        let link = &devices[di].link;
        link.slice_bytes.set(if tc.draw(gs::booleans()) { 128 } else { 512 });
        link.delay.set(Duration::from_millis(tc.draw(gs::integers::<u64>().min_value(0).max_value(2))));
        let _ = link.terminate_prob.set(if tc.draw(gs::booleans()) { 0.12 } else { 0.0 });
        let _ = link.corrupt_prob.set(if tc.draw(gs::booleans()) { 0.05 } else { 0.0 });

        match tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) {
            0 => bucket.inject_fault(ServerFault::DropAfterCommit {
                key_prefix: format!("{TEST_PREFIX}head"),
            }),
            1 => bucket.inject_fault(ServerFault::DropAfterCommit {
                key_prefix: format!("{TEST_PREFIX}snap/"),
            }),
            2 => bucket.inject_fault(ServerFault::HttpStatus {
                method: None,
                key_prefix: TEST_PREFIX.into(),
                status: 429,
            }),
            3 => bucket.inject_fault(ServerFault::HttpStatus {
                method: None,
                key_prefix: TEST_PREFIX.into(),
                status: 503,
            }),
            _ => {}
        }

        for d in &mut devices {
            let _ = d.step();
        }
    }

    // Heal all links and drive all 3 devices to full convergence and compaction cleanup.
    bucket.clear_faults();
    for d in &devices {
        d.link.heal();
    }
    for _ in 0..80 {
        let mut idle = true;
        for d in &mut devices {
            let st = d.step();
            if st != Status::Reached || d.worker.pending_len() > 0 {
                idle = false;
            }
        }
        let notes_ok = NOTE_IDS.iter().all(|id| {
            let exp = oracle_notes[id].get_text("text").to_string();
            devices.iter().all(|d| d.note_text(*id) == exp)
        });
        if idle && notes_ok {
            break;
        }
    }

    let mut total_bytes = 0usize;
    for id in NOTE_IDS {
        let exp = oracle_notes[&id].get_text("text").to_string();
        total_bytes += exp.len();
        for d in &devices {
            assert_eq!(
                d.note_text(id),
                exp,
                "large note {id} diverged on device {}",
                d.id
            );
        }
    }
    assert!(
        total_bytes >= 10_000,
        "expected multi-KB total note payload, got only {total_bytes} bytes"
    );

    // Verify all bucket objects remain encrypted, decryptable, and leak-free.
    let expected_keys = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_keys: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_keys, expected_keys,
        "leaked objects remain after large multi-chunk sync & compaction"
    );
}

/// Tests HTTP `304 Not Modified` cached-head resumption after a mid-poll failure over `tokio-netem`:
/// 1. Device A uploads `N` batches (`log/A/1..=N`).
/// 2. Device B polls: `GET head` succeeds (caching `head` + ETag), then an injected fault
///    (`503`, `429`, or `TruncateGetBody`) interrupts downloading `log/A/k` mid-poll.
/// 3. On the next poll, `GET head` with `If-None-Match` receives `304 Not Modified` from S3.
/// 4. Device B MUST still download the remaining `log/A/k..=N` from its cached `head` and
///    converge to exact oracle equality.
#[hegel::test(test_cases = 15)]
fn hegel_netem_304_not_modified_resumes_interrupted_poll(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed, 50);
    let mut dev_b = Device::new(2, &bucket, seed.wrapping_add(1), 50);

    let oracle = LoroDoc::new();
    let batch_count = tc.draw(gs::integers::<usize>().min_value(2).max_value(5));
    for i in 0..batch_count {
        let chunk = tc.draw(
            gs::text()
                .alphabet("abcé日本語🚀\n ")
                .min_size(1)
                .max_size(24),
        );
        let doc = dev_a.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let len = text.len_unicode();
        text.insert(len, &format!("[{i}:{chunk}]")).unwrap();
        doc.commit();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        oracle.import(&upd).unwrap();
        dev_a.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev_a.step(), Status::Reached);
    }

    // Interrupt Device B mid-poll while downloading one of Device A's log batches (after `GET head`
    // has already succeeded and cached the ETag!).
    let fail_k = tc.draw(gs::integers::<usize>().min_value(1).max_value(batch_count)) as u64;
    let target_key = format!("{TEST_PREFIX}{}", log_key(1, fail_k));
    match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("GET"),
            key_prefix: target_key,
            status: 503,
        }),
        1 => bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("GET"),
            key_prefix: target_key,
            status: 429,
        }),
        _ => bucket.inject_fault(ServerFault::TruncateGetBody {
            key_prefix: target_key,
        }),
    }

    dev_b.link.slice_bytes.set(64);
    let first = dev_b.step();
    assert_eq!(
        first,
        Status::Unreachable,
        "interrupted mid-poll fetch must report Unreachable"
    );
    assert!(
        dev_b.note_text(1).is_empty(),
        "interrupted poll must not emit partial batches"
    );

    // Next poll hits the unchanged `head` -> S3 MUST serve `304 Not Modified`, and Worker MUST
    // still fetch `log/1/1..=N` using the cached `head` and converge!
    let nm_before = bucket.not_modified_count();
    let second = dev_b.step();
    assert_eq!(second, Status::Reached);
    assert!(
        bucket.not_modified_count() > nm_before,
        "expected S3 to serve HTTP 304 Not Modified on cached head retry"
    );
    assert_eq!(
        dev_b.note_text(1),
        oracle.get_text("text").to_string(),
        "Device B failed to resume interrupted poll after 304 Not Modified"
    );
}

/// Tests validly-encrypted (passes XChaCha20-Poly1305 AEAD!) but structurally corrupt bucket
/// objects over real `tokio-netem` TCP links:
/// - mode 0: corrupt JSON in `head`
/// - mode 1: truncated `Batch` framing in `log/<d>/1`
/// - mode 2: unknown document tag (`99`) in `Batch` in `log/<d>/1`
/// - mode 3: truncated `Batch` framing in `snap/<id>`
/// - mode 4: corrupt Loro bytes inside a valid `Batch` in `log/<d>/1` (model-layer rejection)
/// Verifies no panics, `Status::Failed` (not `Reached`/`Unreachable`) for framing/JSON errors,
/// untouched local state, and untouched on-disk notes on corrupt Loro payloads.
#[hegel::test(test_cases = 20)]
fn hegel_netem_corrupt_bucket_payloads_fail_cleanly(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    let seal_obj = |rel_key: &str, plaintext: &[u8]| {
        let sealed = crate::store::seal_with(&cipher, plaintext, rel_key.as_bytes()).unwrap();
        bucket.put_raw(format!("{TEST_PREFIX}{rel_key}"), sealed);
    };

    let mut dev = Device::new(2, &bucket, seed, 50);
    // Give Device 2 an existing local note so we can prove corrupt remote payloads never clobber it.
    let local_text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));
    {
        let doc = dev.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &local_text).unwrap();
        doc.commit();
    }

    match mode {
        0 => {
            // Validly encrypted `head` containing garbage JSON.
            seal_obj("head", b"{not valid json!!!");
            let st = dev.step();
            assert!(
                matches!(st, Status::Failed(_)),
                "corrupt head JSON must yield Status::Failed, got {st:?}"
            );
            assert!(dev.seen.is_empty());
            assert_eq!(dev.note_text(1), local_text);
        }
        1 => {
            // Valid `head` pointing to `log/1/1`, which contains truncated Batch bytes.
            let mut logs = Seen::new();
            logs.insert(1, 1);
            let head = Head {
                epoch: 1,
                logs,
                snapshot: None,
            };
            seal_obj("head", &serde_json::to_vec(&head).unwrap());
            // Tag 1 + id (8 bytes) + len=100 (8 bytes) + only 3 payload bytes!
            let mut bad_batch = vec![1u8];
            bad_batch.extend(1u64.to_le_bytes());
            bad_batch.extend(100u64.to_le_bytes());
            bad_batch.extend([1, 2, 3]);
            seal_obj(&log_key(1, 1), &bad_batch);

            let st = dev.step();
            assert!(
                matches!(st, Status::Failed(_)),
                "truncated log Batch must yield Status::Failed, got {st:?}"
            );
            assert!(dev.seen.is_empty());
            assert_eq!(dev.note_text(1), local_text);
        }
        2 => {
            // Valid `head` pointing to `log/1/1`, which contains an unknown DocKey tag (99).
            let mut logs = Seen::new();
            logs.insert(1, 1);
            let head = Head {
                epoch: 1,
                logs,
                snapshot: None,
            };
            seal_obj("head", &serde_json::to_vec(&head).unwrap());
            let mut bad_batch = vec![99u8];
            bad_batch.extend(1u64.to_le_bytes());
            bad_batch.extend(2u64.to_le_bytes());
            bad_batch.extend([0xAA, 0xBB]);
            seal_obj(&log_key(1, 1), &bad_batch);

            let st = dev.step();
            assert!(
                matches!(st, Status::Failed(_)),
                "unknown DocKey tag in Batch must yield Status::Failed, got {st:?}"
            );
            assert!(dev.seen.is_empty());
            assert_eq!(dev.note_text(1), local_text);
        }
        3 => {
            // Valid `head` pointing to a snapshot containing truncated Batch bytes.
            let mut covers = Seen::new();
            covers.insert(1, 1);
            let head = Head {
                epoch: 1,
                logs: covers.clone(),
                snapshot: Some(crate::bucket::Snapshot {
                    key: "snap/000000000000dead".into(),
                    covers,
                }),
            };
            seal_obj("head", &serde_json::to_vec(&head).unwrap());
            seal_obj("snap/000000000000dead", &[0u8, 1, 2, 3]); // truncated header

            let st = dev.step();
            assert!(
                matches!(st, Status::Failed(_)),
                "truncated snapshot Batch must yield Status::Failed, got {st:?}"
            );
            assert!(dev.seen.is_empty());
            assert_eq!(dev.note_text(1), local_text);
        }
        4 => {
            // Validly encrypted `head` with invalid `epoch == 0` must be rejected cleanly.
            let head = Head {
                epoch: 0,
                logs: Seen::new(),
                snapshot: None,
            };
            seal_obj("head", &serde_json::to_vec(&head).unwrap());

            let st = dev.step();
            assert!(
                matches!(st, Status::Failed(_)),
                "epoch == 0 head must yield Status::Failed, got {st:?}"
            );
            assert!(dev.seen.is_empty());
            assert_eq!(dev.note_text(1), local_text);
        }
        _ => {
            // Valid `head` + valid `Batch` framing, but corrupt Loro bytes for Note 1.
            let mut logs = Seen::new();
            logs.insert(1, 1);
            let head = Head {
                epoch: 1,
                logs,
                snapshot: None,
            };
            seal_obj("head", &serde_json::to_vec(&head).unwrap());
            let batch = Batch(vec![(DocKey::Note(1), b"not-valid-loro-bytes".to_vec())]);
            seal_obj(&log_key(1, 1), &batch.encode());

            // Worker decodes the batch framing and emits Event::Remote; verify real
            // `apply_to_stored_note` rejects the corrupt Loro bytes cleanly without touching disk!
            let tmp = std::env::temp_dir().join(format!(
                "quick-edit-corrupt-loro-{}",
                getrandom::u64().unwrap()
            ));
            let store = crate::store::Store::open_for_test(tmp.clone(), [0x77; 32]).unwrap();
            let existing = LoroDoc::new();
            existing.get_text("text").insert(0, &local_text).unwrap();
            existing.commit();
            store
                .write_doc(1, &existing.export(ExportMode::Snapshot).unwrap())
                .unwrap();

            let link = bucket.new_netem_link(seed.wrapping_add(9));
            let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
            let (tx, mut rx) = mpsc::unbounded();
            let mut worker =
                Worker::new_for_test(&code, 2, Seen::new(), 0, 0, tx, 50, Duration::from_secs(2))
                    .unwrap();
            let mut wstatus = None;
            assert_eq!(worker.step_once(&mut wstatus), Status::Reached);

            let mut received_updates = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if let Event::Remote { batches, .. } = ev {
                    for (k, bytes) in batches.into_iter().flat_map(|b| b.0) {
                        if k == DocKey::Note(1) {
                            received_updates.push(bytes);
                        }
                    }
                }
            }
            assert_eq!(received_updates.len(), 1);
            assert!(
                crate::model::apply_to_stored_note(&store, 1, &received_updates).is_err(),
                "corrupt Loro bytes must return Err from apply_to_stored_note"
            );
            // Existing on-disk note must remain completely intact!
            let still_there = LoroDoc::new();
            still_there
                .import(&store.read_doc(1).unwrap().unwrap())
                .unwrap();
            assert_eq!(still_there.get_text("text").to_string(), local_text);
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}

/// End-to-end key rotation over `tokio-netem`:
/// Devices A & B sync notes under `key1` on `(endpoint, bucket, prefix)`.
/// Then the bucket is rotated to `key2` on the EXACT same `(endpoint, bucket, prefix)`.
/// Because `SyncCode::bucket_id()` binds the encryption key, both devices detect the new
/// bucket identity, reset their `SyncState` (`seen`/`uploaded`/`known`), re-upload their
/// local notes under `key2`, and converge completely under `key2` with `tokio-netem` faults!
#[hegel::test(test_cases = 10)]
fn hegel_netem_key_rotation_same_prefix_resyncs_cleanly(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let key1: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let mut key2: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    if key2 == key1 {
        key2[0] ^= 0xFF;
    }

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new_with_config(1, &bucket, TEST_PREFIX, key1, seed, 3);
    let mut dev_b = Device::new_with_config(2, &bucket, TEST_PREFIX, key1, seed.wrapping_add(1), 3);

    let text_a1 = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(25));
    let text_b1 = tc.draw(gs::text().alphabet("xyz日本語\n").min_size(1).max_size(25));
    {
        let doc = dev_a.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &text_a1).unwrap();
        doc.commit();
    }
    dev_a.enqueue_upload(DocKey::Note(1));
    {
        let doc = dev_b.notes.get(&2).unwrap();
        doc.get_text("text").insert(0, &text_b1).unwrap();
        doc.commit();
    }
    dev_b.enqueue_upload(DocKey::Note(2));

    for _ in 0..10 {
        let _ = dev_a.step();
        let _ = dev_b.step();
    }
    assert_eq!(dev_b.note_text(1), text_a1);
    assert_eq!(dev_a.note_text(2), text_b1);

    // Rotate key on the exact same (endpoint, bucket, prefix)!
    let old_code_a = dev_a.link.sync_code(TEST_BUCKET, TEST_PREFIX, key1);
    let new_code_a = dev_a.link.sync_code(TEST_BUCKET, TEST_PREFIX, key2);
    assert_ne!(
        old_code_a.bucket_id().unwrap(),
        new_code_a.bucket_id().unwrap(),
        "key rotation on same endpoint/bucket/prefix must produce a distinct bucket_id"
    );

    // Wipe bucket for the new key & make an offline edit on Device A before switching keys.
    bucket.clear_objects();
    let text_a2 = tc.draw(gs::text().alphabet("12345é").min_size(1).max_size(15));
    {
        let doc = dev_a.notes.get(&3).unwrap();
        doc.get_text("text").insert(0, &text_a2).unwrap();
        doc.commit();
    }

    // Simulate `Model::start_sync` resetting `SyncState` when `saved.bucket != code.bucket_id()`.
    let rebind_key = |dev: &mut Device, new_device_id: u64| {
        dev.id = new_device_id;
        dev.key = key2;
        dev.epoch = 0;
        dev.seen.clear();
        dev.uploaded = 0;
        dev.generation = 0;
        dev.known.clear();
        dev.sent.clear();
        dev.in_flight.clear();
        dev.worker_status = None;
        let code = dev.link.sync_code(TEST_BUCKET, TEST_PREFIX, key2);
        let (tx, rx) = mpsc::unbounded();
        dev.worker = Worker::new_for_test(
            &code,
            dev.id,
            Seen::new(),
            0,
            0,
            tx,
            3,
            Duration::from_millis(1200),
        )
        .unwrap();
        dev.events = rx;
        // Just like `Model::start_sync`, enqueue all local docs for upload to the new bucket.
        for id in NOTE_IDS {
            dev.enqueue_upload(DocKey::Note(id));
        }
    };

    rebind_key(&mut dev_a, 101);
    rebind_key(&mut dev_b, 102);

    // Also add a new edit on Device B under key2 while applying netem slicing + transient 503.
    let text_b2 = tc.draw(gs::text().alphabet("ghijk").min_size(1).max_size(15));
    {
        let doc = dev_b.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let len = text.len_unicode();
        text.insert(len, &text_b2).unwrap();
        doc.commit();
    }
    dev_b.enqueue_upload(DocKey::Note(1));
    dev_a.link.slice_bytes.set(96);
    dev_b.link.slice_bytes.set(96);
    bucket.inject_fault(ServerFault::HttpStatus {
        method: None,
        key_prefix: TEST_PREFIX.into(),
        status: 503,
    });

    for _ in 0..30 {
        let sa = dev_a.step();
        let sb = dev_b.step();
        if sa == Status::Reached
            && sb == Status::Reached
            && dev_a.worker.pending_len() == 0
            && dev_b.worker.pending_len() == 0
            && NOTE_IDS.iter().all(|id| dev_a.note_text(*id) == dev_b.note_text(*id))
        {
            break;
        }
    }

    let expected_note1 = format!("{text_a1}{text_b2}");
    assert_eq!(dev_a.note_text(1), expected_note1);
    assert_eq!(dev_b.note_text(1), expected_note1);
    assert_eq!(dev_a.note_text(2), text_b1);
    assert_eq!(dev_b.note_text(2), text_b1);
    assert_eq!(dev_a.note_text(3), text_a2);
    assert_eq!(dev_b.note_text(3), text_a2);

    // Every object in the rotated bucket MUST decrypt under `key2` (and NOT `key1`) with no leaks!
    let expected_keys = verify_prefix_objects(&bucket, TEST_PREFIX, key2, Some(key1));
    let actual_keys: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual_keys, expected_keys);
}

/// Regression test: if `head` points to a genuinely missing `log/<d>/<k>` or `snap/<id>` object
/// (e.g. deleted by an S3 lifecycle policy) while `head`'s ETag does not change, `Worker::poll`
/// MUST report `Status::Failed("missing ...")` instead of silently returning `Status::Reached`
/// ("Up to Date").
#[hegel::test(test_cases = 15)]
fn hegel_netem_missing_referenced_object_fails_instead_of_up_to_date(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let delete_snapshot = tc.draw(gs::booleans());
    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed, if delete_snapshot { 2 } else { 50 });
    let mut dev_b = Device::new(2, &bucket, seed.wrapping_add(1), 50);

    let count = tc.draw(gs::integers::<usize>().min_value(2).max_value(4));
    for i in 0..count {
        let doc = dev_a.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let len = text.len_unicode();
        text.insert(len, &format!("msg-{i}\n")).unwrap();
        doc.commit();
        dev_a.enqueue_upload(DocKey::Note(1));
        for _ in 0..4 {
            let _ = dev_a.step();
        }
    }

    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let head_obj = bucket.objects().get(&format!("{TEST_PREFIX}head")).unwrap().clone();
    let head: Head = serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();

    if delete_snapshot {
        let snap = head.snapshot.expect("expected snapshot to exist");
        bucket.remove_raw(&format!("{TEST_PREFIX}{}", snap.key));
    } else {
        let k = tc.draw(gs::integers::<u64>().min_value(1).max_value(count as u64));
        bucket.remove_raw(&format!("{TEST_PREFIX}{}", log_key(1, k)));
    }

    let st = dev_b.step();
    match st {
        Status::Failed(msg) => {
            assert!(
                msg.contains("missing"),
                "expected missing object error message, got: {msg}"
            );
        }
        other => panic!(
            "polling a bucket with a missing referenced object must yield Status::Failed, got {other:?}"
        ),
    }
    assert!(dev_b.seen.is_empty(), "seen must not advance on missing object");
    assert!(dev_b.note_text(1).is_empty());
}

/// Regression test: if 8+ consecutive compactions advance `head` mid-poll so every retry sees a
/// new ETag and a replaced snapshot, `Worker::poll` MUST return `Status::Unreachable` (transient,
/// retries quickly) rather than falsely claiming `Status::Reached` ("Up to Date"), and MUST
/// converge cleanly on the next poll once the storm subsides.
#[hegel::test(test_cases = 10)]
fn hegel_netem_compaction_storm_exhaustion_reports_unreachable_not_reached(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let payload = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));
    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    let doc = LoroDoc::new();
    doc.get_text("text").insert(0, &payload).unwrap();
    doc.commit();
    let batch = Batch(vec![(DocKey::Note(1), doc.export(ExportMode::Snapshot).unwrap())]);
    let batch_bytes = batch.encode();

    let write_snap_head = |bucket: &S3Bucket, seq: u64| {
        let snap_key = format!("snap/{seq:016x}");
        let sealed_snap = crate::store::seal_with(&cipher, &batch_bytes, snap_key.as_bytes()).unwrap();
        bucket.put_raw(format!("{TEST_PREFIX}{snap_key}"), sealed_snap);
        let mut covers = Seen::new();
        covers.insert(1, seq);
        let head = Head {
            epoch: 1,
            logs: covers.clone(),
            snapshot: Some(crate::bucket::Snapshot {
                key: snap_key.clone(),
                covers,
            }),
        };
        let sealed_head =
            crate::store::seal_with(&cipher, &serde_json::to_vec(&head).unwrap(), b"head").unwrap();
        bucket.put_raw(format!("{TEST_PREFIX}head"), sealed_head);
        snap_key
    };

    // Start at snapshot gen 1.
    let mut current_snap = write_snap_head(&bucket, 1);

    // Queue 8 `BeforeGet` hooks so every `GET snap/<gen>` sees its snapshot replaced by `<gen+1>`
    // right before serving, exhausting `Worker::poll`'s 8-iteration retry loop.
    for next_gen in 2..=9u64 {
        let prev = current_snap.clone();
        let next_key = format!("snap/{next_gen:016x}");
        let bucket_bg = bucket.clone();
        let batch_bg = batch_bytes.clone();
        let prev_full = format!("{TEST_PREFIX}{prev}");
        let next_full = format!("{TEST_PREFIX}{next_key}");
        let next_rel = next_key.clone();
        bucket.inject_fault(ServerFault::BeforeGet {
            key_prefix: prev_full.clone(),
            hook: Arc::new(move || {
                let c = XChaCha20Poly1305::new(&TEST_KEY.into());
                let sealed_snap =
                    crate::store::seal_with(&c, &batch_bg, next_rel.as_bytes()).unwrap();
                bucket_bg.put_raw(next_full.clone(), sealed_snap);
                let mut covers = Seen::new();
                covers.insert(1, next_gen);
                let head = Head {
                    epoch: 1,
                    logs: covers.clone(),
                    snapshot: Some(crate::bucket::Snapshot {
                        key: next_rel.clone(),
                        covers,
                    }),
                };
                let sealed_head =
                    crate::store::seal_with(&c, &serde_json::to_vec(&head).unwrap(), b"head")
                        .unwrap();
                bucket_bg.put_raw(format!("{TEST_PREFIX}head"), sealed_head);
                bucket_bg.remove_raw(&prev_full);
            }),
        });
        current_snap = next_key;
    }

    let mut dev_b = Device::new(2, &bucket, seed, 50);
    let st = dev_b.step();
    assert_eq!(
        st,
        Status::Unreachable,
        "compaction storm exhausting retries must report Unreachable, not Reached/Failed"
    );
    assert!(dev_b.note_text(1).is_empty());

    // Storm is over; next poll must immediately succeed and deliver the snapshot!
    let st2 = dev_b.step();
    assert_eq!(st2, Status::Reached);
    assert_eq!(dev_b.note_text(1), payload);
}

/// Regression test: if the bucket is wiped externally while Device A holds a cached `head`
/// (`logs[1] == N`), Device A's next upload must detect the wipe, drop the pre-wipe delta
/// (cleaning up any uncommitted `log/1/(N+1)`), reset via `poll()`, and re-upload full
/// history starting at `log/1/1` so Device B syncs cleanly with zero gaps.
#[hegel::test(test_cases = 15)]
fn hegel_netem_external_bucket_wipe_while_cached_head_no_log_gap(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed, 50);
    let mut dev_b = Device::new(2, &bucket, seed.wrapping_add(1), 50);

    let initial_batches = tc.draw(gs::integers::<usize>().min_value(2).max_value(5));
    for i in 0..initial_batches {
        let doc = dev_a.notes.get(&1).unwrap();
        let text = doc.get_text("text");
        let len = text.len_unicode();
        text.insert(len, &format!("old-{i}\n")).unwrap();
        doc.commit();
        dev_a.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev_a.step(), Status::Reached);
    }

    // Externally wipe the entire bucket while `dev_a.worker` still caches `head` with `logs[1] == initial_batches`!
    bucket.clear_objects();

    // Without polling first, Device A makes a new edit on Note 2 and uploads immediately.
    let fresh_text = tc.draw(gs::text().alphabet("abcde🚀\n").min_size(1).max_size(30));
    {
        let doc = dev_a.notes.get(&2).unwrap();
        doc.get_text("text").insert(0, &fresh_text).unwrap();
        doc.commit();
    }
    dev_a.enqueue_upload(DocKey::Note(2));
    // Step 1: detects wipe on `PUT head` 412, drops the pre-wipe delta, cleans up `log/1/(N+1)`,
    // polls `Got::Missing`, resets, and queues full-history uploads of Note 1 & Note 2.
    assert_eq!(dev_a.step(), Status::Reached);
    assert!(
        bucket.objects().is_empty(),
        "wiped bucket must not receive a pre-wipe delta or leaked log/1/(N+1)"
    );
    // Step 2: commits full-history uploads starting at `log/1/1`.
    assert_eq!(dev_a.step(), Status::Reached);

    // Check S3 `head`: `logs[1]` MUST be 2 (Note 1 + Note 2) with `log/1/1` present, NOT `initial_batches + 1`!
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objs = bucket.objects();
    let head_bytes = open_with(&cipher, &objs[&format!("{TEST_PREFIX}head")].body, b"head").unwrap();
    let head: Head = serde_json::from_slice(&head_bytes).unwrap();
    assert_eq!(
        head.logs.get(&1).copied(),
        Some(2),
        "external wipe with cached head must restart upload sequence at 1..=2, got {:?}",
        head.logs
    );
    assert!(
        objs.contains_key(&format!("{TEST_PREFIX}{}", log_key(1, 1))),
        "log/1/1 must exist after external wipe"
    );

    // Device B (fresh peer) must sync cleanly without hitting a 404 gap and get BOTH notes!
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), dev_a.note_text(1));
    assert_eq!(dev_b.note_text(2), fresh_text);
}

/// 5-device real-OS-thread (`bucket::Sync`) concurrent chaos test with aggressive compaction
/// (`snapshot_after = 3`) and `tokio-netem` slicing, latency, throttling, terminations, and
/// transient partitions. Verifies:
/// 1. All 5 devices converge to exact oracle equality across all 3 notes.
/// 2. No device's `seen` map ever contains its own `device` ID (even after pulling snapshots).
/// 3. Zero leaked objects remain in the bucket once all threads settle.
#[hegel::test(test_cases = 5)]
fn hegel_netem_five_device_concurrent_compaction_race_and_snapshot_seen_invariant(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket = S3Bucket::start();
    let oracle: BTreeMap<u64, LoroDoc> = NOTE_IDS.iter().map(|&id| (id, LoroDoc::new())).collect();

    let devices: Vec<LiveDevice> = (1..=5u64)
        .map(|id| LiveDevice::new(id, &bucket, seed.wrapping_add(id * 31)))
        .collect();

    let rounds = tc.draw(gs::integers::<usize>().min_value(8).max_value(16));
    for r in 0..rounds {
        let di = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
        let note_id = NOTE_IDS[tc.draw(gs::integers::<usize>().min_value(0).max_value(2))];
        let chunk = tc.draw(
            gs::text()
                .alphabet("abcé日本語🚀\n ")
                .min_size(1)
                .max_size(14),
        );
        {
            let mut st = devices[di].state.lock().unwrap();
            devices[di].drain_locked(&mut st);
            let doc = st.notes.get(&note_id).unwrap();
            let text = doc.get_text("text");
            let len = text.len_unicode();
            let pos = if len == 0 {
                0
            } else {
                tc.draw(gs::integers::<usize>().min_value(0).max_value(len))
            };
            text.insert(pos, &format!("[{r}:{chunk}]")).unwrap();
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            oracle[&note_id].import(&upd).unwrap();

            let key = DocKey::Note(note_id);
            let from = st.sent.get(&key).cloned().unwrap_or_default();
            let to = doc.oplog_vv();
            if !from.includes_vv(&to) {
                let bytes = doc.export(ExportMode::updates(&from)).unwrap();
                st.sent.entry(key).or_default().merge(&to);
                st.in_flight.push_back(vec![(key, to)]);
                devices[di].sync.send(Command::Upload {
                    batch: Batch(vec![(key, bytes)]),
                    generation: st.generation,
                });
            }
        }

        // Churn netem conditions across devices.
        let target = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
        match tc.draw(gs::integers::<u8>().min_value(0).max_value(5)) {
            0 => devices[target].link.set_partitioned(true),
            1 => devices[target].link.set_partitioned(false),
            2 => devices[target].link.slice_bytes.set(96),
            3 => {
                let _ = devices[target].link.terminate_prob.set(0.15);
            }
            4 => devices[target].link.delay.set(Duration::from_millis(2)),
            _ => devices[target].link.heal(),
        }
        std::thread::sleep(Duration::from_millis(8));
    }

    // Heal all 5 links and wait for full convergence across all 5 live sync threads.
    bucket.clear_faults();
    for d in &devices {
        d.link.heal();
    }

    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        for d in &devices {
            d.drain();
        }
        let all_converged = devices.iter().all(|d| {
            let st = d.state.lock().unwrap();
            // Invariant: `seen` must NEVER contain the device's own ID!
            assert!(
                !st.seen.contains_key(&d.id),
                "device {}'s seen map was polluted with its own device id: {:?}",
                d.id,
                st.seen
            );
            st.in_flight.is_empty()
                && NOTE_IDS.iter().all(|id| {
                    st.notes[id].get_text("text").to_string()
                        == oracle[id].get_text("text").to_string()
                })
        });
        if all_converged {
            let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
            let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
            if actual == expected {
                break;
            }
        }
        if Instant::now() >= deadline {
            for d in &devices {
                let st = d.state.lock().unwrap();
                for id in NOTE_IDS {
                    assert_eq!(
                        st.notes[&id].get_text("text").to_string(),
                        oracle[&id].get_text("text").to_string(),
                        "5-device live sync note {id} diverged on device {}",
                        d.id
                    );
                }
            }
            let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
            let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
            assert_eq!(
                actual, expected,
                "leaked objects remain after 5-device concurrent compaction chaos"
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// Regression test: if `Model::send_snapshot` fails locally (e.g. unreadable doc) and sends
/// `Command::CancelSnapshot`, `Worker.snapshot_wanted` MUST reset so subsequent uploads still
/// emit `Event::WantSnapshot` and compact the bucket instead of permanently wedging compaction.
#[hegel::test(test_cases = 10)]
fn hegel_netem_cancel_snapshot_unwedges_compaction(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let a_edit1 = tc.draw(gs::text().alphabet("abcdef\n").min_size(1).max_size(20));
    let a_edit2 = tc.draw(gs::text().alphabet("ghijkl\n").min_size(1).max_size(20));
    let a_edit3 = tc.draw(gs::text().alphabet("mnopqr\n").min_size(1).max_size(20));

    let bucket = S3Bucket::start();
    // snapshot_after = 2 so the 2nd upload requests a snapshot.
    let mut a = Device::new(1, &bucket, seed ^ 0xA1, 2);
    let mut b = Device::new(2, &bucket, seed ^ 0xB2, 2);

    let step_collect_want_snapshot = |dev: &mut Device| -> (Status, bool) {
        let st = dev.worker.step_once(&mut dev.worker_status);
        let mut wanted = false;
        while let Ok(event) = dev.events.try_recv() {
            match event {
                Event::Uploaded { seq, epoch } => {
                    for (key, vv) in dev.in_flight.pop_front().unwrap_or_default() {
                        dev.known.entry(key).or_default().merge(&vv);
                    }
                    dev.uploaded = seq;
                    if dev.epoch == 0 && epoch != 0 {
                        dev.epoch = epoch;
                    }
                }
                Event::UploadDropped => {
                    dev.in_flight.pop_front();
                }
                Event::Remote {
                    batches,
                    seen,
                    epoch,
                    generation,
                } => {
                    dev.generation = generation;
                    if epoch != 0 {
                        dev.epoch = epoch;
                    }
                    dev.apply_remote(batches);
                    dev.seen = seen;
                }
                Event::WantSnapshot => wanted = true,
                Event::Status(status) => dev.last_status = Some(status),
            }
        }
        (st, wanted)
    };

    a.notes[&1].get_text("text").insert(0, &a_edit1).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    let (st, wanted) = step_collect_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert!(!wanted);

    a.notes[&1].get_text("text").insert(0, &a_edit2).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    let (st, wanted) = step_collect_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert!(
        wanted,
        "2nd upload must request a snapshot when snapshot_after = 2"
    );

    // Simulate `Model::send_snapshot` hitting a local error and sending `CancelSnapshot`.
    a.worker.push_command(Command::CancelSnapshot {
        generation: a.generation,
    });
    let (st, wanted) = step_collect_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert!(!wanted);

    // The 3rd upload MUST request a snapshot again (compaction was not permanently wedged!).
    a.notes[&1].get_text("text").insert(0, &a_edit3).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    let (st, wanted) = step_collect_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert!(
        wanted,
        "upload after CancelSnapshot must emit WantSnapshot again!"
    );

    // Now fulfill the snapshot and verify clean compaction + convergence.
    a.enqueue_snapshot();
    assert_eq!(a.step(), Status::Reached);

    assert_eq!(b.step(), Status::Reached);
    assert_eq!(a.note_text(1), b.note_text(1));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "bucket must have zero leaked logs after compaction");
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objs = bucket.objects();
    let head: Head = serde_json::from_slice(
        &open_with(&cipher, &objs[&format!("{TEST_PREFIX}head")].body, b"head").unwrap(),
    )
    .unwrap();
    assert!(head.snapshot.is_some(), "bucket must now have a snapshot");
}

/// Regression test: if Device A uploads `snap/AAA` and its `replace_head` commits before the
/// response drops, then Device B supersedes `snap/AAA` with `snap/BBB` and deletes `snap/AAA`,
/// Device A's retry MUST NOT re-PUT `snap/AAA` (resurrecting a deleted snapshot object!).
#[hegel::test(test_cases = 10)]
fn hegel_netem_snapshot_retry_does_not_resurrect_superseded_snapshot(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let edit_a1 = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let edit_a2 = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));
    let edit_b1 = tc.draw(gs::text().alphabet("mnopqr").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let read_head = |bucket: &S3Bucket| -> Head {
        let objs = bucket.objects();
        serde_json::from_slice(
            &open_with(&cipher, &objs[&format!("{TEST_PREFIX}head")].body, b"head").unwrap(),
        )
        .unwrap()
    };

    let mut a = Device::new(1, &bucket, seed ^ 0x11, 2);
    let mut b = Device::new(2, &bucket, seed ^ 0x22, 2);

    // A uploads 2 batches -> `step()` drains `WantSnapshot` and enqueues `Command::Snapshot`.
    a.notes[&1].get_text("text").insert(0, &edit_a1).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);

    a.notes[&1].get_text("text").insert(0, &edit_a2).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.worker.pending_len(), 1, "WantSnapshot must have queued Command::Snapshot");

    // A's snapshot commits `head` on S3, then TCP drops before A sees the 200 ACK!
    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    assert_eq!(a.step(), Status::Unreachable);

    let snap_a = read_head(&bucket)
        .snapshot
        .expect("A's DropAfterCommit must have committed snap_a")
        .key;
    assert!(bucket.objects().contains_key(&format!("{TEST_PREFIX}{snap_a}")));

    // Device B syncs, uploads its own batch, compacts to `snap_b`, and deletes `snap_a`!
    assert_eq!(b.step(), Status::Reached);
    b.notes[&1].get_text("text").insert(0, &edit_b1).unwrap();
    b.notes[&1].commit();
    b.enqueue_upload(DocKey::Note(1));
    assert_eq!(b.step(), Status::Reached);
    b.enqueue_snapshot();
    assert_eq!(b.step(), Status::Reached);

    let snap_b = read_head(&bucket)
        .snapshot
        .expect("B must have committed snap_b")
        .key;
    assert_ne!(snap_a, snap_b);
    assert!(
        !bucket.objects().contains_key(&format!("{TEST_PREFIX}{snap_a}")),
        "B must have deleted snap_a"
    );

    // Now inject a 503 on `GET head` during A's first retry. If A wrongly re-PUT `snap_a`
    // before reading `head`, `snap_a` would be resurrected into the bucket right here!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status: 503,
    });
    assert_eq!(a.step(), Status::Unreachable);
    assert!(
        !bucket.objects().contains_key(&format!("{TEST_PREFIX}{snap_a}")),
        "A's snapshot retry resurrected already-deleted snap_a into the bucket!"
    );

    // Next retry succeeds cleanly and both devices converge with zero leaked objects.
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.note_text(1), b.note_text(1));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "bucket must contain only head + snap_b");
}

/// Regression test: when a long-lived bucket already has `snap/1` covering `{A: 500}` and A
/// compacts `{A: 502}` with an ambiguous `DropAfterCommit` on `replace_head`, A's recovery
/// MUST only delete the delta logs (`501..=502`) and `snap/1` — NOT issue 502 redundant DELETEs.
#[hegel::test(test_cases = 10)]
fn hegel_netem_snapshot_ambiguous_recovery_deletes_only_delta_logs(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let edit = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(25));

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    // Seed bucket as if 500 batches were already compacted into `snap/0000000000000001`.
    let base_doc = LoroDoc::new();
    base_doc.get_text("text").insert(0, "historical").unwrap();
    base_doc.commit();
    let snap1_key = "snap/0000000000000001".to_string();
    let snap1_batch = Batch(vec![(
        DocKey::Note(1),
        base_doc.export(ExportMode::Snapshot).unwrap(),
    )]);
    bucket.put_raw(
        format!("{TEST_PREFIX}{snap1_key}"),
        crate::store::seal_with(&cipher, &snap1_batch.encode(), snap1_key.as_bytes()).unwrap(),
    );
    let mut covers1 = Seen::new();
    covers1.insert(1, 500);
    let head1 = Head {
        epoch: 1,
        logs: covers1.clone(),
        snapshot: Some(crate::bucket::Snapshot {
            key: snap1_key.clone(),
            covers: covers1,
        }),
    };
    bucket.put_raw(
        format!("{TEST_PREFIX}head"),
        crate::store::seal_with(&cipher, &serde_json::to_vec(&head1).unwrap(), b"head").unwrap(),
    );

    // Device A starts with historical note synced, uploads 2 more batches (501, 502).
    let mut a = Device::new(1, &bucket, seed ^ 0xA5, 2);
    a.notes[&1]
        .import(&base_doc.export(ExportMode::Snapshot).unwrap())
        .unwrap();
    a.known.insert(DocKey::Note(1), a.notes[&1].oplog_vv());
    a.sent.insert(DocKey::Note(1), a.notes[&1].oplog_vv());

    a.notes[&1].get_text("text").insert(0, &edit).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.uploaded, 501);

    a.notes[&1].get_text("text").insert(0, "!").unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.uploaded, 502);
    assert_eq!(a.worker.pending_len(), 1, "2nd batch above snap/1 must trigger WantSnapshot");

    // Compact with DropAfterCommit on `replace_head`.
    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    assert_eq!(a.step(), Status::Unreachable);

    // Measure HTTP requests during recovery step!
    let reqs_before = bucket.request_count();
    assert_eq!(a.step(), Status::Reached);
    let reqs_during_recovery = bucket.request_count() - reqs_before;

    assert!(
        reqs_during_recovery <= 12,
        "ambiguous snapshot recovery sent {reqs_during_recovery} HTTP requests (expected O(delta) <= 12, not O(502))!"
    );

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "snap/1 and delta logs 501..=502 must all be cleaned up"
    );
    assert!(!actual.contains(&format!("{TEST_PREFIX}{snap1_key}")));
}

/// Regression test: if `PUT head` hits 16+ consecutive `412 Precondition Failed` conflicts,
/// `Worker::upload` MUST bound its CAS loop and return `Status::Unreachable` (transient)
/// instead of spinning forever, then upload cleanly once contention clears.
#[hegel::test(test_cases = 10)]
fn hegel_netem_upload_cas_contention_cap_returns_unreachable_not_spin(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0xC1, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0xC2, 50);

    a.notes[&1].get_text("text").insert(0, &text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));

    // Queue 16 consecutive 412s on `PUT head` to exhaust the CAS retry cap.
    for _ in 0..16 {
        bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
            status: 412,
        });
    }

    let status = a.step();
    assert_eq!(
        status,
        Status::Unreachable,
        "exhausted CAS retries on upload must return Status::Unreachable, not spin forever"
    );
    assert_eq!(a.uploaded, 0, "upload must remain pending after CAS cap exhaustion");

    // Once contention clears, the next step uploads cleanly and B converges.
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.uploaded, 1);

    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), text);

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);
}

fn read_head(bucket: &S3Bucket) -> Head {
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let objs = bucket.objects();
    serde_json::from_slice(
        &open_with(&cipher, &objs[&format!("{TEST_PREFIX}head")].body, b"head").unwrap(),
    )
    .unwrap()
}

/// Regression test: real AWS S3 returns `404 NoSuchKey` (not `412`) when `PutObject` with
/// `If-Match` targets a key that was deleted/wiped. `Remote::put` MUST treat `404` on
/// `Cond::IfMatch` as a CAS mismatch (retry via `IfAbsent` with `Status::Reached`, cleaning up
/// the uncommitted pre-wipe log), while still failing with `Status::Failed` on `404` for
/// `Cond::None` / `Cond::IfAbsent` (e.g. `NoSuchBucket`).
#[hegel::test(test_cases = 10)]
fn hegel_netem_s3_404_nosuchkey_on_if_match_recovers_without_failing(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n_pre = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let post_text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    // Emulate real AWS S3: PUT + If-Match on a missing key returns 404 NoSuchKey.
    bucket.set_if_match_missing_status(404);

    let mut a = Device::new(1, &bucket, seed ^ 0x4041, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0x4042, 50);

    for i in 0..n_pre {
        a.notes[&1]
            .get_text("text")
            .insert(0, &format!("pre{i}-"))
            .unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(a.uploaded, n_pre as u64);

    // Externally wipe the bucket while A still has `head` cached.
    bucket.clear_objects();

    // A uploads a new edit: its first `PUT head` uses `If-Match: <old-etag>` -> AWS S3 404!
    // Must recover seamlessly inside the CAS loop (Status::Reached, never Status::Failed),
    // clean up the uncommitted `log/1/(n_pre+1)` orphan, drop the pre-wipe delta, and reset.
    a.notes[&1].get_text("text").insert(0, &post_text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(
        a.step(),
        Status::Reached,
        "AWS S3 404 NoSuchKey on PUT If-Match must recover via CAS retry without Status::Failed"
    );
    assert!(
        bucket.objects().is_empty(),
        "pre-wipe uncommitted log must be deleted and pre-wipe delta must not be published"
    );
    // Next step uploads full history cleanly at seq 1!
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.uploaded, 1, "post-wipe upload must restart cleanly at seq 1");

    // Bucket must contain ONLY head + log/1/1 (the orphan log/1/(n_pre+1) was deleted).
    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "pre-wipe uncommitted log must not be left orphaned");

    // Verify a persistent 404 on Cond::None (e.g. NoSuchBucket) STILL surfaces Status::Failed.
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}log/"),
        status: 404,
    });
    b.notes[&1].get_text("text").insert(0, "x").unwrap();
    b.notes[&1].commit();
    b.enqueue_upload(DocKey::Note(1));
    assert!(
        matches!(b.step(), Status::Failed(_)),
        "404 on unconditional PUT (NoSuchBucket) must still return Status::Failed"
    );
}

/// Regression test: after an external bucket wipe, a peer whose `seen[A]` was `n_pre` MUST
/// reset its stale cursor (both when polling during the empty window AND when polling only
/// after A has uploaded `1..=n_post` with `n_post < n_pre`, AND when B itself uploads and
/// snapshots before A uploads). Neither `poll` nor `snapshot` may skip or delete A's new logs.
#[hegel::test(test_cases = 15)]
fn hegel_netem_external_bucket_wipe_resets_peer_seen_and_converges(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n_pre = tc.draw(gs::integers::<usize>().min_value(2).max_value(5));
    let n_post = tc.draw(gs::integers::<usize>().min_value(1).max_value(n_pre - 1));
    let b_polls_while_empty = tc.draw(gs::booleans());
    let b_snapshots_before_a = tc.draw(gs::booleans());

    let bucket = S3Bucket::start();
    bucket.set_if_match_missing_status(404);

    let mut a = Device::new(1, &bucket, seed ^ 0xE1, 2);
    let mut b = Device::new(2, &bucket, seed ^ 0xE2, 2);

    // Phase 1: A uploads `n_pre` batches and B syncs them (`b.seen[1] == n_pre`).
    for i in 0..n_pre {
        a.notes[&1]
            .get_text("text")
            .insert(0, &format!("a{i};"))
            .unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.seen.get(&1).copied(), Some(n_pre as u64));
    assert_eq!(a.note_text(1), b.note_text(1));

    // Phase 2: External bucket wipe!
    bucket.clear_objects();

    if b_polls_while_empty {
        assert_eq!(b.step(), Status::Reached);
        assert!(
            b.seen.is_empty(),
            "polling an empty wiped bucket must clear stale peer cursors"
        );
    }

    if b_snapshots_before_a {
        // B uploads 2 batches (triggering snapshot) BEFORE A has uploaded anything post-wipe.
        // Even if B did not poll while empty, B's snapshot MUST NOT publish phantom `covers[1] = n_pre`.
        for i in 0..2 {
            b.notes[&2]
                .get_text("text")
                .insert(0, &format!("b{i};"))
                .unwrap();
            b.notes[&2].commit();
            b.enqueue_upload(DocKey::Note(2));
            assert_eq!(b.step(), Status::Reached);
        }
        // Flush snapshot if triggered.
        assert_eq!(b.step(), Status::Reached);
        let head = read_head(&bucket);
        if let Some(snap) = &head.snapshot {
            assert!(
                !snap.covers.contains_key(&1),
                "post-wipe snapshot must not claim to cover pre-wipe peer A logs: {:?}",
                snap.covers
            );
        }
    }

    // Phase 3: A uploads `n_post < n_pre` fresh edits into the wiped bucket.
    for i in 0..n_post {
        a.notes[&1]
            .get_text("text")
            .insert(0, &format!("post{i};"))
            .unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }

    // Phase 4: Both devices sync and MUST converge on every note!
    for _ in 0..4 {
        assert_eq!(b.step(), Status::Reached);
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(
        b.note_text(1),
        a.note_text(1),
        "B skipped A's post-wipe batches (n_post={n_post} < n_pre={n_pre})!"
    );
    assert_eq!(b.note_text(2), a.note_text(2));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);
}

/// Regression test: `Worker::snapshot` bounds its CAS retry loop at 16 (returning
/// `Status::Unreachable` on persistent 412s without re-uploading the snapshot object) and
/// cleanly aborts + deletes its uploaded snapshot if AWS S3 returns `404 NoSuchKey` because
/// the bucket was wiped before `replace_head`.
#[hegel::test(test_cases = 10)]
fn hegel_netem_snapshot_cas_contention_cap_and_aws_404_recovery(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    bucket.set_if_match_missing_status(404);

    let mut a = Device::new(1, &bucket, seed ^ 0x5A1, 1);

    a.notes[&1].get_text("text").insert(0, &text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.worker.pending_len(), 1, "snapshot_after=1 must queue snapshot");

    // Part 1: 16 consecutive 412s on `PUT head` exhaust the snapshot CAS retry cap cleanly.
    for _ in 0..16 {
        bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
            status: 412,
        });
    }
    assert_eq!(
        a.step(),
        Status::Unreachable,
        "exhausted snapshot CAS retries must return Status::Unreachable"
    );
    assert_eq!(a.worker.pending_len(), 1, "snapshot must stay pending for retry");

    let snaps_before: Vec<String> = bucket
        .objects()
        .keys()
        .filter(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
        .cloned()
        .collect();
    assert_eq!(snaps_before.len(), 1, "exactly one snapshot object must have been uploaded");

    assert_eq!(a.step(), Status::Reached);
    let head = read_head(&bucket);
    assert_eq!(
        format!("{TEST_PREFIX}{}", head.snapshot.as_ref().unwrap().key),
        snaps_before[0],
        "retry must reuse the already-uploaded snapshot key without uploading a duplicate"
    );

    // Part 2: AWS 404 on snapshot `replace_head` (`If-Match`) retries cleanly without
    // Status::Failed, AND a full wipe detected via `refresh_head` skips uploading `snap/*`.
    a.notes[&1].get_text("text").insert(0, "!").unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.worker.pending_len(), 1, "second upload must queue another snapshot");

    // Simulate a one-shot AWS S3 404 NoSuchKey right on `PUT head` (`If-Match`) during snapshot.
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status: 404,
    });
    assert_eq!(
        a.step(),
        Status::Reached,
        "AWS 404 NoSuchKey on snapshot replace_head If-Match must retry via CAS loop cleanly"
    );
    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);

    // Part 3: External wipe before snapshot flush is caught by `refresh_head` before PUT snap/*.
    a.notes[&1].get_text("text").insert(0, "?").unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.worker.pending_len(), 1);

    bucket.clear_objects();
    assert_eq!(
        a.step(),
        Status::Reached,
        "external wipe before snapshot flush must abort cleanly without writing an empty snapshot"
    );
    assert!(
        bucket.objects().is_empty(),
        "aborted post-wipe snapshot must leave bucket empty: {:?}",
        bucket.objects().keys().collect::<Vec<_>>()
    );
}

/// Regression test: if another device already committed a superseding snapshot before this
/// device begins uploading its queued `Command::Snapshot`, `Worker::snapshot` MUST detect
/// supersession on `head` BEFORE uploading `snap/*` (avoiding both a wasted PUT and DELETE).
#[hegel::test(test_cases = 10)]
fn hegel_netem_superseded_snapshot_skips_redundant_put_and_delete(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(25));
    let text_b = tc.draw(gs::text().alphabet("ghijkl🎉\n").min_size(1).max_size(25));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0x5B1, 1);
    let mut b = Device::new(2, &bucket, seed ^ 0x5B2, 1);

    // A uploads batch 1 (which triggers WantSnapshot, queued in A's worker but not yet flushed).
    a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.worker.pending_len(), 1);

    // Before A flushes its snapshot, B pulls A's batch, uploads B's batch, and commits a
    // strictly newer snapshot covering {A: 1, B: 1}.
    assert_eq!(b.step(), Status::Reached);
    b.notes[&1].get_text("text").insert(0, &text_b).unwrap();
    b.notes[&1].commit();
    b.enqueue_upload(DocKey::Note(1));
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.step(), Status::Reached);

    let snap_b = read_head(&bucket)
        .snapshot
        .expect("B must have committed snap_b")
        .key;

    // Now A flushes its superseded snapshot. Because supersession is checked before PUT,
    // A must only GET head (for snapshot) + GET head (304 for poll) + GET snap_b — zero PUTs
    // and zero DELETEs!
    let reqs_before = bucket.request_count();
    assert_eq!(a.step(), Status::Reached);
    let reqs = bucket.request_count() - reqs_before;
    assert!(
        reqs <= 4,
        "superseded snapshot should skip PUT+DELETE and take <= 4 requests, took {reqs}"
    );
    assert_eq!(read_head(&bucket).snapshot.unwrap().key, snap_b);
    assert_eq!(a.note_text(1), b.note_text(1));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);
}

/// Regression test: if a device uploads `log/A/(n_pre+1)` against a cached pre-wipe `head`,
/// discovers the wipe via AWS `404` on `PUT head`, queues `log/A/(n_pre+1)` for deletion,
/// and THEN hits a transient `503` while deleting `log/A/(n_pre+1)`, the next retry MUST
/// drain `to_delete`, detect the wipe via `poll()`, and commit `log/A/1` with zero orphans.
#[hegel::test(test_cases = 10)]
fn hegel_netem_upload_wipe_orphan_cleanup_with_transient_failure(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n_pre = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let post_text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    bucket.set_if_match_missing_status(404);
    let mut a = Device::new(1, &bucket, seed ^ 0x991, 50);

    for i in 0..n_pre {
        a.notes[&1]
            .get_text("text")
            .insert(0, &format!("p{i}-"))
            .unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }

    // Externally wipe bucket while A caches `head`.
    bucket.clear_objects();

    // Fail `DELETE log/1/(n_pre+1)` with a transient 503 AFTER A has already uploaded
    // `log/1/(n_pre+1)`, hit AWS 404 on `PUT head`, dropped the pre-wipe delta, and queued delete!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("DELETE"),
        key_prefix: format!("{TEST_PREFIX}{}", log_key(1, (n_pre + 1) as u64)),
        status: 503,
    });

    a.notes[&1].get_text("text").insert(0, &post_text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Unreachable);

    // Retry must drain `to_delete` (removing `log/1/(n_pre+1)`), poll the wipe, and queue full history.
    assert_eq!(a.step(), Status::Reached);
    assert!(
        bucket.objects().is_empty(),
        "orphan log/1/{} must be cleaned up on retry",
        n_pre + 1
    );

    // Next step commits full history at `log/1/1` so a fresh peer gets pre+post edits!
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(read_head(&bucket).logs.get(&1).copied(), Some(1));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "orphan log/1/{} must be cleaned up even when DELETE failed transiently",
        n_pre + 1
    );

    let mut b = Device::new(2, &bucket, seed ^ 0x992, 50);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
}

/// Adversarial 3-device chaos test under `tokio-netem` impairments (latency, throttling,
/// MTU slicing, partitions, 409/500/503/429, DropAfterCommit, AWS 404 on If-Match),
/// concurrent snapshots, mid-run external bucket wipes, and device restarts.
/// All 3 devices MUST converge identically on every note with zero orphaned bucket objects.
#[hegel::test(test_cases = 8)]
fn hegel_netem_three_device_chaotic_wipe_and_resync_state_machine(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let snapshot_after = tc.draw(gs::integers::<u64>().min_value(1).max_value(3));
    let use_aws_404 = tc.draw(gs::booleans());
    let steps = tc.draw(gs::integers::<usize>().min_value(12).max_value(26));

    let bucket = S3Bucket::start();
    if use_aws_404 {
        bucket.set_if_match_missing_status(404);
    }

    let mut devices = [
        Device::new(1, &bucket, seed ^ 0x101, snapshot_after),
        Device::new(2, &bucket, seed ^ 0x202, snapshot_after),
        Device::new(3, &bucket, seed ^ 0x303, snapshot_after),
    ];

    // Establish initial synced baseline before chaos.
    for (idx, d) in devices.iter_mut().enumerate() {
        d.notes[&1]
            .get_text("text")
            .insert(0, &format!("init{idx};"))
            .unwrap();
        d.notes[&1].commit();
        d.enqueue_upload(DocKey::Note(1));
    }
    for _ in 0..3 {
        for d in &mut devices {
            assert_eq!(d.step(), Status::Reached);
        }
    }

    let mut wiped = false;
    for step_idx in 0..steps {
        let op = tc.draw(gs::integers::<u8>().min_value(0).max_value(9));
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
        match op {
            0..=3 => {
                // Local edit on note 1 or 2 and enqueue upload.
                let note_id = if tc.draw(gs::booleans()) { 1 } else { 2 };
                let token = format!("d{dev_idx}s{step_idx};");
                let text = devices[dev_idx].notes[&note_id].get_text("text");
                let len = text.len_unicode();
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                text.insert(pos, &token).unwrap();
                devices[dev_idx].notes[&note_id].commit();
                devices[dev_idx].enqueue_upload(DocKey::Note(note_id));
            }
            4..=5 => {
                // Step a device under current network conditions.
                let st = devices[dev_idx].step();
                assert!(
                    !matches!(st, Status::Failed(_)),
                    "unexpected permanent failure on device {}: {st:?}",
                    devices[dev_idx].id
                );
            }
            6 => {
                // Toggle netem impairment (delay + MTU slicing + throttle OR partition).
                let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
                match mode {
                    0 => devices[dev_idx].link.heal(),
                    1 => {
                        devices[dev_idx].link.set_partitioned(false);
                        devices[dev_idx].link.delay.set(Duration::from_millis(1));
                        devices[dev_idx].link.slice_bytes.set(47);
                    }
                    2 => {
                        devices[dev_idx].link.set_partitioned(true);
                    }
                    _ => {
                        devices[dev_idx].link.set_partitioned(false);
                        devices[dev_idx].link.rate_bps.set(32 * 1024);
                    }
                }
            }
            7 => {
                // Inject a transient server fault (409, 429, 503, or DropAfterCommit).
                let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
                let fault = match kind {
                    0 => ServerFault::HttpStatus {
                        method: Some("PUT"),
                        key_prefix: format!("{TEST_PREFIX}head"),
                        status: 409,
                    },
                    1 => ServerFault::HttpStatus {
                        method: None,
                        key_prefix: TEST_PREFIX.to_string(),
                        status: 503,
                    },
                    2 => ServerFault::HttpStatus {
                        method: None,
                        key_prefix: TEST_PREFIX.to_string(),
                        status: 429,
                    },
                    _ => ServerFault::DropAfterCommit {
                        key_prefix: format!("{TEST_PREFIX}head"),
                    },
                };
                bucket.inject_fault(fault);
            }
            8 => {
                // Crash & restart a device from its persisted state.
                devices[dev_idx].restart();
            }
            _ => {
                // Perform an external bucket wipe right in the middle of partitions/faults;
                // `Head.epoch` must let all devices detect the wipe, clear `seen`/`known`,
                // re-upload any missing local history, and re-converge cleanly!
                if !wiped {
                    bucket.clear_objects();
                    wiped = true;
                }
            }
        }
    }

    // Heal everything and drive all 3 devices to full convergence!
    bucket.clear_faults();
    for d in &mut devices {
        d.link.heal();
    }
    for _ in 0..24 {
        let mut any_pending = false;
        for d in &mut devices {
            assert_eq!(d.step(), Status::Reached);
            if d.worker.pending_len() > 0 || !d.in_flight.is_empty() {
                any_pending = true;
            }
        }
        if !any_pending
            && devices[0].note_text(1) == devices[1].note_text(1)
            && devices[1].note_text(1) == devices[2].note_text(1)
            && devices[0].note_text(2) == devices[1].note_text(2)
            && devices[1].note_text(2) == devices[2].note_text(2)
        {
            break;
        }
    }

    for note_id in [1u64, 2] {
        let expected_text = devices[0].note_text(note_id);
        for d in &devices[1..] {
            assert_eq!(
                d.note_text(note_id),
                expected_text,
                "device {} diverged from device 1 on note {note_id} (wiped={wiped}, aws404={use_aws_404})",
                d.id
            );
        }
    }

    if !bucket.objects().is_empty() {
        let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
        let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
        assert_eq!(actual, expected, "leaked objects after chaotic wipe+resync");
    }
}

/// Regression test for `Head.epoch` wipe detection & stale-epoch snapshot rejection:
/// 1. Devices 1 and 2 sync `n` batches in epoch `E1` (`Device 2` has `seen = {1: n}`, `epoch = E1`).
/// 2. Optionally `Device 2` has a pre-wipe `Command::Snapshot` queued from `E1` (or restarts from
///    persisted `seen` + `epoch`).
/// 3. The bucket is wiped externally; `Device 1` uploads `n` NEW batches in epoch `E2`, so
///    `head.logs[1]` equals `Device 2`'s pre-wipe `seen[1]` (`n == n`).
/// 4. `Device 2` steps:
///    - Its stale `E1` snapshot (if queued) MUST be rejected without deleting `E2`'s logs.
///    - `Worker::poll` MUST detect `E2 != E1`, clear `seen`, fetch all `n` post-wipe batches,
///      and converge both devices with zero leaked objects!
#[hegel::test(test_cases = 15)]
fn hegel_netem_two_device_wipe_same_seq_and_stale_snapshot_epoch(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let restart_b = tc.draw(gs::booleans());
    let queue_stale_snapshot = tc.draw(gs::booleans());
    let use_aws_404 = tc.draw(gs::booleans());

    let bucket = S3Bucket::start();
    if use_aws_404 {
        bucket.set_if_match_missing_status(404);
    }

    let mut a = Device::new(1, &bucket, seed ^ 0x11, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0x22, 50);

    // Phase 1: Device 1 uploads `n` batches in E1, Device 2 pulls all `n`.
    for i in 0..n {
        let tok = format!("pre{i};");
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), &tok).unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
    assert_eq!(b.seen.get(&1).copied(), Some(n as u64));
    let epoch1 = b.epoch;
    assert_ne!(epoch1, 0, "bucket head must have a non-zero epoch");

    if queue_stale_snapshot && !restart_b {
        // Queue a pre-wipe snapshot built under E1 before the bucket is wiped.
        b.enqueue_snapshot();
    }

    // Phase 2: External bucket wipe!
    bucket.clear_objects();

    // Device 1 detects the wipe, edits Note 1 + Note 2, and uploads exactly `n` post-wipe
    // batches so `head.logs[1]` catches up to `n` (matching Device 2's pre-wipe `seen[1]`).
    {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), "post0;").unwrap();
        a.notes[&1].commit();
    }
    assert_eq!(a.step(), Status::Reached); // poll detects wipe & queues Note 1 full history
    assert_eq!(a.step(), Status::Reached); // commits log/1/1 in fresh epoch E2
    for i in 1..n {
        let tok = format!("post{i};");
        let t = a.notes[&2].get_text("text");
        t.insert(t.len_unicode(), &tok).unwrap();
        a.notes[&2].commit();
        a.enqueue_upload(DocKey::Note(2));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(a.uploaded, n as u64);
    assert_ne!(a.epoch, 0);
    assert_ne!(a.epoch, epoch1, "post-wipe bucket must have a fresh epoch");

    if restart_b {
        b.restart();
    }

    // Phase 3: Device 2 steps under mild netem slicing.
    b.link.slice_bytes.set(53);
    for _ in 0..12 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
        if a.worker.pending_len() == 0
            && b.worker.pending_len() == 0
            && a.note_text(1) == b.note_text(1)
            && a.note_text(2) == b.note_text(2)
        {
            break;
        }
    }

    assert_eq!(
        b.note_text(1),
        a.note_text(1),
        "note 1 must match after same-seq wipe"
    );
    assert_eq!(
        b.note_text(2),
        a.note_text(2),
        "Device 2 must detect epoch change even when head.logs[1] == old seen[1] == {n}!"
    );
    assert_eq!(b.epoch, a.epoch);

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "leaked objects after same-seq wipe test");
}

/// Regression test for mid-upload bucket wipe when a device's first upload has `n == 1`:
/// 1. Device 1 creates `head { epoch: E1, logs: {1: 1} }`.
/// 2. Device 2 polls and caches `head` (`etag = Some(e1)`, `logs[2] == 0`).
/// 3. Device 2 begins uploading its first edit (`n = 1`): `PUT log/2/1` succeeds.
/// 4. Right before `PUT head`, an external wipe deletes BOTH `head` AND `log/2/1` —
///    and optionally Device 1 immediately recreates `head { epoch: E2, logs: {1: 1} }`
///    (`etag = Some(e2)`).
/// 5. Device 2's retry computes `n == 1` again! It MUST still re-PUT `log/2/1` (because
///    either `etag.is_none()` or `head.epoch` changed from `E1` to `E2`) instead of
///    publishing a dangling `head` referencing a missing `log/2/1`!
#[hegel::test(test_cases = 15)]
fn hegel_netem_mid_upload_wipe_n1_reuploads_log_no_dangling_head(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let recreate_immediately = tc.draw(gs::booleans());
    let use_aws_404 = tc.draw(gs::booleans());
    let text_a = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));
    let text_b = tc.draw(gs::text().alphabet("ghijkl🎉\n").min_size(1).max_size(30));
    let text_a2 = tc.draw(gs::text().alphabet("mnopqr✨\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    if use_aws_404 {
        bucket.set_if_match_missing_status(404);
    }

    let mut a = Device::new(1, &bucket, seed ^ 0xA1, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0xB2, 50);

    // Phase 1: Device 1 seeds E1, Device 2 caches E1 (with logs[2] == 0).
    a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(b.step(), Status::Reached);
    let epoch1 = b.epoch;
    assert_ne!(epoch1, 0);

    // Prepare a post-wipe Device 1 batch in case `recreate_immediately` is chosen.
    let recreated_doc = LoroDoc::new();
    recreated_doc.set_peer_id(10101).unwrap();
    recreated_doc.get_text("text").insert(0, &text_a2).unwrap();
    recreated_doc.commit();
    let recreated_batch = Batch(vec![(
        DocKey::Note(1),
        recreated_doc.export(ExportMode::all_updates()).unwrap(),
    )])
    .encode();

    // Phase 2: Right between B's `PUT log/2/1` and `PUT head`, wipe the bucket!
    let bucket_hook = bucket.clone();
    bucket.inject_fault(ServerFault::BeforePut {
        key_prefix: format!("{TEST_PREFIX}head"),
        hook: Arc::new(move || {
            bucket_hook.clear_objects();
            if recreate_immediately {
                let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
                let key1 = log_key(1, 1);
                let sealed_log =
                    crate::store::seal_with(&cipher, &recreated_batch, key1.as_bytes()).unwrap();
                bucket_hook.put_raw(format!("{TEST_PREFIX}{key1}"), sealed_log);

                let mut logs = Seen::new();
                logs.insert(1, 1);
                let new_head = Head {
                    epoch: epoch1.wrapping_add(1).max(1),
                    logs,
                    snapshot: None,
                };
                let head_json = serde_json::to_vec(&new_head).unwrap();
                let sealed_head =
                    crate::store::seal_with(&cipher, &head_json, b"head").unwrap();
                bucket_hook.put_raw(format!("{TEST_PREFIX}head"), sealed_head);
            }
        }),
    });

    b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));
    assert_eq!(b.step(), Status::Reached);
    // Drain any full-history re-upload queued after wipe detection.
    assert_eq!(b.step(), Status::Reached);

    // Every object referenced by `head` (including `log/2/1`!) MUST exist and decrypt cleanly.
    let head = read_head(&bucket);
    assert!(
        head.logs.get(&2).copied().unwrap_or(0) >= 1,
        "head must include device 2's upload: {head:?}"
    );
    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "bucket must have exact referenced objects (no dangling head or leaks)"
    );

    // A fresh peer MUST pull cleanly (never `Status::Failed("missing log/...")`) and observe B's edits!
    let mut c = Device::new(3, &bucket, seed ^ 0xC3, 50);
    assert_eq!(c.step(), Status::Reached);
    assert_eq!(c.note_text(2), b.note_text(2));
    assert_eq!(c.note_text(1), b.note_text(1));
}

/// Regression test: if a device uploads `log/A/(n_pre+1)` against a cached pre-wipe `head`,
/// and THEN `PUT head` fails transiently (HTTP 503/429/500) so `Worker::upload` returns `Err`,
/// the next `step()` retry MUST still remember `pending_upload_n == Some(n_pre+1)`, queue
/// `DELETE log/A/(n_pre+1)` when the post-wipe retry computes `n == 1`, and leave ZERO
/// orphaned logs in the bucket!
#[hegel::test(test_cases = 15)]
fn hegel_netem_upload_wipe_head_503_cleans_up_orphan_across_retry(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n_pre = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let transient_status = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => 503,
        1 => 429,
        _ => 500,
    };
    let post_text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0xD1, 50);

    for i in 0..n_pre {
        a.notes[&1]
            .get_text("text")
            .insert(0, &format!("pre{i};"))
            .unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }

    // Wipe bucket externally while A caches `head { logs: {1: n_pre} }`.
    bucket.clear_objects();

    // Fail `PUT head` transiently AFTER `PUT log/1/(n_pre+1)` has already landed in the wiped bucket!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status: transient_status,
    });

    a.notes[&1].get_text("text").insert(0, &post_text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Unreachable);

    // Confirm the orphan really landed in the bucket before retry.
    let orphan_key = format!("{TEST_PREFIX}{}", log_key(1, (n_pre + 1) as u64));
    assert!(
        bucket.objects().contains_key(&orphan_key),
        "expected {orphan_key} to have been uploaded before PUT head failed with {transient_status}"
    );

    // Retry MUST delete the orphan `log/1/(n_pre+1)`, drop the pre-wipe delta, and reset via poll!
    assert_eq!(a.step(), Status::Reached);
    assert!(
        !bucket.objects().contains_key(&orphan_key),
        "orphan {orphan_key} leaked after transient {transient_status} on PUT head!"
    );
    assert!(
        bucket.objects().is_empty(),
        "wiped bucket must be clean before full-history re-upload"
    );

    // Full-history re-upload commits cleanly at `log/1/1` and a fresh peer receives all pre+post edits.
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(read_head(&bucket).logs.get(&1).copied(), Some(1));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "bucket must have zero leaked objects");

    let mut b = Device::new(2, &bucket, seed ^ 0xD2, 50);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
}


/// Verifies the `pending_upload_n` (`prev > n`) invariant across an ambiguous `DropAfterCommit`
/// on `PUT head`:
/// - Without a wipe (`wipe_after_drop == false`), the retry observes `n = prev + 1` (`prev < n`)
///   and MUST NOT delete `log/1/prev` (which is live and referenced by `head`).
/// - With a wipe (`wipe_after_drop == true`), the retry observes `n = 1` (`prev > n`),
///   safely issues an idempotent DELETE for `log/1/prev`, and converges with zero leaks.
#[hegel::test(test_cases = 12)]
fn hegel_netem_upload_drop_after_commit_then_retry_or_wipe_invariant(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let wipe_after_drop = tc.draw(gs::booleans());
    let text1 = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(25));
    let text2 = tc.draw(gs::text().alphabet("ghijkl🎉\n").min_size(1).max_size(25));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0xF1, 50);

    a.notes[&1].get_text("text").insert(0, &text1).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);

    // Next upload hits DropAfterCommit on `PUT head`: server commits `{1: 2}`, client sees RST.
    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    a.notes[&1].get_text("text").insert(0, &text2).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Unreachable);
    assert_eq!(read_head(&bucket).logs.get(&1).copied(), Some(2));

    if wipe_after_drop {
        bucket.clear_objects();
    }

    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.step(), Status::Reached);

    let head = read_head(&bucket);
    if wipe_after_drop {
        assert!(head.logs.get(&1).copied().unwrap_or(0) >= 1);
    } else {
        // `log/1/2` MUST still exist because `head.logs[1] == 3` references `1..=3`!
        assert_eq!(head.logs.get(&1).copied(), Some(3));
        assert!(
            bucket
                .objects()
                .contains_key(&format!("{TEST_PREFIX}{}", log_key(1, 2))),
            "live log/1/2 must NOT be deleted when prev < n after DropAfterCommit"
        );
    }

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);

    let mut b = Device::new(2, &bucket, seed ^ 0xF2, 50);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
}

/// Regression test caught by Hegel shrinking:
/// 1. Device 1 archives a blank tab (whose `.qe` file does not exist on disk yet) and syncs.
/// 2. Device 3 pulls the workspace update first (tab is now in `archived`, with neither
///    `docs/<id>.qe` nor `archive/<id>.qe` on disk).
/// 3. Device 2 (which hadn't pulled the archive yet) concurrently edits that tab and uploads
///    a note-only batch (no workspace update).
/// 4. Device 3 pulls Device 2's note-only batch: the newly materialized `.qe` file MUST be
///    placed in `archive/<id>.qe`, NOT left stranded in `docs/<id>.qe`!
#[hegel::test(test_cases = 10)]
fn hegel_netem_concurrent_edit_after_blank_archive_lands_in_archive_dir(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));

    let mut c = CrashNetemCluster::new(seed);
    // Sync initial workspace across all 3 devices (tab 1 starts blank with no `.qe` file).
    for _ in 0..3 {
        for d in &mut c.devices {
            assert_eq!(d.step(), Status::Reached);
        }
    }

    // Device 0 archives blank tab 1 and uploads workspace; Device 2 pulls the archive.
    {
        let d0 = &mut c.devices[0];
        let tab = d0.ws_state.windows[0].tabs.remove(0);
        assert_eq!(tab.id, 1);
        d0.store.archive_doc(tab.id).unwrap();
        d0.ws_state.archived.push(crate::state::ArchivedTab {
            id: tab.id,
            archived_at: 1001,
        });
        d0.save_workspace();
        d0.enqueue_upload(DocKey::Workspace);
        let upd = d0.workspace.doc().export(ExportMode::all_updates()).unwrap();
        c.oracle_workspace.import(&[upd]).unwrap();
    }
    assert_eq!(c.devices[0].step(), Status::Reached);
    assert_eq!(c.devices[2].step(), Status::Reached);
    assert!(c.devices[2].ws_state.archived.iter().any(|t| t.id == 1));
    assert!(!c.devices[2].dir.join("docs/1.qe").exists());
    assert!(!c.devices[2].dir.join("archive/1.qe").exists());

    // Device 1 (hasn't pulled the archive yet!) concurrently edits note 1 and uploads a note-only batch.
    {
        let d1 = &mut c.devices[1];
        let doc = d1.loro_doc(DocKey::Note(1));
        doc.get_text("text").insert(0, &text).unwrap();
        doc.commit();
        d1.store
            .write_doc(1, &doc.export(ExportMode::Snapshot).unwrap())
            .unwrap();
        let upd = doc.export(ExportMode::all_updates()).unwrap();
        d1.enqueue_upload(DocKey::Note(1));
        c.oracle_notes.get(&1).unwrap().import(&upd).unwrap();
    }
    assert_eq!(c.devices[1].step(), Status::Reached);

    // Device 2 pulls Device 1's note-only batch: file MUST land in `archive/1.qe`, NOT `docs/1.qe`!
    assert_eq!(c.devices[2].step(), Status::Reached);
    assert!(
        !c.devices[2].dir.join("docs/1.qe").exists(),
        "archived tab 1 must NOT be stranded in docs/ after note-only remote update"
    );
    assert!(
        c.devices[2].dir.join("archive/1.qe").exists(),
        "archived tab 1 must exist in archive/ after note-only remote update"
    );

    c.heal_and_verify();
}

/// Regression test: S3/R2 can return HTTP `409 Conflict` (`OperationAborted`) on UNCONDITIONAL
/// `PUT log/*`, `PUT snap/*`, `GET`, or `DELETE` during concurrent operations on the same key.
/// Those MUST be treated as transient (`Status::Unreachable`) and recover cleanly rather than
/// permanently transitioning to `Status::Failed("...: HTTP 409")`!
#[hegel::test(test_cases = 12)]
fn hegel_netem_unconditional_409_conflict_on_log_and_snap_is_transient_and_recovers(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(30));
    let text_b = tc.draw(gs::text().alphabet("ghijkl🎉\n").min_size(1).max_size(30));
    let use_201 = tc.draw(gs::booleans());

    let bucket = S3Bucket::start();
    if use_201 {
        bucket.set_put_success_status(201);
    }

    let mut a = Device::new(1, &bucket, seed ^ 0x4091, 1);
    let mut b = Device::new(2, &bucket, seed ^ 0x4092, 1);
    a.link.slice_bytes.set(41);
    b.link.slice_bytes.set(41);

    // 1. Unconditional 409 on PUT log/ -> must be Unreachable (not Failed!), then recover.
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}log/"),
        status: 409,
    });
    a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Unreachable);
    assert_eq!(a.step(), Status::Reached);

    // 2. Unconditional 409 on PUT snap/ and DELETE log/ during compaction -> must recover!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}snap/"),
        status: 409,
    });
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("DELETE"),
        key_prefix: format!("{TEST_PREFIX}log/"),
        status: 409,
    });
    assert_eq!(a.step(), Status::Unreachable);
    assert_eq!(a.step(), Status::Unreachable);
    assert_eq!(a.step(), Status::Reached);
    assert!(read_head(&bucket).snapshot.is_some());

    // 3. Unconditional 409 on GET snap/ for Device 2 -> must be Unreachable, then converge!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}snap/"),
        status: 409,
    });
    assert_eq!(b.step(), Status::Unreachable);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), text_a);

    b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));
    for _ in 0..6 {
        assert_eq!(b.step(), Status::Reached);
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(a.note_text(1), b.note_text(1));
    assert_eq!(a.note_text(2), b.note_text(2));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);
}

/// Regression test: if a bucket is wiped (`E1 -> E2`), Device 2 polls `E2` and receives
/// `Event::Remote { batches, seen: {1: n}, epoch: E2 }`, and `apply_remote` FAILS on one
/// batch, persisting `epoch = E2` MUST clear pre-wipe `seen` (saving `seen = {}` rather than
/// stale `E1`'s `{1: n}`) so restarting Device 2 re-pulls all `n` batches of `E2`!
#[hegel::test(test_cases = 12)]
fn hegel_netem_wipe_with_remote_apply_failure_clears_pre_wipe_seen_for_restart(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0x771, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0x772, 50);

    // Phase 1: Sync `n` batches in E1 so B records `seen = {1: n}`, `epoch = E1`.
    for i in 0..n {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), &format!("e1-{i};")).unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.seen.get(&1).copied(), Some(n as u64));
    let epoch1 = b.epoch;
    assert_ne!(epoch1, 0);

    // Phase 2: External bucket wipe; Device 1 detects wipe and uploads `n` batches in E2
    // so `head.logs[1] == n == b.seen[1]`.
    bucket.clear_objects();
    {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), "e2-0;").unwrap();
        a.notes[&1].commit();
    }
    assert_eq!(a.step(), Status::Reached); // poll detects wipe & queues Note 1 full history
    assert_eq!(a.step(), Status::Reached); // commits log/1/1 in fresh epoch E2
    for i in 1..n {
        let t = a.notes[&2].get_text("text");
        t.insert(t.len_unicode(), &format!("e2-{i};")).unwrap();
        a.notes[&2].commit();
        a.enqueue_upload(DocKey::Note(2));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(a.uploaded, n as u64);
    let epoch2 = a.epoch;
    assert_ne!(epoch2, 0);
    assert_ne!(epoch2, epoch1);

    // Phase 3: Device 2 polls E2, receives Event::Remote with epoch2 != epoch1,
    // and mirrors `Model::sync_event` when `apply_remote` returns `false`:
    // `epoch` becomes `epoch2`, AND `seen` MUST be cleared to `{}` (not left at `{1: n}`)!
    assert_eq!(b.worker.step_once(&mut b.worker_status), Status::Reached);
    let mut saw_remote = false;
    while let Ok(event) = b.events.try_recv() {
        if let Event::Remote { batches, epoch, .. } = event {
            saw_remote = true;
            assert!(!batches.is_empty());
            assert_eq!(epoch, epoch2);
            let wiped = b.epoch != 0 && epoch != b.epoch;
            assert!(wiped);
            // Mirror fixed `Model::sync_event`: clear `seen` on wipe even if `apply_remote` fails!
            b.epoch = epoch;
            b.uploaded = 0;
            b.seen.clear();
            b.known.clear();
            b.sent.clear();
        }
    }
    assert!(saw_remote);
    assert!(b.seen.is_empty());
    assert_eq!(b.epoch, epoch2);

    // Phase 4: Device 2 restarts from persisted `(seen = {}, epoch = epoch2)` and MUST pull
    // all `n` post-wipe batches cleanly and converge with Device 1!
    b.restart();
    for _ in 0..6 {
        assert_eq!(b.step(), Status::Reached);
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(b.note_text(1), a.note_text(1));
    assert_eq!(b.note_text(2), a.note_text(2));

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected);
}

/// Regression test: if Device A's cached `head` has `logs[A] = n_pre`, the bucket is wiped and
/// recreated by B in `E2`, and A's next `PUT log/A/<n_pre+1>` hits `DropAfterCommit` (committing
/// the orphan object in `E2` before dropping TCP), A's retry MUST track `pending_upload_n = n_pre+1`,
/// refetch `head` (`E2`), upload at `n = 1`, and delete the orphaned `log/A/<n_pre+1>`.
#[hegel::test(test_cases = 12)]
fn hegel_netem_upload_put_log_drop_after_commit_post_wipe_cleans_up_orphan(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let n_pre = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let text_a_new = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b_new = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0xA01, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0xB02, 50);

    // Phase 1: A uploads `n_pre` batches in E1 so A caches `head` with `logs[1] = n_pre`.
    for i in 0..n_pre {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), &format!("pre-{i};")).unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }
    assert_eq!(a.uploaded, n_pre as u64);

    // Phase 2: External wipe; B creates E2 with `logs = {2: 1}`.
    bucket.clear_objects();
    b.notes[&2].get_text("text").insert(0, &text_b_new).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));
    assert_eq!(b.step(), Status::Reached);

    // Phase 3: A edits note 1 and uploads using its stale cached `head` (`n = n_pre + 1`).
    // `DropAfterCommit` commits `log/1/<n_pre+1>` into E2, then resets TCP before HTTP 200.
    let orphan_log = log_key(1, n_pre as u64 + 1);
    let orphan_full_key = format!("{TEST_PREFIX}{orphan_log}");
    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: orphan_full_key.clone(),
    });
    let t = a.notes[&1].get_text("text");
    t.insert(t.len_unicode(), &text_a_new).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Unreachable);
    assert!(
        bucket.objects().contains_key(&orphan_full_key),
        "DropAfterCommit must have committed the orphaned log object into the wiped bucket"
    );

    // Phase 4: Fault clears; A retries, refreshes `head` (E2), uploads at `n = 1`, deletes the
    // orphaned `log/1/<n_pre+1>`, resets for wipe, and converges with B.
    for _ in 0..6 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }
    assert_eq!(a.note_text(1), b.note_text(1));
    assert_eq!(a.note_text(2), b.note_text(2));
    assert!(a.note_text(1).contains(&text_a_new));
    assert_eq!(b.note_text(2), text_b_new);

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "bucket must have zero orphaned log objects after post-wipe PUT DropAfterCommit"
    );
}

/// Regression test: when Device A has 1..=3 queued incremental pre-wipe `Command::Upload`s
/// (exported against pre-wipe `sent` and therefore causally incomplete without pre-wipe ops)
/// and the bucket is wiped (empty or recreated with a new epoch `E2`), `Worker::upload` MUST
/// drop the pre-wipe deltas instead of publishing them into the new bucket's `head`. A peer
/// polling after EVERY SINGLE step of Device A MUST NEVER observe causally-incomplete Loro
/// updates (`status.pending.is_none()` on every poll!), and all devices MUST converge with
/// zero orphaned objects — even with `DropAfterCommit` on `PUT log`.
#[hegel::test(test_cases = 18)]
fn hegel_netem_post_wipe_never_publishes_causally_incomplete_delta_to_peer(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let wipe_mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(1));
    let n_pre = tc.draw(gs::integers::<usize>().min_value(2).max_value(4));
    let k_deltas = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
    let inject_drop_after_commit = tc.draw(gs::booleans());
    let b_post = tc.draw(gs::text().alphabet("rstuvw").min_size(1).max_size(10));

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0x711, 50);

    // Phase 1: Device A syncs `n_pre` edits on Note 1 so `sent[Note(1)]` is at counter > 0.
    for i in 0..n_pre {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), &format!("pre{i};")).unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
        assert_eq!(a.step(), Status::Reached);
    }

    // Phase 2: External bucket wipe in one of 2 modes:
    // 0 = empty (`Got::Missing`), 1 = recreated with a fresh epoch `E2`.
    bucket.clear_objects();
    let mut b_opt = None;
    if wipe_mode == 1 {
        let mut b = Device::new(2, &bucket, seed ^ 0x722, 50);
        b.notes[&2].get_text("text").insert(0, &b_post).unwrap();
        b.notes[&2].commit();
        b.enqueue_upload(DocKey::Note(2));
        assert_eq!(b.step(), Status::Reached);
        b_opt = Some(b);
    }

    // Phase 3: Before polling, Device A queues `k_deltas` incremental pre-wipe uploads on Note 1.
    // Every one of these deltas depends causally on `pre0..pre(n_pre-1)`!
    for j in 0..k_deltas {
        let t = a.notes[&1].get_text("text");
        t.insert(t.len_unicode(), &format!("delta{j};")).unwrap();
        a.notes[&1].commit();
        a.enqueue_upload(DocKey::Note(1));
    }
    assert_eq!(a.in_flight.len(), k_deltas);

    if inject_drop_after_commit {
        // Also stress `DropAfterCommit` on `PUT log/1/(n_pre+1)` right as A tries its first pre-wipe upload!
        bucket.inject_fault(ServerFault::DropAfterCommit {
            key_prefix: format!("{TEST_PREFIX}{}", log_key(1, (n_pre + 1) as u64)),
        });
    }

    // Fresh peer C polls after EVERY SINGLE step of Device A and asserts ZERO causal gaps!
    let mut c = Device::new(3, &bucket, seed ^ 0x733, 50);
    let poll_c_strict = |c: &mut Device| {
        assert_eq!(c.worker.step_once(&mut c.worker_status), Status::Reached);
        while let Ok(event) = c.events.try_recv() {
            if let Event::Remote {
                batches,
                seen,
                epoch,
                generation,
            } = event
            {
                c.generation = generation;
                if epoch != 0 {
                    c.epoch = epoch;
                }
                let mut grouped: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
                for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                    if let DocKey::Note(id) = key {
                        grouped.entry(id).or_default().push(bytes);
                    }
                }
                for (id, updates) in grouped {
                    let stored = c
                        .notes
                        .get(&id)
                        .map(|d| d.export(ExportMode::Snapshot).unwrap());
                    let fresh = LoroDoc::new();
                    fresh.set_peer_id(c.id * 100 + id).unwrap();
                    if let Some(bytes) = stored {
                        fresh.import(&bytes).unwrap();
                    }
                    let status = fresh.import_batch(&updates).expect("import note batch");
                    assert!(
                        status.pending.is_none(),
                        "peer C observed causally incomplete pre-wipe delta for note {id}: {:?} (wipe_mode={wipe_mode})",
                        status.pending
                    );
                    let persisted = fresh.export(ExportMode::Snapshot).unwrap();
                    let reloaded = LoroDoc::new();
                    reloaded.set_peer_id(c.id * 100 + id).unwrap();
                    reloaded.import(&persisted).unwrap();
                    c.notes.insert(id, reloaded);
                }
                c.seen = seen;
            }
        }
    };

    for _ in 0..8 {
        let _ = a.step();
        poll_c_strict(&mut c);
        if a.worker.pending_len() == 0 && a.in_flight.is_empty() && c.note_text(1) == a.note_text(1) {
            break;
        }
    }

    assert!(
        a.in_flight.is_empty(),
        "every dropped or committed upload must pop in_flight 1-to-1"
    );
    assert_eq!(c.note_text(1), a.note_text(1));
    assert!(c.note_text(1).contains("pre0;"));
    assert!(c.note_text(1).contains(&format!("delta{};", k_deltas - 1)));
    if wipe_mode != 0 {
        assert_eq!(a.note_text(2), b_post);
        assert_eq!(c.note_text(2), b_post);
    }
    if let Some(mut b) = b_opt {
        assert_eq!(b.step(), Status::Reached);
        assert_eq!(b.note_text(1), a.note_text(1));
        assert_eq!(b.note_text(2), b_post);
    }

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "bucket must have zero orphaned objects after pre-wipe delta drop"
    );
}

/// Regression test: S3 `404 <Code>NoSuchBucket</Code>` (misspelled or deleted bucket)
/// must be reported as `Status::Failed` on `GET`, `PUT` (including `PUT If-Match`), and
/// `DELETE`, rather than looking like an empty bucket (`Got::Missing`), wiping a synced
/// device's local sync state (`epoch`/`seen`/`uploaded`), or looping on CAS retries.
#[hegel::test(test_cases = 15)]
fn hegel_netem_s3_404_no_such_bucket_fails_and_preserves_sync_state(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let queue_local_edit = tc.draw(gs::booleans());
    let trigger_mid_put_head = tc.draw(gs::booleans());
    let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(6));
    let slice_bytes = tc.draw(gs::integers::<usize>().min_value(0).max_value(128));
    let text_a = tc.draw(
        gs::text()
            .alphabet("abc123 \n🦀")
            .min_size(1)
            .max_size(32),
    );
    let text_b = tc.draw(
        gs::text()
            .alphabet("def456 \n✨")
            .min_size(1)
            .max_size(32),
    );
    let text_a2 = tc.draw(
        gs::text()
            .alphabet("xyz789!")
            .min_size(1)
            .max_size(24),
    );

    let bucket = S3Bucket::start();

    // 1. Fresh device polling a nonexistent bucket must fail, never report Up to Date.
    bucket.set_no_such_bucket(true);
    let mut fresh = Device::new(9, &bucket, seed ^ 0x999, 50);
    if delay_ms > 0 {
        fresh.link.delay.set(Duration::from_millis(delay_ms));
    }
    if slice_bytes > 0 {
        fresh.link.slice_bytes.set(slice_bytes);
    }
    match fresh.step() {
        Status::Failed(msg) => assert!(
            msg.contains("does not exist"),
            "expected NoSuchBucket failure message, got: {msg}"
        ),
        other => panic!("fresh device polling nonexistent bucket must fail, got {other:?}"),
    }

    // 2. Bucket exists: Devices A and B sync normally and establish epoch + seen + uploaded.
    bucket.set_no_such_bucket(false);
    let mut a = Device::new(1, &bucket, seed ^ 0x111, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0x222, 50);
    if delay_ms > 0 {
        a.link.delay.set(Duration::from_millis(delay_ms));
    }
    if slice_bytes > 0 {
        a.link.slice_bytes.set(slice_bytes);
    }

    let append_note = |dev: &mut Device, note_id: u64, text: &str| {
        let t = dev.notes[&note_id].get_text("text");
        t.insert(t.len_unicode(), text).unwrap();
        dev.notes[&note_id].commit();
        dev.enqueue_upload(DocKey::Note(note_id));
    };

    append_note(&mut a, 1, &text_a);
    assert_eq!(a.step(), Status::Reached);
    append_note(&mut b, 2, &text_b);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(a.step(), Status::Reached);
    assert_ne!(a.epoch, 0);
    assert_eq!(a.uploaded, 1);
    assert_eq!(a.note_text(2), text_b);

    let saved_epoch = a.epoch;
    let saved_seen = a.seen.clone();
    let saved_uploaded = a.uploaded;
    let saved_generation = a.generation;

    // 3. Bucket disappears (`404 NoSuchBucket`): either immediately or right before `PUT head`
    //    (exercising the `Cond::IfMatch` 404 branch!).
    if trigger_mid_put_head {
        append_note(&mut a, 1, &text_a2);
        let bucket_clone = bucket.clone();
        bucket.inject_fault(ServerFault::BeforePut {
            key_prefix: format!("{TEST_PREFIX}head"),
            hook: Arc::new(move || bucket_clone.set_no_such_bucket(true)),
        });
    } else {
        bucket.set_no_such_bucket(true);
        if queue_local_edit {
            append_note(&mut a, 1, &text_a2);
        }
    }

    match a.step() {
        Status::Failed(msg) => assert!(
            msg.contains("does not exist"),
            "expected NoSuchBucket error on synced device, got: {msg}"
        ),
        other => panic!("synced device hitting NoSuchBucket must fail, got {other:?}"),
    }

    // Sync state MUST be preserved intact — never treated as an empty bucket wipe!
    assert_eq!(a.epoch, saved_epoch, "NoSuchBucket must not wipe epoch");
    assert_eq!(a.seen, saved_seen, "NoSuchBucket must not wipe seen");
    assert_eq!(a.uploaded, saved_uploaded, "NoSuchBucket must not wipe uploaded");
    assert_eq!(
        a.generation, saved_generation,
        "NoSuchBucket must not bump generation"
    );

    // 4. Bucket is restored: A recovers cleanly, flushes any queued edit, and converges with B.
    bucket.set_no_such_bucket(false);
    for _ in 0..4 {
        let status = a.step();
        assert_eq!(status, Status::Reached);
        if a.worker.pending_len() == 0 && a.in_flight.is_empty() {
            break;
        }
    }
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
    assert_eq!(a.note_text(2), text_b);
    if trigger_mid_put_head || queue_local_edit {
        assert_eq!(b.note_text(1), format!("{text_a}{text_a2}"));
    }
}

/// Regression test: if a remote batch contains causally-incomplete Loro updates
/// (`ImportStatus.pending.is_some()`, e.g. from a legacy peer), `apply_to_stored_note`
/// and `Workspace::import` must report `has_pending == true` so `Model::apply_remote`
/// freezes `state.seen` on disk and cancels snapshot compaction. Once the missing base
/// update arrives and the device restarts from its frozen `sync.qe`, it re-pulls both
/// logs together and converges with zero data loss!
#[hegel::test(test_cases = 15)]
fn hegel_netem_pending_causal_update_freezes_seen_and_blocks_compaction_until_restart(
    tc: TestCase,
) {
    let seed = tc.draw(gs::integers::<u64>());
    let include_workspace_gap = tc.draw(gs::booleans());
    let base_text = tc.draw(
        gs::text()
            .alphabet("abc123 \n")
            .min_size(1)
            .max_size(32),
    );
    let child_text = tc.draw(
        gs::text()
            .alphabet("xyz789!🦀")
            .min_size(1)
            .max_size(32),
    );

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    // Build a causally dependent pair of note updates: `base_upd` (vv 0..base) and
    // `child_upd` (vv base..child) which depends causally on `base_upd`.
    let note_src = LoroDoc::new();
    note_src.set_peer_id(101).unwrap();
    note_src.get_text("text").insert(0, &base_text).unwrap();
    note_src.commit();
    let base_vv = note_src.oplog_vv();
    let base_note_upd = note_src.export(ExportMode::all_updates()).unwrap();

    let base_len = note_src.get_text("text").len_unicode();
    note_src
        .get_text("text")
        .insert(base_len, &child_text)
        .unwrap();
    note_src.commit();
    let child_note_upd = note_src.export(ExportMode::updates(&base_vv)).unwrap();
    let expected_note = note_src.get_text("text").to_string();

    // Optionally also build a causally dependent pair of Workspace updates.
    let (base_ws_upd, child_ws_upd, expected_tabs) = if include_workspace_gap {
        let mut ws_src = Workspace::load(None).unwrap();
        let mut st = State::default();
        st.windows.push(WindowState {
            id: 10,
            tabs: vec![TabState {
                id: 1,
                ..TabState::default()
            }],
            active_tab: 0,
            open: true,
            bounds: None,
            last_activated: 1,
        });
        ws_src.update(&st).unwrap();
        let ws_base_vv = ws_src.doc().oplog_vv();
        let ws_base = ws_src.doc().export(ExportMode::all_updates()).unwrap();

        st.windows[0].tabs.push(TabState {
            id: 2,
            ..TabState::default()
        });
        ws_src.update(&st).unwrap();
        let ws_child = ws_src
            .doc()
            .export(ExportMode::updates(&ws_base_vv))
            .unwrap();
        (Some(ws_base), Some(ws_child), vec![1u64, 2u64])
    } else {
        (None, None, Vec::new())
    };

    // Legacy peer 1 publishes ONLY the causally-incomplete `child` updates in `log/1/1`.
    let mut batch1 = Batch::default();
    batch1.0.push((DocKey::Note(1), child_note_upd));
    if let Some(ws_child) = child_ws_upd {
        batch1.0.push((DocKey::Workspace, ws_child));
    }
    let key1 = log_key(1, 1);
    let sealed1 = seal_with(&cipher, &batch1.encode(), key1.as_bytes()).unwrap();
    bucket.put_raw(format!("{TEST_PREFIX}{key1}"), sealed1);

    let head1 = Head {
        epoch: 777,
        snapshot: None,
        logs: BTreeMap::from([(1, 1)]),
    };
    let head1_bytes = serde_json::to_vec(&head1).unwrap();
    bucket.put_raw(
        format!("{TEST_PREFIX}head"),
        seal_with(&cipher, &head1_bytes, b"head").unwrap(),
    );

    // Device 2 (with real Store + Workspace + snapshot_after = 1) polls the bucket.
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-pending-causal-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), TEST_KEY).unwrap();
    let mut workspace = Workspace::load(None).unwrap();
    let link = bucket.new_netem_link(seed ^ 0x555);
    let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
    let mut persisted_seen: Seen = BTreeMap::new();
    let mut remote_apply_failed = false;

    let (tx, mut rx) = mpsc::unbounded();
    let mut worker = Worker::new_for_test(
        &code,
        2,
        persisted_seen.clone(),
        0,
        0,
        tx,
        1,
        Duration::from_secs(2),
    )
    .unwrap();
    let mut status = None;
    assert_eq!(worker.step_once(&mut status), Status::Reached);

    let mut saw_pending = false;
    let mut cancelled_snapshot = false;
    while let Ok(event) = rx.try_recv() {
        match event {
            Event::Remote { batches, seen, .. } => {
                let mut all_ok = true;
                let mut ws_updates = Vec::new();
                let mut note_updates: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
                for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                    match key {
                        DocKey::Workspace => ws_updates.push(bytes),
                        DocKey::Note(id) => note_updates.entry(id).or_default().push(bytes),
                    }
                }
                for (id, updates) in note_updates {
                    let (_range, has_pending) =
                        crate::model::apply_to_stored_note(&store, id, &updates).unwrap();
                    if has_pending {
                        saw_pending = true;
                        all_ok = false;
                    }
                }
                if !ws_updates.is_empty() {
                    let (_range, has_pending) = workspace.import(&ws_updates).unwrap();
                    if has_pending {
                        saw_pending = true;
                        all_ok = false;
                    }
                }
                if !all_ok {
                    remote_apply_failed = true;
                } else if !remote_apply_failed {
                    persisted_seen = seen;
                }
            }
            Event::WantSnapshot => {
                assert!(
                    remote_apply_failed,
                    "WantSnapshot must observe remote_apply_failed == true"
                );
                worker.push_command(Command::CancelSnapshot { generation: 0 });
                cancelled_snapshot = true;
            }
            _ => {}
        }
    }

    assert!(saw_pending, "causally incomplete batch must report has_pending == true");
    assert!(remote_apply_failed);
    assert!(
        persisted_seen.is_empty(),
        "persisted seen must stay frozen on pending causal update, got {persisted_seen:?}"
    );

    // Device 2 uploads a local edit on Note 2, pushing backlog >= snapshot_after (= 1)
    // so Worker::upload emits `Event::WantSnapshot`. Because `remote_apply_failed` is true,
    // Device 2 MUST send `Command::CancelSnapshot` instead of compacting away `log/1/1`!
    let note2 = LoroDoc::new();
    note2.set_peer_id(202).unwrap();
    note2.get_text("text").insert(0, "local-edit").unwrap();
    note2.commit();
    let note2_upd = note2.export(ExportMode::all_updates()).unwrap();
    worker.push_command(Command::Upload {
        batch: Batch(vec![(DocKey::Note(2), note2_upd)]),
        generation: 0,
    });
    assert_eq!(worker.step_once(&mut status), Status::Reached);
    while let Ok(event) = rx.try_recv() {
        if matches!(event, Event::WantSnapshot) {
            assert!(
                remote_apply_failed,
                "WantSnapshot must observe remote_apply_failed == true"
            );
            worker.push_command(Command::CancelSnapshot { generation: 0 });
            cancelled_snapshot = true;
        }
    }
    assert!(cancelled_snapshot, "compaction must be cancelled while pending");
    // Step worker to process CancelSnapshot and verify log/1/1 was NOT compacted/deleted!
    assert_eq!(worker.step_once(&mut status), Status::Reached);
    assert!(
        bucket.objects().contains_key(&format!("{TEST_PREFIX}{key1}")),
        "log/1/1 must remain in bucket after cancelled compaction"
    );

    // Now the missing causal base arrives in `log/1/2`!
    let mut batch2 = Batch::default();
    batch2.0.push((DocKey::Note(1), base_note_upd));
    if let Some(ws_base) = base_ws_upd {
        batch2.0.push((DocKey::Workspace, ws_base));
    }
    let key2 = log_key(1, 2);
    let sealed2 = seal_with(&cipher, &batch2.encode(), key2.as_bytes()).unwrap();
    bucket.put_raw(format!("{TEST_PREFIX}{key2}"), sealed2);

    let head2 = Head {
        epoch: 777,
        snapshot: None,
        logs: BTreeMap::from([(1, 2)]),
    };
    let head2_bytes = serde_json::to_vec(&head2).unwrap();
    bucket.put_raw(
        format!("{TEST_PREFIX}head"),
        seal_with(&cipher, &head2_bytes, b"head").unwrap(),
    );

    // Restart Device 2 from its frozen `persisted_seen`: it re-pulls `log/1/1` + `log/1/2`
    // together, merges both cleanly with zero pending ops, and recovers ALL data!
    let (tx2, mut rx2) = mpsc::unbounded();
    let mut worker2 = Worker::new_for_test(
        &code,
        2,
        persisted_seen.clone(),
        0,
        777,
        tx2,
        50,
        Duration::from_secs(2),
    )
    .unwrap();
    let mut status2 = None;
    assert_eq!(worker2.step_once(&mut status2), Status::Reached);

    let mut applied_cleanly = false;
    while let Ok(event) = rx2.try_recv() {
        if let Event::Remote { batches, seen, .. } = event {
            let mut ws_updates = Vec::new();
            let mut note_updates: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
            for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                match key {
                    DocKey::Workspace => ws_updates.push(bytes),
                    DocKey::Note(id) => note_updates.entry(id).or_default().push(bytes),
                }
            }
            for (id, updates) in note_updates {
                let (_range, has_pending) =
                    crate::model::apply_to_stored_note(&store, id, &updates).unwrap();
                assert!(!has_pending, "note {id} must resolve all pending updates on restart");
            }
            if !ws_updates.is_empty() {
                let (_range, has_pending) = workspace.import(&ws_updates).unwrap();
                assert!(!has_pending, "workspace must resolve all pending updates on restart");
            }
            persisted_seen = seen;
            applied_cleanly = true;
        }
    }

    assert!(applied_cleanly);
    assert_eq!(persisted_seen, BTreeMap::from([(1, 2)]));

    let stored_note = LoroDoc::new();
    stored_note.import(&store.read_doc(1).unwrap().unwrap()).unwrap();
    assert_eq!(
        stored_note.get_text("text").to_string(),
        expected_note,
        "restarted device must recover BOTH base and previously-pending child text"
    );

    if include_workspace_gap {
        let projected = workspace.project(State::default());
        assert_eq!(projected.windows.len(), 1);
        let tabs: Vec<u64> = projected.windows[0].tabs.iter().map(|t| t.id).collect();
        assert_eq!(
            tabs, expected_tabs,
            "restarted device must recover BOTH base and previously-pending workspace tabs"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression test: a mid-stream network drop (TCP RST) while reading a `404` response body
/// (on `GET head` or `PUT head If-Match`) MUST surface as transient `Status::Unreachable`,
/// NEVER silently fall through as `Got::Missing` and trigger a false external bucket wipe!
#[hegel::test(test_cases = 15)]
fn hegel_netem_truncated_404_body_is_transient_not_false_wipe(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let fault_on_put_head = tc.draw(gs::booleans());
    let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(5));
    let slice_bytes = tc.draw(gs::integers::<usize>().min_value(0).max_value(64));
    let text_a = tc.draw(
        gs::text()
            .alphabet("abc123 \n")
            .min_size(1)
            .max_size(32),
    );
    let text_b = tc.draw(
        gs::text()
            .alphabet("xyz789!🦀")
            .min_size(1)
            .max_size(32),
    );
    let text_a2 = tc.draw(
        gs::text()
            .alphabet("def456")
            .min_size(1)
            .max_size(24),
    );

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed ^ 0x404a, 50);
    let mut b = Device::new(2, &bucket, seed ^ 0x404b, 50);
    if delay_ms > 0 {
        a.link.delay.set(Duration::from_millis(delay_ms));
    }
    if slice_bytes > 0 {
        a.link.slice_bytes.set(slice_bytes);
    }

    let append_note = |dev: &mut Device, note_id: u64, s: &str| {
        let doc = dev.notes.get(&note_id).unwrap();
        let len = doc.get_text("text").len_unicode();
        doc.get_text("text").insert(len, s).unwrap();
        doc.commit();
        dev.enqueue_upload(DocKey::Note(note_id));
    };

    append_note(&mut a, 1, &text_a);
    assert_eq!(a.step(), Status::Reached);
    append_note(&mut b, 2, &text_b);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(a.step(), Status::Reached);

    let saved_epoch = a.epoch;
    let saved_seen = a.seen.clone();
    let saved_uploaded = a.uploaded;
    let saved_generation = a.generation;
    assert_ne!(saved_epoch, 0);
    assert_eq!(saved_uploaded, 1);

    if fault_on_put_head {
        append_note(&mut a, 1, &text_a2);
        bucket.inject_fault(ServerFault::Truncate404Body {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
        });
    } else {
        bucket.inject_fault(ServerFault::Truncate404Body {
            method: Some("GET"),
            key_prefix: format!("{TEST_PREFIX}head"),
        });
    }

    assert_eq!(
        a.step(),
        Status::Unreachable,
        "truncated 404 body must be treated as transient Unreachable, never Got::Missing or Failed"
    );
    assert_eq!(a.epoch, saved_epoch, "truncated 404 must not reset epoch");
    assert_eq!(a.seen, saved_seen, "truncated 404 must not reset seen");
    assert_eq!(
        a.uploaded, saved_uploaded,
        "truncated 404 must not reset uploaded"
    );
    assert_eq!(
        a.generation, saved_generation,
        "truncated 404 must not bump wipe generation"
    );

    // Next step succeeds cleanly with zero wipe/re-upload storm and exact convergence.
    assert_eq!(a.step(), Status::Reached);
    assert_eq!(a.epoch, saved_epoch);
    assert_eq!(a.generation, saved_generation);
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(b.note_text(1), a.note_text(1));
    assert_eq!(a.note_text(2), text_b);
    if fault_on_put_head {
        assert_eq!(a.uploaded, 2);
        assert_eq!(b.note_text(1), format!("{text_a}{text_a2}"));
    } else {
        assert_eq!(a.uploaded, 1);
    }
}


/// Property test under `tokio-netem`: a malformed `head` carrying an unsafe `snapshot.key`
/// (`""`, `"head"`, `"../..."`, `"snap/.."`, `"snap/a/b"`, `"log/..."`) is rejected on decode
/// during both `poll()` and `snapshot()`, returning `Status::Failed` without issuing any
/// `GET` or `DELETE` against `head`, the bucket root, or objects outside `snap/`.
#[hegel::test(test_cases = 12)]
fn hegel_netem_malformed_head_snapshot_key_never_deletes_head_or_bucket(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bad_keys = [
        "",
        "head",
        "../other-bucket/victim",
        "snap/",
        "snap/..",
        "snap/a/b",
        "log/0000000000000002/1",
    ];
    let bad_key = bad_keys[tc.draw(gs::integers::<usize>().min_value(0).max_value(bad_keys.len() - 1))];

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    // Use empty prefix so `snapshot.key == ""` would target the bucket root itself if unvalidated.
    let link = bucket.new_netem_link(seed);
    let code = link.sync_code(TEST_BUCKET, "", TEST_KEY);

    let head = Head {
        epoch: 100,
        logs: BTreeMap::from([(1, 1), (2, 2)]),
        snapshot: Some(crate::bucket::Snapshot {
            key: bad_key.into(),
            covers: BTreeMap::from([(2, 1)]),
        }),
    };
    let head_sealed = seal_with(&cipher, &serde_json::to_vec(&head).unwrap(), b"head").unwrap();
    let victim_key = "log/0000000000000002/1".to_string();
    let victim_bytes = b"must-not-be-deleted".to_vec();
    bucket.put_raw("head".into(), head_sealed);
    bucket.put_raw(victim_key.clone(), victim_bytes.clone());

    let (tx, _rx) = mpsc::unbounded();
    let mut worker = Worker::new_for_test(
        &code,
        1,
        Seen::new(),
        100,
        1,
        tx,
        50,
        Duration::from_secs(2),
    )
    .unwrap();
    let mut status = None;

    // 1. Polling a malformed head must fail permanently and leave bucket untouched.
    assert!(
        matches!(worker.step_once(&mut status), Status::Failed(_)),
        "poll on malformed snapshot key {bad_key:?} must report Status::Failed"
    );

    // 2. Snapshot compaction over a malformed head must ALSO fail before deleting `old.key`.
    worker.push_command(Command::Snapshot {
        batch: Batch(vec![(DocKey::Workspace, b"snap".to_vec())]),
        covers: BTreeMap::from([(1, 1), (2, 2)]),
        epoch: 100,
        generation: 0,
    });
    assert!(
        matches!(worker.step_once(&mut status), Status::Failed(_)),
        "snapshot over malformed snapshot key {bad_key:?} must report Status::Failed"
    );

    let objects = bucket.objects();
    assert!(
        objects.contains_key("head"),
        "head must never be deleted by malformed snapshot key {bad_key:?}"
    );
    assert_eq!(
        objects.get(&victim_key).map(|o| o.body.as_slice()),
        Some(victim_bytes.as_slice()),
        "victim object must remain untouched"
    );
    assert_eq!(
        objects.len(),
        2,
        "no unexpected objects should have been uploaded or deleted"
    );
}

/// Property test under `tokio-netem`: `u64::MAX` sequence numbers in `head.logs` and
/// `head.snapshot.covers` never panic or wrap to `0` during `upload()` (sequence increment,
/// backlog summation) or `snapshot()` (covered-log deletion range).
#[hegel::test(test_cases = 8)]
fn hegel_netem_u64_max_sequence_and_backlog_never_overflow(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let bucket_a = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let link_a = bucket_a.new_netem_link(seed);
    let code_a = link_a.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);

    // Case A: device 1 is already at u64::MAX in head -> upload must fail cleanly without panic
    // or wrapping to log/<dev>/0.
    let overflow_head = Head {
        epoch: 55,
        logs: BTreeMap::from([(1, u64::MAX)]),
        snapshot: None,
    };
    bucket_a.put_raw(
        format!("{TEST_PREFIX}head"),
        seal_with(&cipher, &serde_json::to_vec(&overflow_head).unwrap(), b"head").unwrap(),
    );
    let (tx, _rx) = mpsc::unbounded();
    let mut worker_a = Worker::new_for_test(
        &code_a,
        1,
        Seen::new(),
        55,
        u64::MAX,
        tx,
        50,
        Duration::from_secs(2),
    )
    .unwrap();
    let mut status_a = None;
    worker_a.push_command(Command::Upload {
        batch: Batch(vec![(DocKey::Note(1), b"x".to_vec())]),
        generation: 0,
    });
    assert!(
        matches!(worker_a.step_once(&mut status_a), Status::Failed(_)),
        "uploading past u64::MAX must fail cleanly instead of panicking or wrapping"
    );
    assert!(
        !bucket_a
            .objects()
            .contains_key(&format!("{TEST_PREFIX}{}", log_key(1, 0))),
        "sequence must never wrap to log/<dev>/0"
    );

    // Case B + C: peers 2 and 3 have huge uncovered sequences whose sum exceeds u64::MAX, AND
    // peer 2 is already covered up to u64::MAX in the existing snapshot. Device 1 uploads
    // batch 1 (testing saturating backlog -> WantSnapshot) and then commits a new snapshot
    // covering `{1: 1, 2: u64::MAX}` (testing overflow-safe `queue_log_deletes` when `prev == u64::MAX`).
    let bucket = S3Bucket::start();
    let link = bucket.new_netem_link(seed ^ 0x42);
    let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
    let existing_snap = Batch(vec![(DocKey::Workspace, b"old-snap".to_vec())]);
    bucket.put_raw(
        format!("{TEST_PREFIX}snap/old1"),
        seal_with(&cipher, &existing_snap.encode(), b"snap/old1").unwrap(),
    );
    let huge_head = Head {
        epoch: 77,
        logs: BTreeMap::from([
            (2, u64::MAX),
            (3, u64::MAX - 5),
            (4, u64::MAX - 10),
        ]),
        snapshot: Some(crate::bucket::Snapshot {
            key: "snap/old1".into(),
            covers: BTreeMap::from([(2, u64::MAX)]),
        }),
    };
    bucket.put_raw(
        format!("{TEST_PREFIX}head"),
        seal_with(&cipher, &serde_json::to_vec(&huge_head).unwrap(), b"head").unwrap(),
    );

    let (tx_b, mut rx_b) = mpsc::unbounded();
    let mut worker_b = Worker::new_for_test(
        &code,
        1,
        BTreeMap::from([(2, u64::MAX), (3, u64::MAX - 5), (4, u64::MAX - 10)]),
        77,
        0,
        tx_b,
        50,
        Duration::from_secs(2),
    )
    .unwrap();
    let mut status_b = None;
    worker_b.push_command(Command::Upload {
        batch: Batch(vec![(DocKey::Note(1), b"hello".to_vec())]),
        generation: 0,
    });
    assert_eq!(worker_b.step_once(&mut status_b), Status::Reached);
    let mut saw_want_snapshot = false;
    while let Ok(ev) = rx_b.try_recv() {
        if matches!(ev, Event::WantSnapshot) {
            saw_want_snapshot = true;
        }
    }
    assert!(
        saw_want_snapshot,
        "saturating backlog exceeding u64::MAX must still trigger WantSnapshot"
    );

    // Commit a snapshot whose covers includes `(2, u64::MAX)` where `old_covers[2] == u64::MAX`.
    worker_b.push_command(Command::Snapshot {
        batch: Batch(vec![(DocKey::Note(1), b"snap-hello".to_vec())]),
        covers: BTreeMap::from([(1, 1), (2, u64::MAX)]),
        epoch: 77,
        generation: 0,
    });
    assert_eq!(worker_b.step_once(&mut status_b), Status::Reached);

    // Verify `snap/old1` and `log/<1>/1` were deleted cleanly and the new snapshot is live.
    let objs = bucket.objects();
    assert!(!objs.contains_key(&format!("{TEST_PREFIX}snap/old1")));
    assert!(!objs.contains_key(&format!("{TEST_PREFIX}{}", log_key(1, 1))));
    let head_now: Head = serde_json::from_slice(
        &open_with(
            &cipher,
            &objs.get(&format!("{TEST_PREFIX}head")).unwrap().body,
            b"head",
        )
        .unwrap(),
    )
    .unwrap();
    let snap_now = head_now.snapshot.expect("new snapshot committed");
    assert_ne!(snap_now.key, "snap/old1");
    assert_eq!(snap_now.covers.get(&1), Some(&1));
    assert_eq!(snap_now.covers.get(&2), Some(&u64::MAX));
    assert!(objs.contains_key(&format!("{TEST_PREFIX}{}", snap_now.key)));
}

/// Property test under `tokio-netem`: when a snapshot commits and `drain_deletes` fails
/// mid-way (leaving pre-wipe `log/<peer>/<k>` entries in `Worker::to_delete`), and the
/// bucket is wiped and repopulated by the peer before the worker retries, retrying
/// `flush()` MUST NOT delete the peer's live post-wipe logs that share the same
/// deterministic `log/<peer>/<k>` keys.
#[hegel::test(test_cases = 16)]
fn hegel_netem_retried_delete_after_wipe_never_deletes_post_wipe_logs(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let pre_batches = tc.draw(gs::integers::<usize>().min_value(2).max_value(4));
    let post_batches = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
    let text_a = tc.draw(
        gs::text()
            .alphabet("abcdef0123")
            .min_size(1)
            .max_size(24),
    );

    let bucket = S3Bucket::start();

    // Set up Device 1 (compactor) and Device 2 (peer). Use high `snapshot_after` so we
    // control the exact step when Device 1 compacts and hits the DELETE 503.
    let mut dev1 = Device::new(1, &bucket, seed ^ 0x1111, 50);
    let mut dev2 = Device::new(2, &bucket, seed ^ 0x2222, 50);

    // Populate pre-wipe batches from both devices.
    {
        let doc = dev1.notes.get(&1).unwrap();
        doc.get_text("text").insert(0, &text_a).unwrap();
        doc.commit();
    }
    dev1.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev1.step(), Status::Reached);

    for i in 0..pre_batches {
        {
            let doc = dev2.notes.get(&2).unwrap();
            let pos = doc.get_text("text").len_unicode();
            doc.get_text("text").insert(pos, &format!("-{i}")).unwrap();
            doc.commit();
        }
        dev2.enqueue_upload(DocKey::Note(2));
        assert_eq!(dev2.step(), Status::Reached);
    }

    // Device 1 polls Device 2's batches, then compacts them into a snapshot.
    assert_eq!(dev1.step(), Status::Reached);
    assert_eq!(dev1.note_text(2), dev2.note_text(2));

    // Inject a 503 on the first DELETE of Device 2's covered logs so `drain_deletes`
    // fails mid-way after `replace_head` commits the snapshot!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("DELETE"),
        key_prefix: format!("{TEST_PREFIX}{}", log_key(2, 1)),
        status: 503,
    });
    dev1.enqueue_snapshot();
    assert_eq!(
        dev1.step(),
        Status::Unreachable,
        "DELETE 503 must leave pre-wipe log/<2>/* entries queued in Worker::to_delete"
    );
    assert!(
        dev1.worker.pending_len() >= pre_batches,
        "pre-wipe deletes must still be queued in Worker::to_delete"
    );
    bucket.clear_faults();

    // Now wipe the bucket externally while Device 1 is offline!
    for key in bucket.objects().into_keys().collect::<Vec<_>>() {
        bucket.remove_raw(&key);
    }

    // Device 2 detects the wipe and re-uploads live post-wipe logs at `log/2/1..=post_batches`!
    assert_eq!(dev2.step(), Status::Reached);
    for i in 0..post_batches {
        {
            let doc = dev2.notes.get(&2).unwrap();
            let pos = doc.get_text("text").len_unicode();
            doc.get_text("text")
                .insert(pos, &format!("-post-{i}"))
                .unwrap();
            doc.commit();
        }
        dev2.enqueue_upload(DocKey::Note(2));
        assert_eq!(dev2.step(), Status::Reached);
    }

    let post_wipe_log1 = format!("{TEST_PREFIX}{}", log_key(2, 1));
    assert!(
        bucket.objects().contains_key(&post_wipe_log1),
        "post-wipe log/2/1 must exist before Device 1 reconnects"
    );

    // Device 1 reconnects! Its `flush()` retries `drain_deletes(true)`, which MUST detect
    // the wipe/uncovered head and drop pre-wipe `CoveredLog` entries WITHOUT deleting `log/2/*`.
    assert_eq!(
        dev1.step(),
        Status::Reached,
        "Device 1 must recover cleanly instead of deleting post-wipe logs and failing with missing object"
    );
    assert!(
        bucket.objects().contains_key(&post_wipe_log1),
        "Device 1 must NEVER delete Device 2's live post-wipe log/2/1!"
    );

    // Finish bidirectional convergence after wipe.
    for _ in 0..4 {
        assert_eq!(dev1.step(), Status::Reached);
        assert_eq!(dev2.step(), Status::Reached);
    }
    assert_eq!(dev1.note_text(1), dev2.note_text(1));
    assert_eq!(dev1.note_text(2), dev2.note_text(2));
    assert!(dev1.note_text(1).contains(&text_a));
    assert!(dev2.note_text(1).contains(&text_a));
    assert!(dev1.note_text(2).contains("-post-0"));
}

/// Regression test: a rogue/proxy HTTP `304 Not Modified` on an *unconditional* `GET head`
/// (e.g. after a restart when `Worker::head` is `None` and no `If-None-Match` was sent)
/// must fail cleanly (`Status::Failed`) rather than being misread as `Got::Missing` / a
/// false bucket wipe, must preserve `seen`/`epoch`/`uploaded`, and must converge cleanly
/// once the bucket responds normally again.
#[hegel::test(test_cases = 15)]
fn hegel_netem_unconditional_304_not_modified_fails_without_false_wipe(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));
    let text_b2 = tc.draw(gs::text().alphabet("mnopqr").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0x304A, 50);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0x304B, 50);

    // Phase 1: Both devices sync normally in a non-zero epoch.
    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_b.step(), Status::Reached);

    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);

    let saved_epoch = dev_a.epoch;
    let saved_uploaded = dev_a.uploaded;
    let saved_seen = dev_a.seen.clone();
    assert_ne!(saved_epoch, 0);

    // Phase 2: Restart Device A so its cached `Worker::head` is `None` (unconditional GET head),
    // and inject a bogus HTTP 304 on `GET head`.
    let test_upload = tc.draw(gs::booleans());
    dev_a.restart();
    let prev_gen = dev_a.generation;
    if test_upload {
        let doc = dev_a.notes.get(&3).unwrap();
        doc.get_text("text").insert(0, "local-edit").unwrap();
        doc.commit();
        dev_a.enqueue_upload(DocKey::Note(3));
    }
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status: 304,
    });

    let status = dev_a.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "unconditional 304 on GET head must fail, not silently treat head as missing; got {status:?}"
    );
    assert_eq!(
        dev_a.generation, prev_gen,
        "unconditional 304 must NOT trigger a false bucket wipe"
    );
    assert_eq!(dev_a.epoch, saved_epoch);
    assert_eq!(dev_a.uploaded, saved_uploaded);
    assert_eq!(dev_a.seen, saved_seen);

    // Phase 3: Device B writes another update; Device A recovers on next poll and converges.
    {
        let doc = dev_b.notes.get(&2).unwrap();
        let pos = doc.get_text("text").len_unicode();
        doc.get_text("text").insert(pos, &text_b2).unwrap();
        doc.commit();
    }
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.generation, prev_gen);
    assert_eq!(dev_a.note_text(1), dev_b.note_text(1));
    assert_eq!(dev_a.note_text(2), dev_b.note_text(2));
    assert_eq!(dev_a.note_text(3), dev_b.note_text(3));
}

/// Regression test: HTTP `412 Precondition Failed` on an *unconditional* `PUT` (`log/...`
/// or `snap/...` with `Cond::None`) must fail cleanly rather than returning `Ok(None)`.
/// Previously, `Remote::put` mapped any `412` to `Ok(None)` and callers ignored the return
/// value, committing `head` pointing to a non-existent log or snapshot (and deleting covered
/// logs in the snapshot case!).
#[hegel::test(test_cases = 16)]
fn hegel_netem_unconditional_412_on_log_and_snap_fails_without_dangling_head(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a1 = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_a2 = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("mnopqr").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    // snapshot_after = 2 so the 2nd batch triggers compaction.
    let mut dev_a = Device::new(1, &bucket, seed ^ 0x412A, 2);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0x412B, 50);

    // Phase 1: Inject a rogue HTTP 412 on unconditional `PUT log/0000000000000001/1`.
    dev_a.notes[&1].get_text("text").insert(0, &text_a1).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}{}", log_key(1, 1)),
        status: 412,
    });
    let status = dev_a.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "unconditional 412 on PUT log must fail; got {status:?}"
    );
    assert!(
        !bucket.objects().contains_key(&format!("{TEST_PREFIX}head")),
        "head must NOT be published when PUT log failed with 412"
    );
    assert_eq!(dev_a.uploaded, 0);

    // Next step retries cleanly and commits log/1/1.
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.uploaded, 1);
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a1);

    // Phase 2: Device B writes note 2; Device A pulls it and uploads batch 2 (triggering
    // snapshot compaction), then inject a rogue HTTP 412 on unconditional `PUT snap/`.
    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);

    {
        let doc = dev_a.notes.get(&1).unwrap();
        let pos = doc.get_text("text").len_unicode();
        doc.get_text("text").insert(pos, &text_a2).unwrap();
        doc.commit();
    }
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    // WantSnapshot has enqueued a `Command::Snapshot` on `dev_a`.
    assert!(dev_a.worker.pending_len() > 0);
    let head_before = read_head(&bucket);
    assert!(head_before.snapshot.is_none());
    let log_b1 = format!("{TEST_PREFIX}{}", log_key(2, 1));
    assert!(bucket.objects().contains_key(&log_b1));

    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}snap/"),
        status: 412,
    });
    let status = dev_a.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "unconditional 412 on PUT snap must fail; got {status:?}"
    );
    let head_after = read_head(&bucket);
    assert!(
        head_after.snapshot.is_none(),
        "head must NOT reference a snapshot whose PUT returned 412"
    );
    assert!(
        bucket.objects().contains_key(&log_b1),
        "covered logs must NOT be deleted when PUT snap failed with 412"
    );

    // Phase 3: Retry completes compaction cleanly and a fresh late joiner converges completely.
    assert_eq!(dev_a.step(), Status::Reached);
    let head_final = read_head(&bucket);
    let snap = head_final.snapshot.expect("snapshot committed on retry");
    assert!(
        bucket
            .objects()
            .contains_key(&format!("{TEST_PREFIX}{}", snap.key)),
        "committed snapshot object must exist"
    );
    let mut dev_c = Device::new(3, &bucket, seed ^ 0x412C, 50);
    assert_eq!(dev_c.step(), Status::Reached);
    assert_eq!(dev_c.note_text(1), format!("{text_a1}{text_a2}"));
    assert_eq!(dev_c.note_text(2), text_b);
}

/// Regression test: an empty or whitespace-only `ETag` header on `GET head` or `PUT head`
/// must be rejected cleanly (`Status::Failed`) rather than cached, and must recover on the
/// next valid response.
#[hegel::test(test_cases = 14)]
fn hegel_netem_empty_etag_rejected_without_corrupting_cached_head(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));
    let fault_on_put = tc.draw(gs::booleans());

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xE7A1, 50);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xE7A2, 50);

    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    if fault_on_put {
        bucket.inject_fault(ServerFault::EmptyEtag {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
        });
        let status = dev_a.step();
        assert!(
            matches!(status, Status::Failed(_)),
            "empty ETag on PUT head must fail; got {status:?}"
        );
    }
    assert_eq!(dev_a.step(), Status::Reached);

    // Inject whitespace-only ETag on `GET head` for Device B.
    bucket.inject_fault(ServerFault::EmptyEtag {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    let status = dev_b.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "empty ETag on GET head must fail; got {status:?}"
    );
    assert!(dev_b.seen.is_empty());

    // Normal retry recovers cleanly and bidirectional sync converges.
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a);

    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(1), dev_b.note_text(1));
    assert_eq!(dev_a.note_text(2), dev_b.note_text(2));
}

/// Regression test: when a fresh device (`has_synced_state() == false`, e.g. after losing
/// `sync.qe`) writes `log/<dev>/<prev>` against an existing bucket, the bucket is wiped to
/// empty before `PUT head`, and a peer then wins the `If-None-Match: *` race with its own
/// epoch while `DELETE log/<dev>/<prev>` fails transiently, the retried `drain_deletes(true)`
/// MUST still delete the orphaned `log/<dev>/<prev>` (tagged with observed `prev_head_epoch == 0`,
/// not the uncommitted tentative `fresh_epoch`).
#[hegel::test(test_cases = 14)]
fn hegel_netem_fresh_device_orphan_log_cleaned_when_peer_wins_empty_bucket_epoch(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let pre_seq = tc.draw(gs::integers::<u64>().min_value(1).max_value(4));
    let text_a = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    // Seed an existing bucket where device 1 already has `pre_seq` logs in epoch `0x1111`.
    let seed_head = Head {
        epoch: 0x1111,
        logs: BTreeMap::from([(1, pre_seq)]),
        snapshot: None,
    };
    bucket.put_raw(
        format!("{TEST_PREFIX}head"),
        seal_with(&cipher, &serde_json::to_vec(&seed_head).unwrap(), b"head").unwrap(),
    );

    // Device 1 starts fresh (`has_synced_state() == false`, same device ID 1) and queues an upload.
    // On iter 0 it will PUT `log/1/(pre_seq + 1)`.
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xF001, 50);
    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));

    let orphan_seq = pre_seq + 1;
    let orphan_full_key = format!("{TEST_PREFIX}{}", log_key(1, orphan_seq));

    // Hook 1: right before Device 1's first `PUT head`, wipe the bucket (leaving `orphan_full_key`
    // behind so we can prove Device 1 actively deletes it rather than the wipe deleting it!).
    let bucket_wipe = bucket.clone();
    let keep_orphan = orphan_full_key.clone();
    bucket.inject_fault(ServerFault::BeforePut {
        key_prefix: format!("{TEST_PREFIX}head"),
        hook: Arc::new(move || {
            for k in bucket_wipe.objects().into_keys().collect::<Vec<_>>() {
                if k != keep_orphan {
                    bucket_wipe.remove_raw(&k);
                }
            }
        }),
    });

    // Hook 2: on Device 1's second `PUT head` (with `If-None-Match: *` after seeing empty bucket
    // and queuing `OrphanLog { device: 1, seq: orphan_seq, epoch: 0 }`), Peer 2 wins the race
    // and initializes `head` with its own epoch `0x2222`!
    let bucket_peer = bucket.clone();
    let text_b_clone = text_b.clone();
    bucket.inject_fault(ServerFault::BeforePut {
        key_prefix: format!("{TEST_PREFIX}head"),
        hook: Arc::new(move || {
            let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
            let doc = LoroDoc::new();
            doc.set_peer_id(2222).unwrap();
            doc.get_text("text").insert(0, &text_b_clone).unwrap();
            doc.commit();
            let batch = Batch(vec![(
                DocKey::Note(2),
                doc.export(ExportMode::Snapshot).unwrap(),
            )]);
            let peer_log = log_key(2, 1);
            bucket_peer.put_raw(
                format!("{TEST_PREFIX}{peer_log}"),
                seal_with(&cipher, &batch.encode(), peer_log.as_bytes()).unwrap(),
            );
            let peer_head = Head {
                epoch: 0x2222,
                logs: BTreeMap::from([(2, 1)]),
                snapshot: None,
            };
            bucket_peer.put_raw(
                format!("{TEST_PREFIX}head"),
                seal_with(&cipher, &serde_json::to_vec(&peer_head).unwrap(), b"head").unwrap(),
            );
        }),
    });

    // Hook 3: make the initial `DELETE log/1/(pre_seq + 1)` fail transiently with 503 so
    // `drain_deletes(true)` MUST verify `OrphanLog::is_safe_against` against Peer 2's `0x2222` head!
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("DELETE"),
        key_prefix: orphan_full_key.clone(),
        status: 503,
    });

    // Step 1: Device 1 commits `log/1/1` into epoch `0x2222`, then hits 503 deleting `orphan_full_key`.
    assert_eq!(dev_a.step(), Status::Unreachable);
    assert!(
        bucket.objects().contains_key(&orphan_full_key),
        "orphan log should still exist right after 503 on DELETE"
    );

    // Step 2: `drain_deletes(true)` verifies `OrphanLog` against `head` (epoch `0x2222`) and
    // MUST delete `orphan_full_key` instead of dropping the delete!
    assert_eq!(dev_a.step(), Status::Reached);
    assert!(
        !bucket.objects().contains_key(&orphan_full_key),
        "orphan log {orphan_full_key} leaked when peer won empty-bucket epoch race!"
    );
    assert_eq!(dev_a.epoch, 0x2222);
    assert_eq!(dev_a.note_text(1), text_a);
    assert_eq!(dev_a.note_text(2), text_b);
}

/// Regression test: `Remote` must NEVER follow HTTP 301/302/303/307/308 redirects (e.g. a
/// captive portal or misconfigured S3 endpoint redirecting to a `200 OK` + `ETag` page).
/// Following a 301/302/303 converts `PUT`/`DELETE` into `GET`, falsely reporting upload/head/
/// delete success while losing data, and 307/308 leaks presigned SigV4 URLs and payloads.
#[hegel::test(test_cases = 16)]
fn hegel_netem_http_redirects_never_followed_or_treated_as_success(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let status = tc.draw(gs::sampled_from(vec![301u16, 302, 303, 307, 308]));
    let absolute_location = tc.draw(gs::booleans());
    let text_a = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0x3021, 1);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0x3022, 50);

    let location = if absolute_location {
        format!("http://{}/portal", bucket.addr())
    } else {
        "/portal".to_string()
    };
    let expected_http = format!("HTTP {status}");

    // 1. Redirect on `PUT log/...`: must fail with `HTTP <status>`, never hit `/portal`,
    //    and never falsely advance `uploaded` or emit `Event::Uploaded`.
    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    bucket.inject_fault(ServerFault::Redirect {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}log/"),
        status,
        location: location.clone(),
    });
    match dev_a.step() {
        Status::Failed(msg) => assert!(
            msg.contains(&expected_http),
            "expected {expected_http} on redirected PUT log; got {msg}"
        ),
        other => panic!("redirected PUT log must fail; got {other:?}"),
    }
    assert_eq!(bucket.portal_hits(), 0, "redirect must never be followed");
    assert_eq!(dev_a.uploaded, 0);
    assert!(!bucket.objects().contains_key(&format!("{TEST_PREFIX}head")));

    // 2. Redirect on `PUT head`: must fail, never hit `/portal`, and never advance `uploaded`.
    bucket.inject_fault(ServerFault::Redirect {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status,
        location: location.clone(),
    });
    match dev_a.step() {
        Status::Failed(msg) => assert!(
            msg.contains(&expected_http),
            "expected {expected_http} on redirected PUT head; got {msg}"
        ),
        other => panic!("redirected PUT head must fail; got {other:?}"),
    }
    assert_eq!(bucket.portal_hits(), 0, "redirect must never be followed");
    assert_eq!(dev_a.uploaded, 0);
    assert!(!bucket.objects().contains_key(&format!("{TEST_PREFIX}head")));

    // Clear: Device A now commits batch 1 (and requests snapshot because snapshot_after == 1).
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.uploaded, 1);

    // 3. Redirect on `GET head` for Device B: must fail cleanly without hitting `/portal`.
    bucket.inject_fault(ServerFault::Redirect {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
        status,
        location: location.clone(),
    });
    match dev_b.step() {
        Status::Failed(msg) => assert!(
            msg.contains(&expected_http),
            "expected {expected_http} on redirected GET head; got {msg}"
        ),
        other => panic!("redirected GET head must fail; got {other:?}"),
    }
    assert_eq!(bucket.portal_hits(), 0, "redirect must never be followed");
    assert!(dev_b.seen.is_empty());

    // 4. Redirect on `PUT snap/` and `DELETE log/`: neither may follow `/portal`, and the
    //    redirected `DELETE` must keep the covered log queued until the redirect clears.
    bucket.inject_fault(ServerFault::Redirect {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}snap/"),
        status,
        location: location.clone(),
    });
    match dev_a.step() {
        Status::Failed(msg) => assert!(
            msg.contains(&expected_http),
            "expected {expected_http} on redirected PUT snap; got {msg}"
        ),
        other => panic!("redirected PUT snap must fail; got {other:?}"),
    }
    assert_eq!(bucket.portal_hits(), 0, "redirect must never be followed");

    let covered_log = format!("{TEST_PREFIX}{}", log_key(1, 1));
    bucket.inject_fault(ServerFault::Redirect {
        method: Some("DELETE"),
        key_prefix: covered_log.clone(),
        status,
        location,
    });
    match dev_a.step() {
        Status::Failed(msg) => assert!(
            msg.contains(&expected_http),
            "expected {expected_http} on redirected DELETE; got {msg}"
        ),
        other => panic!("redirected DELETE must fail; got {other:?}"),
    }
    assert_eq!(bucket.portal_hits(), 0, "redirect must never be followed");
    assert!(
        bucket.objects().contains_key(&covered_log),
        "redirected DELETE must not have removed the log object"
    );

    // Next step retries the queued delete and completes compaction cleanly.
    assert_eq!(dev_a.step(), Status::Reached);
    assert!(
        !bucket.objects().contains_key(&covered_log),
        "covered log must be deleted once redirect clears"
    );

    // 5. Device B catches up from snapshot and bidirectional sync converges.
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a);

    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(2), text_b);
    assert_eq!(bucket.portal_hits(), 0);
}

/// Regression test: invalid `ETag` headers — wildcard `*` (which turns future `If-None-Match`
/// into permanent 304 blindness and `If-Match` into broken CAS), interior `\t` control chars,
/// whitespace-only values, and conflicting duplicate `ETag` headers — must all be rejected
/// cleanly without corrupting cached `head` state.
#[hegel::test(test_cases = 16)]
fn hegel_netem_invalid_etags_rejected_without_breaking_cas_or_polling(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
    let text_a1 = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(12));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(12));
    let text_a2 = tc.draw(gs::text().alphabet("mnopqr").min_size(1).max_size(12));

    let bad_etags: Vec<String> = match kind {
        0 => vec!["*".into()],
        1 => vec!["\"v1\tv2\"".into()],
        2 => vec!["   ".into()],
        _ => vec!["\"v1\"".into(), "\"v2\"".into()],
    };

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xE701, 50);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xE702, 50);

    // 1. Bad ETag on `PUT head` for Device A must fail cleanly (and drop cached head).
    dev_a.notes[&1].get_text("text").insert(0, &text_a1).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    bucket.inject_fault(ServerFault::RawEtags {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
        etags: bad_etags.clone(),
    });
    let status = dev_a.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "invalid ETag {bad_etags:?} on PUT head must fail; got {status:?}"
    );
    assert_eq!(dev_a.step(), Status::Reached);

    // 2. Bad ETag on `GET head` for Device B must fail cleanly and NOT cache `*` or bad ETag.
    bucket.inject_fault(ServerFault::RawEtags {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
        etags: bad_etags.clone(),
    });
    let status = dev_b.step();
    assert!(
        matches!(status, Status::Failed(_)),
        "invalid ETag {bad_etags:?} on GET head must fail; got {status:?}"
    );
    assert!(dev_b.seen.is_empty());

    // 3. Device B recovers cleanly (not stuck in `If-None-Match: *` -> 304!) and receives A1.
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a1);

    // 4. Subsequent concurrent edits from both devices converge with intact CAS.
    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);

    dev_a.notes[&3].get_text("text").insert(0, &text_a2).unwrap();
    dev_a.notes[&3].commit();
    dev_a.enqueue_upload(DocKey::Note(3));
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_b.step(), Status::Reached);

    assert_eq!(dev_a.note_text(1), text_a1);
    assert_eq!(dev_b.note_text(1), text_a1);
    assert_eq!(dev_a.note_text(2), text_b);
    assert_eq!(dev_b.note_text(2), text_b);
    assert_eq!(dev_a.note_text(3), text_a2);
    assert_eq!(dev_b.note_text(3), text_a2);
}

/// Verifies that identical duplicate `ETag` headers (e.g. from a proxy repeating the same
/// header) are tolerated cleanly while still converging across devices.
#[hegel::test(test_cases = 10)]
fn hegel_netem_duplicate_identical_etag_header_tolerated_and_converges(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef").min_size(1).max_size(15));
    let text_b = tc.draw(gs::text().alphabet("ghijkl").min_size(1).max_size(15));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xD001, 50);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xD002, 50);

    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);

    let real_etag = bucket.objects()[&format!("{TEST_PREFIX}head")].etag.clone();
    bucket.inject_fault(ServerFault::RawEtags {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
        etags: vec![real_etag.clone(), format!(" {real_etag} ")],
    });
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a);

    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(2), text_b);
}

/// Regression test: oversized HTTP response headers (>64 KiB, triggering
/// `ureq::Error::LargeResponseHeader`) on `PUT log/`, `PUT head`, `GET head`, `PUT snap/`,
/// and `DELETE log/` must be surfaced as `Status::Failed(_)` (never misclassified as
/// `Status::Unreachable` / "Offline"), must not corrupt `uploaded`/`seen` or drop queued
/// deletes, and must converge cleanly with zero orphaned objects once the fault clears.
#[hegel::test(test_cases = 12)]
fn hegel_netem_oversized_response_headers_report_failed_not_offline_and_recover(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(2));
    let slice_bytes = if tc.draw(gs::booleans()) {
        tc.draw(gs::integers::<usize>().min_value(1024).max_value(4096))
    } else {
        0
    };
    let text_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_b = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xF001, 1);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xF002, 50);
    if delay_ms > 0 {
        dev_a.link.delay.set(Duration::from_millis(delay_ms));
    }
    if slice_bytes > 0 {
        dev_a.link.slice_bytes.set(slice_bytes);
    }

    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));

    // 1. Oversized headers on `PUT log/`: must report `Status::Failed` (not `Unreachable`).
    bucket.inject_fault(ServerFault::OversizedHeaders {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}log/"),
    });
    match dev_a.step() {
        Status::Failed(_) => {}
        other => panic!("oversized headers on PUT log must report Failed; got {other:?}"),
    }
    assert_eq!(dev_a.uploaded, 0);

    // 2. Oversized headers on `PUT head`: must report `Status::Failed`.
    bucket.inject_fault(ServerFault::OversizedHeaders {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    match dev_a.step() {
        Status::Failed(_) => {}
        other => panic!("oversized headers on PUT head must report Failed; got {other:?}"),
    }
    assert_eq!(dev_a.uploaded, 0);

    // Clear: Device A commits batch 1 and queues snapshot (snapshot_after == 1).
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.uploaded, 1);

    // 3. Oversized headers on `GET head` for Device B: must report `Status::Failed`.
    bucket.inject_fault(ServerFault::OversizedHeaders {
        method: Some("GET"),
        key_prefix: format!("{TEST_PREFIX}head"),
    });
    match dev_b.step() {
        Status::Failed(_) => {}
        other => panic!("oversized headers on GET head must report Failed; got {other:?}"),
    }
    assert!(dev_b.seen.is_empty());

    // 4. Oversized headers on `PUT snap/` and `DELETE log/` during compaction: both must fail.
    bucket.inject_fault(ServerFault::OversizedHeaders {
        method: Some("PUT"),
        key_prefix: format!("{TEST_PREFIX}snap/"),
    });
    match dev_a.step() {
        Status::Failed(_) => {}
        other => panic!("oversized headers on PUT snap must report Failed; got {other:?}"),
    }

    let covered_log = format!("{TEST_PREFIX}{}", log_key(1, 1));
    bucket.inject_fault(ServerFault::OversizedHeaders {
        method: Some("DELETE"),
        key_prefix: covered_log.clone(),
    });
    match dev_a.step() {
        Status::Failed(_) => {}
        other => panic!("oversized headers on DELETE log must report Failed; got {other:?}"),
    }
    assert!(
        bucket.objects().contains_key(&covered_log),
        "failed DELETE must keep covered log queued until retry"
    );

    // 5. Recovery: retry drains queued delete and both devices converge cleanly.
    dev_a.link.heal();
    assert_eq!(dev_a.step(), Status::Reached);
    assert!(!bucket.objects().contains_key(&covered_log));

    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a);

    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(2), text_b);

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "bucket must have zero leaked objects");
}

/// Regression test: S3 `404 <Code>NoSuchBucket</Code>` returned specifically on `DELETE log/`
/// during snapshot compaction must fail with `Status::Failed` (NOT silently succeed like
/// `404 NoSuchKey`), must keep the covered log queued in `to_delete`, and must delete it cleanly
/// on the next step once the bucket responds normally.
#[hegel::test(test_cases = 12)]
fn hegel_netem_delete_404_no_such_bucket_fails_and_preserves_pending_delete(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_b = tc.draw(gs::text().alphabet("uvwxyz789 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xD401, 1);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xD402, 50);

    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.uploaded, 1);

    let covered_log = format!("{TEST_PREFIX}{}", log_key(1, 1));
    assert!(bucket.objects().contains_key(&covered_log));

    // Next step runs `Command::Snapshot`: `PUT snap/` + `PUT head` succeed, then `DELETE log/1/1`
    // hits one-shot `404 <Code>NoSuchBucket</Code>`.
    bucket.inject_fault(ServerFault::NoSuchBucket {
        method: Some("DELETE"),
        key_prefix: covered_log.clone(),
    });
    match dev_a.step() {
        Status::Failed(msg) => assert!(
            msg.contains("does not exist"),
            "DELETE NoSuchBucket must surface bucket error; got: {msg}"
        ),
        other => panic!("DELETE 404 NoSuchBucket must fail; got {other:?}"),
    }
    assert!(
        bucket.objects().contains_key(&covered_log),
        "covered log must still exist in bucket after NoSuchBucket on DELETE"
    );

    // Retry drains the preserved `PendingDelete::CoveredLog` and cleans up `log/1/1`.
    assert_eq!(dev_a.step(), Status::Reached);
    assert!(
        !bucket.objects().contains_key(&covered_log),
        "covered log must be deleted on retry once NoSuchBucket clears"
    );

    // Peer B reads the committed snapshot and bidirectional sync converges with zero leaks.
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_a);
    dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    dev_b.notes[&2].commit();
    dev_b.enqueue_upload(DocKey::Note(2));
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(2), text_b);

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual, expected, "bucket must have zero leaked objects");
}

/// Regression test: when `PUT snap/<key>` hits `DropAfterCommit` (committing the snapshot object
/// to S3 before TCP RST, so `pending_snapshot` is still uncommitted in `head`), and BEFORE Device A
/// retries one of three concurrent events happens:
///   0 = competing peer B uploads a superseding snapshot that wins CAS on `head`
///   1 = external bucket wipe (bucket left empty)
///   2 = external bucket wipe + peer B recreates the bucket in a new epoch
/// Device A must never publish the stale snapshot into `head`, must delete the orphaned `snap/*`
/// object leaving zero leaked bucket objects, and all devices must converge cleanly.
#[hegel::test(test_cases = 18)]
fn hegel_netem_put_snap_drop_after_commit_with_competing_snapshot_or_wipe(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let scenario = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let text_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_b = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0x5A01, 1);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0x5A02, 1);

    // Phase 1: Device A uploads Note 1 (snapshot_after == 1 queues Command::Snapshot on A).
    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.worker.pending_len(), 1);

    // Phase 2: Device A's `PUT snap/*` hits DropAfterCommit -> snapshot object IS in S3,
    // but `head` still has `snapshot: None` and `pending_snapshot` holds that key.
    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}snap/"),
    });
    assert_eq!(dev_a.step(), Status::Unreachable);
    let committed_orphan_snap = bucket
        .objects()
        .keys()
        .find(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
        .cloned()
        .expect("DropAfterCommit must have committed A's snapshot object");

    // Phase 3: Before A retries, trigger scenario 0, 1, or 2.
    match scenario {
        0 => {
            // Peer B pulls A's Note 1, uploads Note 2, and commits a superseding snapshot.
            assert_eq!(dev_b.step(), Status::Reached);
            assert_eq!(dev_b.note_text(1), text_a);
            dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
            dev_b.notes[&2].commit();
            dev_b.enqueue_upload(DocKey::Note(2));
            assert_eq!(dev_b.step(), Status::Reached);
            assert_eq!(dev_b.step(), Status::Reached); // commits B's superseding snapshot
        }
        1 => {
            // External wipe leaving the bucket completely empty, PLUS orphan snap left behind
            // (re-insert orphan snap to simulate a partial wipe or race where PUT snap landed
            // just after the wipe!).
            let orphan_body = bucket.objects()[&committed_orphan_snap].body.clone();
            bucket.clear_objects();
            bucket.put_raw(committed_orphan_snap.clone(), orphan_body);
        }
        _ => {
            // External wipe + B recreates the bucket in a new epoch, with A's orphan snap
            // landing just after the wipe.
            let orphan_body = bucket.objects()[&committed_orphan_snap].body.clone();
            bucket.clear_objects();
            bucket.put_raw(committed_orphan_snap.clone(), orphan_body);
            dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
            dev_b.notes[&2].commit();
            dev_b.enqueue_upload(DocKey::Note(2));
            assert_eq!(dev_b.step(), Status::Reached);
        }
    }

    // Phase 4: Step both devices to quiescence.
    for _ in 0..8 {
        assert_eq!(dev_a.step(), Status::Reached);
        assert_eq!(dev_b.step(), Status::Reached);
    }

    assert!(
        !bucket.objects().contains_key(&committed_orphan_snap),
        "orphaned snapshot {committed_orphan_snap} from PUT snap DropAfterCommit leaked in scenario {scenario}"
    );
    assert_eq!(dev_a.note_text(1), text_a);
    assert_eq!(dev_b.note_text(1), text_a);
    if scenario != 1 {
        assert_eq!(dev_a.note_text(2), text_b);
        assert_eq!(dev_b.note_text(2), text_b);
    }

    let expected = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual, expected,
        "bucket must have zero leaked objects after PUT snap DropAfterCommit in scenario {scenario}"
    );
}

/// Regression test for `Model::note_received` / `record_received_range`:
/// When a device already holds causal prefix `[0..N)` locally and receives a non-contiguous
/// incremental delta `[N..N+M)` after a bucket wipe (or with a cleared `known`/`sent` cursor)
/// — e.g. from a legacy/stale peer that missed the wipe — `LoroDoc::import_batch` integrates
/// `[N..N+M)` cleanly (`status.pending == None`). `note_received` must NOT jump `known`/`sent`
/// from `0` to `N+M` across the gap; it must leave the gapped peer at `0` and trigger a repair
/// upload so any brand-new joiner receives the complete history `[0..N+M)` with zero pending ops.
#[hegel::test(test_cases = 18)]
fn hegel_netem_post_wipe_partial_delta_from_legacy_peer_healed_for_new_joiner(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let scenario = tc.draw(gs::integers::<u8>().min_value(0).max_value(1));
    let text_prefix = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_delta = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());
    let mut dev_a = Device::new(1, &bucket, seed ^ 0x9A01, 50);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0x9A02, 50);

    // Phase 1: Device A writes prefix `[0..N)` on Note 1 and syncs with Device B.
    dev_a.notes[&1]
        .get_text("text")
        .insert(0, &text_prefix)
        .unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.note_text(1), text_prefix);

    // Phase 2: Peer B writes its own prefix `[0..N)` and syncs it to A, then appends `text_delta`
    // locally so its next export `[N..N+M)` is strictly non-contiguous and causally depends on `[0..N)`.
    let b_vv_before_second = {
        let len = dev_b.notes[&1].get_text("text").len_unicode();
        dev_b.notes[&1]
            .get_text("text")
            .insert(len, &text_prefix)
            .unwrap();
        dev_b.notes[&1].commit();
        dev_b.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev_b.step(), Status::Reached);
        assert_eq!(dev_a.step(), Status::Reached);
        dev_b.notes[&1].oplog_vv()
    };
    let expected_prefix = dev_a.note_text(1);
    assert_eq!(dev_b.note_text(1), expected_prefix);

    // Peer B now appends `text_delta`, producing a strictly non-contiguous delta `[N..N+M)`
    // that causally depends on Peer B's `[0..N)` prefix!
    let len = dev_b.notes[&1].get_text("text").len_unicode();
    dev_b.notes[&1]
        .get_text("text")
        .insert(len, &text_delta)
        .unwrap();
    dev_b.notes[&1].commit();
    let expected_full = dev_b.note_text(1);
    let delta_only = dev_b.notes[&1]
        .export(ExportMode::updates(&b_vv_before_second))
        .expect("export delta-only updates");
    let delta_batch = Batch(vec![(DocKey::Note(1), delta_only)]).encode();

    // Sanity check: a fresh doc importing ONLY `delta_batch` cannot integrate it (pending!).
    {
        let probe = LoroDoc::new();
        let probe_batch = Batch::decode(&delta_batch).unwrap();
        let st = probe.import_batch(&[probe_batch.0[0].1.clone()]).unwrap();
        assert!(
            st.pending.is_some(),
            "delta-only update must have missing causal dependencies on a fresh doc"
        );
    }

    // Phase 3: Inject the gapped bucket state for scenario 0 (post-wipe) or 1 (non-wipe).
    match scenario {
        0 => {
            // External bucket wipe (new non-zero epoch) followed by a stale peer writing ONLY
            // its incremental delta `[N..N+M)`.
            let mut new_epoch = seed ^ 0x55AA_1234_5678_9ABC;
            if new_epoch == 0 || new_epoch == dev_a.epoch {
                new_epoch = dev_a.epoch.wrapping_add(1).max(1);
            }
            bucket.clear_objects();
            let log_rel = log_key(2, 1);
            bucket.put_raw(
                format!("{TEST_PREFIX}{log_rel}"),
                seal_with(&cipher, &delta_batch, log_rel.as_bytes()).unwrap(),
            );
            let mut logs = Seen::new();
            logs.insert(2, 1);
            let head = Head {
                epoch: new_epoch,
                logs,
                snapshot: None,
            };
            bucket.put_raw(
                format!("{TEST_PREFIX}head"),
                seal_with(&cipher, &serde_json::to_vec(&head).unwrap(), b"head").unwrap(),
            );
        }
        _ => {
            // Non-wipe causal gap: Device A's `known`/`sent` was cleared (e.g. partial `sync.qe`
            // loss) while keeping the same bucket epoch; replace old logs with empty batches so
            // the bucket only contains B's delta `[N..N+M)` at `log/2/2` and `wiped == false`.
            dev_a.known.clear();
            dev_a.sent.clear();
            let empty_batch = Batch::default().encode();
            for (dev, seq) in [(1u64, 1u64), (2u64, 1u64)] {
                let rel = log_key(dev, seq);
                bucket.put_raw(
                    format!("{TEST_PREFIX}{rel}"),
                    seal_with(&cipher, &empty_batch, rel.as_bytes()).unwrap(),
                );
            }
            let log_rel = log_key(2, 2);
            bucket.put_raw(
                format!("{TEST_PREFIX}{log_rel}"),
                seal_with(&cipher, &delta_batch, log_rel.as_bytes()).unwrap(),
            );
            let mut logs = Seen::new();
            logs.insert(1, 1);
            logs.insert(2, 2);
            let head = Head {
                epoch: dev_a.epoch,
                logs,
                snapshot: None,
            };
            bucket.put_raw(
                format!("{TEST_PREFIX}head"),
                seal_with(&cipher, &serde_json::to_vec(&head).unwrap(), b"head").unwrap(),
            );
        }
    }

    // Phase 4: Device A polls the gapped delta, integrates it locally, refuses to mask the
    // missing causal prefix `[0..N)` in `known`/`sent`, and uploads the full history to heal
    // the bucket.
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.note_text(1), expected_full);
    assert_eq!(dev_a.step(), Status::Reached);

    // Phase 5: Brand-new Device C joins the bucket from scratch and must converge cleanly
    // with ZERO causally pending updates and exact full text!
    let mut dev_c = Device::new(3, &bucket, seed ^ 0x9A03, 50);
    assert_eq!(dev_c.step(), Status::Reached);
    assert_eq!(
        dev_c.note_text(1),
        expected_full,
        "new joiner C must receive full healed text (scenario={scenario})"
    );
    assert_eq!(
        dev_c.notes[&1].oplog_vv(),
        dev_a.notes[&1].oplog_vv(),
        "new joiner C must converge to the exact oplog_vv with zero pending updates (scenario={scenario})"
    );

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual_objs, expected_objs, "bucket must have zero leaked objects");
}

/// Tests both branches of `Worker::poll`'s `missing_key` / `last_missing_etag` retry loop:
///   1. Same-ETag missing log or snapshot -> fails on the 2nd iteration with `Status::Failed`
///      (`"missing ... referenced by head"`), never looping as `Unreachable` or advancing `seen`.
///   2. 8 consecutive changing-ETag compaction storms (`BeforeGet` rewriting `head` with a fresh
///      ETag and removing the just-read key on every attempt) -> exhausts all 8 iterations with
///      transient `Status::Unreachable` (never `Status::Failed`, never emitting a partial cut),
///      then converges cleanly once the storm stops.
#[hegel::test(test_cases = 14)]
fn hegel_netem_poll_compaction_storm_exhaustion_is_transient_while_stale_missing_is_failed(
    tc: TestCase,
) {
    let seed = tc.draw(gs::integers::<u64>());
    let missing_snapshot = tc.draw(gs::booleans());
    let text_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));

    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    // Part 1: Genuinely missing log or snapshot under an unchanged `head` ETag -> `Status::Failed`.
    {
        let bucket = S3Bucket::start();
        let snapshot_after = if missing_snapshot { 1 } else { 50 };
        let mut dev_a = Device::new(1, &bucket, seed ^ 0xF101, snapshot_after);
        let mut dev_b = Device::new(2, &bucket, seed ^ 0xF102, 50);

        dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
        dev_a.notes[&1].commit();
        dev_a.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev_a.step(), Status::Reached);
        if missing_snapshot {
            assert_eq!(dev_a.step(), Status::Reached); // commits snapshot & deletes log/1/1
        }

        let target_full_key = if missing_snapshot {
            bucket
                .objects()
                .keys()
                .find(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
                .cloned()
                .expect("snapshot object must exist")
        } else {
            format!("{TEST_PREFIX}{}", log_key(1, 1))
        };
        bucket.remove_raw(&target_full_key);

        match dev_b.step() {
            Status::Failed(msg) => assert!(
                msg.contains("missing") && msg.contains("referenced by head"),
                "same-ETag missing object must fail with clear error; got: {msg}"
            ),
            other => panic!(
                "same-ETag missing object (missing_snapshot={missing_snapshot}) must return Status::Failed; got {other:?}"
            ),
        }
        assert!(dev_b.seen.is_empty());
        assert!(dev_b.note_text(1).is_empty());
    }

    // Part 2: 8-iteration changing-ETag compaction storm -> transient `Status::Unreachable`,
    // then full convergence on the next poll once the storm settles.
    {
        let bucket = S3Bucket::start();
        let mut dev_a = Device::new(1, &bucket, seed ^ 0xF201, 1);
        let mut dev_b = Device::new(2, &bucket, seed ^ 0xF202, 50);

        dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
        dev_a.notes[&1].commit();
        dev_a.enqueue_upload(DocKey::Note(1));
        assert_eq!(dev_a.step(), Status::Reached);
        assert_eq!(dev_a.step(), Status::Reached); // commits real snapshot

        let head_obj = bucket.objects()[&format!("{TEST_PREFIX}head")].clone();
        let real_head: Head =
            serde_json::from_slice(&open_with(&cipher, &head_obj.body, b"head").unwrap()).unwrap();
        let real_snap = real_head.snapshot.clone().expect("real snapshot in head");
        let real_snap_plain = open_with(
            &cipher,
            &bucket.objects()[&format!("{TEST_PREFIX}{}", real_snap.key)].body,
            real_snap.key.as_bytes(),
        )
        .unwrap();

        // Replace bucket contents with a chain of 8 moving snapshot keys (`snap/storm0`..`storm7`)
        // ending at the real valid `snap/storm8`. Each `BeforeGet` removes `storm{i}` and advances
        // `head` to a brand-new ETag pointing at `storm{i+1}`, exhausting all 8 poll retries.
        bucket.clear_objects();
        let final_key = "snap/storm8".to_string();
        bucket.put_raw(
            format!("{TEST_PREFIX}{final_key}"),
            seal_with(&cipher, &real_snap_plain, final_key.as_bytes()).unwrap(),
        );
        let initial_head = Head {
            epoch: real_head.epoch,
            logs: real_head.logs.clone(),
            snapshot: Some(crate::bucket::Snapshot {
                key: "snap/storm0".into(),
                covers: real_snap.covers.clone(),
            }),
        };
        bucket.put_raw(
            format!("{TEST_PREFIX}head"),
            seal_with(&cipher, &serde_json::to_vec(&initial_head).unwrap(), b"head").unwrap(),
        );

        for i in 0..8usize {
            let cur_full = format!("{TEST_PREFIX}snap/storm{i}");
            let next_key = format!("snap/storm{}", i + 1);
            let next_head = Head {
                epoch: real_head.epoch,
                logs: real_head.logs.clone(),
                snapshot: Some(crate::bucket::Snapshot {
                    key: next_key,
                    covers: real_snap.covers.clone(),
                }),
            };
            let next_head_sealed =
                seal_with(&cipher, &serde_json::to_vec(&next_head).unwrap(), b"head").unwrap();
            let bucket_hook = bucket.clone();
            bucket.inject_fault(ServerFault::BeforeGet {
                key_prefix: cur_full,
                hook: Arc::new(move || {
                    bucket_hook.put_raw(format!("{TEST_PREFIX}head"), next_head_sealed.clone());
                }),
            });
        }

        // First poll exhausts all 8 iterations seeing 8 distinct head ETags -> `Status::Unreachable`.
        assert_eq!(
            dev_b.step(),
            Status::Unreachable,
            "8-iteration changing-ETag compaction storm must be transient Unreachable"
        );
        assert!(dev_b.seen.is_empty());
        assert!(dev_b.note_text(1).is_empty());

        // Storm settled at `snap/storm8`: next poll succeeds and converges cleanly!
        assert_eq!(dev_b.step(), Status::Reached);
        assert_eq!(dev_b.note_text(1), text_a);

        let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
        let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
        assert_eq!(actual_objs, expected_objs, "bucket must have zero leaked objects");
    }
}

/// Tests 16-iteration CAS contention exhaustion (`412 Precondition Failed` x 16 on `PUT head`)
/// for BOTH `Worker::upload` and `Worker::snapshot`:
///   - Both must report transient `Status::Unreachable` (never `Status::Failed`).
///   - `Worker::snapshot` must reuse its single `PendingSnapshot` key across all 16 CAS retries
///     instead of leaking 16 orphaned `snap/*` objects.
///   - Recovery (both uncontested and after a competing peer's superseding snapshot wins CAS)
///     must converge cleanly with zero leaked bucket objects.
#[hegel::test(test_cases = 14)]
fn hegel_netem_upload_and_snapshot_cas_contention_exhaustion_recovers_without_leaks(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let competing_snapshot = tc.draw(gs::booleans());
    let text_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_b = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    let mut dev_a = Device::new(1, &bucket, seed ^ 0xCA01, 1);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xCA02, 1);

    // Phase 1: Exhaust all 16 CAS retries in `Worker::upload` with 16 x HTTP 412 on `PUT head`.
    dev_a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    for _ in 0..16 {
        bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
            status: 412,
        });
    }
    assert_eq!(
        dev_a.step(),
        Status::Unreachable,
        "16-iteration CAS exhaustion in upload must report transient Unreachable"
    );
    assert_eq!(dev_a.uploaded, 0);

    // Faults drained: retry commits batch 1 and queues `Command::Snapshot` (snapshot_after == 1).
    assert_eq!(dev_a.step(), Status::Reached);
    assert_eq!(dev_a.uploaded, 1);
    assert_eq!(dev_a.worker.pending_len(), 1);

    // Phase 2: Exhaust all 16 CAS retries in `Worker::snapshot` with 16 x HTTP 412 on `PUT head`.
    for _ in 0..16 {
        bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}head"),
            status: 412,
        });
    }
    assert_eq!(
        dev_a.step(),
        Status::Unreachable,
        "16-iteration CAS exhaustion in snapshot must report transient Unreachable"
    );
    let snap_count_after_storm = bucket
        .objects()
        .keys()
        .filter(|k| k.starts_with(&format!("{TEST_PREFIX}snap/")))
        .count();
    assert_eq!(
        snap_count_after_storm, 1,
        "snapshot retry loop must reuse its single PendingSnapshot key across all 16 CAS retries"
    );

    // Optional competing snapshot from Device B before Device A retries.
    if competing_snapshot {
        assert_eq!(dev_b.step(), Status::Reached);
        assert_eq!(dev_b.note_text(1), text_a);
        dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
        dev_b.notes[&2].commit();
        dev_b.enqueue_upload(DocKey::Note(2));
        assert_eq!(dev_b.step(), Status::Reached);
        assert_eq!(dev_b.step(), Status::Reached); // commits B's superseding snapshot
    }

    // Phase 3: Step both devices to quiescence and assert convergence + zero leaked objects.
    for _ in 0..6 {
        assert_eq!(dev_a.step(), Status::Reached);
        assert_eq!(dev_b.step(), Status::Reached);
    }
    assert_eq!(dev_a.note_text(1), text_a);
    assert_eq!(dev_b.note_text(1), text_a);
    if competing_snapshot {
        assert_eq!(dev_a.note_text(2), text_b);
        assert_eq!(dev_b.note_text(2), text_b);
    }

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects after CAS exhaustion (competing_snapshot={competing_snapshot})"
    );
}

/// Tests `PUT log/<dev>/2` against a wiped-to-empty bucket (via cached `head`), followed by
/// `PUT head` hitting 412 or AWS S3 404, followed by a transient HTTP 503 on `DELETE log/<dev>/2`:
///   - `Worker::upload` must drop the pre-wipe incremental batch, queue `PendingDelete::OrphanLog`
///     with `epoch: 0`, and preserve it across the transient 503 on `DELETE`.
///   - Whether the bucket stays empty OR Device B recreates the bucket in a new epoch `E2` before
///     Device A retries `drain_deletes(true)`, Device A must cleanly delete the orphaned `log/1/2`
///     (without touching any live `E2` logs), reset to `E2`, re-upload full local state, and
///     converge with Device B + a fresh Device C with zero leaked bucket objects.
#[hegel::test(test_cases = 16)]
fn hegel_netem_put_log_then_wipe_to_empty_with_transient_delete_failure_no_orphan_and_safe_resync(
    tc: TestCase,
) {
    let seed = tc.draw(gs::integers::<u64>());
    let aws_404 = tc.draw(gs::booleans());
    let b_recreates_first = tc.draw(gs::booleans());
    let text_a1 = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let text_a2 = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));
    let text_b = tc.draw(gs::text().alphabet("mnopqr789 \n").min_size(1).max_size(24));

    let bucket = S3Bucket::start();
    if aws_404 {
        bucket.set_if_match_missing_status(404);
    }

    let mut dev_a = Device::new(1, &bucket, seed ^ 0xD101, 10);
    let mut dev_b = Device::new(2, &bucket, seed ^ 0xD102, 10);

    // 1. Device A establishes epoch E1 with batch 1 (`log/1/1`) and caches `head`.
    dev_a.notes[&1].get_text("text").insert(0, &text_a1).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    assert_eq!(dev_a.step(), Status::Reached);
    let epoch_1 = dev_a.epoch;
    assert_ne!(epoch_1, 0);
    assert_eq!(dev_a.uploaded, 1);

    // Device B syncs epoch E1 so both peers know E1.
    assert_eq!(dev_b.step(), Status::Reached);
    assert_eq!(dev_b.epoch, epoch_1);
    assert_eq!(dev_b.note_text(1), text_a1);

    // 2. Operator wipes the entire bucket to empty while Device A still holds cached `head`.
    bucket.clear_objects();
    assert!(bucket.objects().is_empty());

    // Device A makes a second edit and tries to upload `log/<dev>/2` using its cached `head`, while
    // `DELETE qe/log/<dev>/2` suffers a transient HTTP 503.
    let orphan_key = format!("{TEST_PREFIX}{}", log_key(1, 2));
    let len = dev_a.notes[&1].get_text("text").len_unicode();
    dev_a.notes[&1].get_text("text").insert(len, &text_a2).unwrap();
    dev_a.notes[&1].commit();
    dev_a.enqueue_upload(DocKey::Note(1));
    bucket.inject_fault(ServerFault::HttpStatus {
        method: Some("DELETE"),
        key_prefix: orphan_key.clone(),
        status: 503,
    });

    assert_eq!(
        dev_a.step(),
        Status::Unreachable,
        "transient 503 on orphan log DELETE must surface as Unreachable and retain to_delete"
    );
    assert!(
        bucket.objects().contains_key(&orphan_key),
        "orphaned log/1/2 must still exist in bucket while DELETE failed with 503"
    );
    assert!(
        !bucket.objects().contains_key(&format!("{TEST_PREFIX}head")),
        "head must remain absent after CAS failure against wiped bucket"
    );

    // 3. Optionally let Device B discover the empty bucket and recreate it in a fresh epoch E2
    //    before Device A retries `drain_deletes(true)`.
    if b_recreates_first {
        dev_b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
        dev_b.notes[&2].commit();
        dev_b.enqueue_upload(DocKey::Note(2));
        for _ in 0..4 {
            assert_eq!(dev_b.step(), Status::Reached);
        }
        assert_ne!(dev_b.epoch, 0);
        assert_ne!(dev_b.epoch, epoch_1);
        // Orphan `log/<dev>/2` is still sitting in the bucket because Device B never created it.
        assert!(bucket.objects().contains_key(&orphan_key));
    }

    // 4. Retry Device A and converge both devices + a brand-new Device C.
    for _ in 0..8 {
        assert_eq!(dev_a.step(), Status::Reached);
        assert_eq!(dev_b.step(), Status::Reached);
    }
    let mut dev_c = Device::new(3, &bucket, seed ^ 0xD103, 10);
    for _ in 0..4 {
        assert_eq!(dev_c.step(), Status::Reached);
    }

    assert_ne!(dev_a.epoch, 0);
    assert_ne!(dev_a.epoch, epoch_1);
    assert_eq!(dev_a.epoch, dev_b.epoch);
    assert_eq!(dev_a.epoch, dev_c.epoch);

    let expected_note1 = format!("{text_a1}{text_a2}");
    assert_eq!(dev_a.note_text(1), expected_note1);
    assert_eq!(dev_b.note_text(1), expected_note1);
    assert_eq!(dev_c.note_text(1), expected_note1);
    if b_recreates_first {
        assert_eq!(dev_a.note_text(2), text_b);
        assert_eq!(dev_b.note_text(2), text_b);
        assert_eq!(dev_c.note_text(2), text_b);
    }

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero orphaned logs after wipe + 503 DELETE retry (aws_404={aws_404}, b_recreates_first={b_recreates_first})"
    );
}

/// Three-device randomized chaos test combining real `tokio-netem` TCP impairments
/// (small write slicing, latency, probabilistic stream termination, partitions/heals),
/// aggressive snapshot compaction (`snapshot_after = 2`), clean restarts, and mid-flight
/// bucket wipes across both note and workspace CRDTs.
/// Verifies full 4-device convergence (including a fresh 4th joiner) and zero leaked objects.
#[hegel::test(test_cases = 10)]
fn hegel_netem_three_device_concurrent_network_impairment_with_compactions_and_wipes(
    tc: TestCase,
) {
    let seed = tc.draw(gs::integers::<u64>());
    let steps = tc.draw(gs::integers::<usize>().min_value(16).max_value(28));

    let bucket = S3Bucket::start();
    let mut devices = vec![
        Device::new(1, &bucket, seed ^ 0x3A01, 2),
        Device::new(2, &bucket, seed ^ 0x3A02, 2),
        Device::new(3, &bucket, seed ^ 0x3A03, 2),
    ];
    let mut next_id = 100u64;
    let mut wipes_left = 2usize;

    for _ in 0..steps {
        let action = tc.draw(gs::integers::<u8>().min_value(0).max_value(9));
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
        match action {
            // Note edit (insert/delete Unicode) + enqueue upload.
            0 | 1 | 2 => {
                let note_id = NOTE_IDS[tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(NOTE_IDS.len() - 1),
                )];
                let insert_text = tc.draw(
                    gs::text()
                        .alphabet("abcxyz123 \n😀é")
                        .min_size(1)
                        .max_size(14),
                );
                let do_delete = tc.draw(gs::booleans());
                let dev = &mut devices[dev_idx];
                let doc = dev.notes.get(&note_id).unwrap();
                let text = doc.get_text("text");
                let len = text.len_unicode();
                if do_delete && len > 0 {
                    let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                    let del = tc.draw(
                        gs::integers::<usize>()
                            .min_value(1)
                            .max_value((len - pos).min(4)),
                    );
                    text.delete(pos, del).unwrap();
                } else {
                    let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
                    text.insert(pos, &insert_text).unwrap();
                }
                doc.commit();
                dev.enqueue_upload(DocKey::Note(note_id));
            }
            // Workspace mutation (new window, new tab, or archive tab) + enqueue upload.
            3 => {
                next_id += 2;
                let wid = next_id - 1;
                let tid = next_id;
                let ws_op = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
                let dev = &mut devices[dev_idx];
                match ws_op {
                    0 => {
                        dev.ws_state.windows.push(WindowState {
                            id: wid,
                            tabs: vec![TabState {
                                id: tid,
                                ..Default::default()
                            }],
                            active_tab: tid,
                            open: true,
                            bounds: None,
                            last_activated: 0,
                        });
                    }
                    1 if !dev.ws_state.windows.is_empty() => {
                        let wi = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(dev.ws_state.windows.len() - 1),
                        );
                        dev.ws_state.windows[wi].tabs.push(TabState {
                            id: tid,
                            ..Default::default()
                        });
                    }
                    _ if !dev.ws_state.windows.is_empty() => {
                        let wi = tc.draw(
                            gs::integers::<usize>()
                                .min_value(0)
                                .max_value(dev.ws_state.windows.len() - 1),
                        );
                        if dev.ws_state.windows[wi].tabs.len() >= 2 {
                            let ti = tc.draw(
                                gs::integers::<usize>()
                                    .min_value(0)
                                    .max_value(dev.ws_state.windows[wi].tabs.len() - 1),
                            );
                            let tab = dev.ws_state.windows[wi].tabs.remove(ti);
                            dev.ws_state.archived.push(crate::state::ArchivedTab {
                                id: tab.id,
                                archived_at: 2000 + tab.id,
                            });
                        }
                    }
                    _ => {}
                }
                dev.workspace.update(&dev.ws_state).unwrap();
                dev.enqueue_upload(DocKey::Workspace);
            }
            // Mutate `tokio-netem` link impairment profile on a device.
            4 => {
                let profile = tc.draw(gs::integers::<u8>().min_value(0).max_value(4));
                let link = &devices[dev_idx].link;
                match profile {
                    0 => link.heal(),
                    1 => {
                        link.set_partitioned(false);
                        link.slice_bytes.set(29);
                        link.delay.set(Duration::from_millis(1));
                        let _ = link.terminate_prob.set(0.0);
                    }
                    2 => {
                        link.set_partitioned(false);
                        link.slice_bytes.set(64);
                        link.delay.set(Duration::from_millis(2));
                        let _ = link.terminate_prob.set(0.12);
                    }
                    3 => link.set_partitioned(true),
                    _ => {
                        link.set_partitioned(false);
                        link.slice_bytes.set(0);
                        link.delay.set(Duration::ZERO);
                        let _ = link.terminate_prob.set(0.05);
                    }
                }
            }
            // Step a device (may succeed or hit netem fault / partition / CAS conflict).
            5 | 6 | 7 => {
                let _ = devices[dev_idx].step();
            }
            // Graceful restart when worker has finished its current command queue cleanly.
            8 => {
                let dev = &mut devices[dev_idx];
                if dev.last_status == Some(Status::Reached) && dev.worker.pending_len() == 0 {
                    dev.restart();
                } else {
                    let _ = dev.step();
                }
            }
            // Mid-flight bucket wipe (bounded to avoid starving progress).
            _ => {
                if wipes_left > 0 {
                    wipes_left -= 1;
                    bucket.clear_objects();
                } else {
                    let _ = devices[dev_idx].step();
                }
            }
        }
    }

    // Heal all network links & faults and drive all 3 devices to quiescence.
    bucket.clear_faults();
    for dev in &devices {
        dev.link.heal();
    }
    for _ in 0..24 {
        let mut any_pending = false;
        for dev in &mut devices {
            assert_eq!(
                dev.step(),
                Status::Reached,
                "healed device {} must reach bucket cleanly",
                dev.id
            );
            if dev.worker.pending_len() > 0 {
                any_pending = true;
            }
        }
        if !any_pending
            && devices.windows(2).all(|w| {
                w[0].epoch == w[1].epoch
                    && NOTE_IDS
                        .iter()
                        .all(|&id| w[0].note_text(id) == w[1].note_text(id))
                    && w[0].canonical_workspace() == w[1].canonical_workspace()
            })
        {
            break;
        }
    }
    // One final round so every device has polled the latest head and drained deletes.
    for dev in &mut devices {
        assert_eq!(dev.step(), Status::Reached);
        assert_eq!(dev.worker.pending_len(), 0);
    }

    // Fresh 4th joiner syncs from scratch and must match all 3 existing devices identically.
    let mut joiner = Device::new(4, &bucket, seed ^ 0x3A04, 2);
    for _ in 0..4 {
        assert_eq!(joiner.step(), Status::Reached);
    }

    let ref_epoch = devices[0].epoch;
    let ref_ws = devices[0].canonical_workspace();
    for dev in devices.iter().chain(std::iter::once(&joiner)) {
        assert_eq!(dev.epoch, ref_epoch, "all devices must converge on epoch");
        for &note_id in &NOTE_IDS {
            assert_eq!(
                dev.note_text(note_id),
                devices[0].note_text(note_id),
                "device {} diverged on note {note_id}",
                dev.id
            );
        }
        assert_eq!(
            dev.canonical_workspace(),
            ref_ws,
            "device {} diverged on workspace state",
            dev.id
        );
    }

    // Bucket must pass full decryption/integrity checks with zero leaked objects.
    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects after 3-device netem chaos + compactions + wipes"
    );
}

#[hegel::test(test_cases = 20)]
fn hegel_netem_stale_snapshot_and_cancel_do_not_clobber_new_generation(tc: TestCase) {
    // Regression test for cross-generation `snapshot_wanted` clobber:
    // If a stale `Command::Snapshot { generation: 0 }` or `Command::CancelSnapshot { generation: 0 }`
    // arrives *after* a wipe has bumped the worker to `generation: 1` and `generation: 1` has
    // already emitted `Event::WantSnapshot`, the stale command must NOT clear `snapshot_wanted`
    // (which would otherwise cause a spurious duplicate `Event::WantSnapshot` on the next upload).
    let seed = tc.draw(gs::integers::<u64>());
    let send_stale_snapshot = tc.draw(gs::booleans());
    let pre_wipe_text = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );
    let post_wipe_a = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );
    let post_wipe_b = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );
    let post_wipe_c = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );
    let post_wipe_d = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed, 2);
    let mut b = Device::new(2, &bucket, seed ^ 0xBEEF, 2);

    let step_want_snapshot = |dev: &mut Device| -> (Status, usize) {
        let st = dev.worker.step_once(&mut dev.worker_status);
        dev.last_status = Some(st.clone());
        let mut wants = 0usize;
        while let Ok(ev) = dev.events.try_recv() {
            if dev.handle_event(ev, false) {
                wants += 1;
            }
        }
        (st, wants)
    };

    // Generation 0: upload 2 batches so `a` hits `snapshot_after = 2` and receives WantSnapshot.
    a.notes[&1].get_text("text").insert(0, &pre_wipe_text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 0));

    a.notes[&2].get_text("text").insert(0, "gen0-second").unwrap();
    a.notes[&2].commit();
    a.enqueue_upload(DocKey::Note(2));
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 1));

    // Capture a stale generation-0 snapshot payload before the wipe happens.
    let stale_epoch = a.epoch;
    let mut stale_covers = a.seen.clone();
    stale_covers.insert(a.id, a.uploaded);
    let stale_batch = a.build_snapshot_batch();
    assert_eq!(a.generation, 0);

    // Wipe the bucket and let `b` establish a fresh epoch.
    bucket.clear_objects();
    b.notes[&3].get_text("text").insert(0, "fresh-epoch").unwrap();
    b.notes[&3].commit();
    b.enqueue_upload(DocKey::Note(3));
    assert_eq!(b.step(), Status::Reached);

    // `a` polls, detects the wipe, and advances to generation 1.
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 0));
    assert_eq!(a.generation, 1);

    // In generation 1, `a` uploads 2 edits so `backlog >= 2` and `snapshot_wanted` becomes true.
    a.notes[&1].get_text("text").insert(0, &post_wipe_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 1));

    // Now inject the stale generation-0 command (`Snapshot` or `CancelSnapshot`)!
    if send_stale_snapshot {
        a.worker.push_command(Command::Snapshot {
            batch: stale_batch,
            covers: stale_covers,
            epoch: stale_epoch,
            generation: 0,
        });
    } else {
        a.worker
            .push_command(Command::CancelSnapshot { generation: 0 });
    }
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 0));

    // Upload another generation-1 edit: MUST NOT emit a duplicate WantSnapshot because
    // generation 1's snapshot request is still pending!
    a.notes[&1].get_text("text").insert(0, &post_wipe_b).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    let (st, wants) = step_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert_eq!(
        wants, 0,
        "stale gen-0 Snapshot/CancelSnapshot must not clear gen-1 snapshot_wanted"
    );

    // Now send a genuine generation-1 CancelSnapshot and verify a subsequent upload DOES ask again.
    a.worker
        .push_command(Command::CancelSnapshot { generation: 1 });
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 0));

    a.notes[&2].get_text("text").insert(0, &post_wipe_c).unwrap();
    a.notes[&2].commit();
    a.enqueue_upload(DocKey::Note(2));
    let (st, wants) = step_want_snapshot(&mut a);
    assert_eq!(st, Status::Reached);
    assert_eq!(
        wants, 1,
        "genuine gen-1 CancelSnapshot must allow subsequent gen-1 upload to emit WantSnapshot"
    );

    // Fulfill the generation-1 snapshot, add one more edit, and verify full convergence + clean bucket.
    a.enqueue_snapshot();
    assert_eq!(step_want_snapshot(&mut a), (Status::Reached, 0));

    b.notes[&3].get_text("text").insert(0, &post_wipe_d).unwrap();
    b.notes[&3].commit();
    b.enqueue_upload(DocKey::Note(3));

    for _ in 0..8 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    assert_eq!(a.epoch, b.epoch);
    for &id in &NOTE_IDS {
        assert_eq!(a.note_text(id), b.note_text(id), "note {id} must converge");
    }
    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects after stale gen-0 snapshot/cancel"
    );
}

#[hegel::test(test_cases = 15)]
fn hegel_netem_mixed_stale_generation_commands_under_drop_after_commit(tc: TestCase) {
    // Stress-test a queued mix of stale generation-0 `Upload`, `Snapshot`, and `CancelSnapshot`
    // commands interleaved with post-wipe generation-1 commands under `tokio-netem` TCP slicing,
    // transient 503s, and `DropAfterCommit` on `PUT log`, `PUT snap`, and `PUT head`.
    // Verifies 1-to-1 `in_flight` / `UploadDropped` accounting, zero leaked objects, and full
    // multi-device convergence including a fresh joiner.
    let seed = tc.draw(gs::integers::<u64>());
    let fault_choice = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let slice_bytes = tc.draw(gs::integers::<usize>().min_value(17).max_value(64));
    let gen0_text = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz")
            .min_size(1)
            .max_size(10),
    );
    let gen1_a = tc.draw(
        gs::text()
            .alphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            .min_size(1)
            .max_size(10),
    );
    let gen1_b = tc.draw(
        gs::text()
            .alphabet("0123456789")
            .min_size(1)
            .max_size(10),
    );

    let bucket = S3Bucket::start();
    let mut a = Device::new(1, &bucket, seed, 2);
    let mut b = Device::new(2, &bucket, seed ^ 0x5A5A, 2);

    a.link.slice_bytes.set(slice_bytes);
    b.link.slice_bytes.set(slice_bytes);

    // Generation 0: both devices upload so epoch is established and `a` has a valid gen-0 snapshot.
    a.notes[&1].get_text("text").insert(0, &gen0_text).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    assert_eq!(a.step(), Status::Reached);

    b.notes[&2].get_text("text").insert(0, "b-gen0").unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));
    assert_eq!(b.step(), Status::Reached);
    assert_eq!(a.step(), Status::Reached);

    let stale_epoch = a.epoch;
    let mut stale_covers = a.seen.clone();
    stale_covers.insert(a.id, a.uploaded);
    let stale_snap = a.build_snapshot_batch();
    let stale_upload_doc = LoroDoc::new();
    stale_upload_doc.set_peer_id(999).unwrap();
    stale_upload_doc.get_text("text").insert(0, "stale").unwrap();
    stale_upload_doc.commit();
    let stale_upload_bytes = stale_upload_doc.export(ExportMode::all_updates()).unwrap();

    // Wipe the bucket and let `b` establish a brand-new epoch.
    bucket.clear_objects();
    b.notes[&2].get_text("text").insert(0, &gen1_b).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));
    assert_eq!(b.step(), Status::Reached);

    // Queue a stale gen-0 Upload BEFORE `a` discovers the wipe (like the UI queuing an edit
    // concurrently with a remote wipe). Track it in `a.in_flight` just like `Session`.
    a.in_flight.push_back(vec![]);
    a.worker.push_command(Command::Upload {
        batch: Batch(vec![(DocKey::Note(3), stale_upload_bytes.clone())]),
        generation: 0,
    });
    a.worker.push_command(Command::Snapshot {
        batch: stale_snap.clone(),
        covers: stale_covers.clone(),
        epoch: stale_epoch,
        generation: 0,
    });
    a.worker
        .push_command(Command::CancelSnapshot { generation: 0 });

    // Inject a DropAfterCommit or 503 fault during post-wipe recovery & compaction!
    match fault_choice {
        0 => bucket.inject_fault(ServerFault::DropAfterCommit {
            key_prefix: format!("{TEST_PREFIX}log/"),
        }),
        1 => bucket.inject_fault(ServerFault::DropAfterCommit {
            key_prefix: format!("{TEST_PREFIX}head"),
        }),
        _ => bucket.inject_fault(ServerFault::HttpStatus {
            method: Some("PUT"),
            key_prefix: format!("{TEST_PREFIX}snap/"),
            status: 503,
        }),
    }

    // Step `a` through wipe detection, stale command dropping, and re-upload of local docs.
    for _ in 0..8 {
        let _ = a.step();
    }
    assert!(
        a.generation >= 1,
        "device `a` must detect the wipe and advance generation"
    );

    // Enqueue a genuine gen-1 edit + another late stale gen-0 Snapshot & Upload (testing
    // generation mismatch after generation 1 is already active).
    a.notes[&1].get_text("text").insert(0, &gen1_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));
    a.in_flight.push_back(vec![]);
    a.worker.push_command(Command::Upload {
        batch: Batch(vec![(DocKey::Note(3), stale_upload_bytes)]),
        generation: 0,
    });
    a.worker.push_command(Command::Snapshot {
        batch: stale_snap,
        covers: stale_covers,
        epoch: stale_epoch,
        generation: 0,
    });

    bucket.inject_fault(ServerFault::DropAfterCommit {
        key_prefix: format!("{TEST_PREFIX}snap/"),
    });

    // Drive both devices to quiescence and clear TCP slicing only for final verification check.
    for _ in 0..16 {
        let _ = a.step();
        let _ = b.step();
    }
    bucket.clear_faults();
    for _ in 0..6 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    assert_eq!(
        a.in_flight.len(),
        0,
        "in_flight accounting must remain balanced (1-to-1 UploadDropped for dropped gen-0 uploads)"
    );
    assert_eq!(b.in_flight.len(), 0);
    assert_eq!(a.worker.pending_len(), 0);
    assert_eq!(b.worker.pending_len(), 0);

    // Fresh joiner must converge identically with both devices.
    let mut joiner = Device::new(3, &bucket, seed ^ 0xCAFE, 2);
    for _ in 0..4 {
        assert_eq!(joiner.step(), Status::Reached);
    }

    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.epoch, joiner.epoch);
    for &id in &NOTE_IDS {
        assert_eq!(a.note_text(id), b.note_text(id), "a vs b note {id}");
        assert_eq!(a.note_text(id), joiner.note_text(id), "a vs joiner note {id}");
    }

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects after mixed stale-generation commands + DropAfterCommit"
    );
}

#[hegel::test(test_cases = 15)]
fn hegel_netem_head_epoch_zero_rejected_cleanly_and_recovers(tc: TestCase) {
    // A bucket whose sealed `head` carries `epoch: 0` (corrupt or incompatible pre-epoch head)
    // must be rejected with `Status::Failed` without panicking or deleting objects, and once
    // cleared or replaced by a valid epoch head, devices must recover cleanly and converge.
    let seed = tc.draw(gs::integers::<u64>());
    let text_a = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(14),
    );
    let text_b = tc.draw(
        gs::text()
            .alphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            .min_size(1)
            .max_size(14),
    );

    let bucket = S3Bucket::start();
    let cipher = XChaCha20Poly1305::new(&TEST_KEY.into());

    // Seal a malformed `head` with `epoch: 0`.
    let bad_head = Head {
        epoch: 0,
        logs: Seen::from([(2, 1)]),
        snapshot: None,
    };
    let sealed_bad_head =
        seal_with(&cipher, &serde_json::to_vec(&bad_head).unwrap(), b"head").unwrap();
    bucket.put_raw(format!("{TEST_PREFIX}head"), sealed_bad_head);

    let mut a = Device::new(1, &bucket, seed, 3);
    let mut b = Device::new(2, &bucket, seed ^ 0x7777, 3);

    a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));

    let st = a.step();
    assert!(
        matches!(st, Status::Failed(_)),
        "head with epoch == 0 must fail cleanly with Status::Failed, got {st:?}"
    );
    // The bad head must still be untouched and no objects leaked/corrupted.
    assert!(bucket.objects().contains_key(&format!("{TEST_PREFIX}head")));

    // Now clear the invalid head so devices can bootstrap a valid epoch and converge.
    bucket.clear_objects();
    b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));

    for _ in 0..8 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    assert_ne!(a.epoch, 0);
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.note_text(1), text_a);
    assert_eq!(b.note_text(1), text_a);
    assert_eq!(a.note_text(2), text_b);
    assert_eq!(b.note_text(2), text_b);

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(actual_objs, expected_objs);
}

#[hegel::test(test_cases = 10)]
fn hegel_netem_active_background_wakeup_and_convergence(tc: TestCase) {
    // Exercises the live `Sync` worker thread (`Worker::run`) transitioning between
    // `Command::Active(false)` (long 30s background poll) and `Command::Active(true)`
    // (short 20ms foreground poll). Verifies:
    // 1. Uploads issued while `Active(false)` are flushed immediately without waiting 30s.
    // 2. Switching back to `Command::Active(true)` immediately wakes the worker from its
    //    30s background sleep and pulls all remote updates & snapshots.
    let seed = tc.draw(gs::integers::<u64>());
    let text_bg = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(16),
    );
    let text_peer_1 = tc.draw(
        gs::text()
            .alphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            .min_size(1)
            .max_size(12),
    );
    let text_peer_2 = tc.draw(
        gs::text()
            .alphabet("0123456789")
            .min_size(1)
            .max_size(12),
    );

    let bucket = S3Bucket::start();
    let link_a = bucket.new_netem_link(seed);
    let link_b = bucket.new_netem_link(seed ^ 0xBEEF);
    link_a.delay.set(Duration::from_millis(2));
    link_b.delay.set(Duration::from_millis(2));

    let code_a = link_a.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
    let code_b = link_b.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);

    let (tx_a, mut rx_a) = mpsc::unbounded();
    let (tx_b, mut rx_b) = mpsc::unbounded();

    // Very long background_poll (30s) so any failure to wake immediately on Command::Active(true)
    // or Command::Upload while backgrounded will deterministically time out the 3s deadline.
    let sync_a = Sync::start_for_test(
        &code_a,
        1,
        Seen::new(),
        0,
        0,
        tx_a,
        2,
        Duration::from_millis(20),
        Duration::from_secs(30),
        Duration::from_secs(2),
    )
    .expect("start sync_a");
    let sync_b = Sync::start_for_test(
        &code_b,
        2,
        Seen::new(),
        0,
        0,
        tx_b,
        2,
        Duration::from_millis(20),
        Duration::from_millis(20),
        Duration::from_secs(2),
    )
    .expect("start sync_b");

    // Put device A into background mode and wait until it completes its initial poll.
    sync_a.send(Command::Active(false));
    let wait_reached = |rx: &mut UnboundedReceiver<Event>| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            while let Ok(ev) = rx.try_recv() {
                if matches!(ev, Event::Status(Status::Reached)) {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("worker did not reach Status::Reached");
    };
    wait_reached(&mut rx_a);
    wait_reached(&mut rx_b);

    // 1. While device A is backgrounded (30s sleep), send an Upload — it must flush immediately.
    let doc_a = LoroDoc::new();
    doc_a.set_peer_id(101).unwrap();
    doc_a.get_text("text").insert(0, &text_bg).unwrap();
    doc_a.commit();
    sync_a.send(Command::Upload {
        batch: Batch(vec![(DocKey::Note(1), doc_a.export(ExportMode::all_updates()).unwrap())]),
        generation: 0,
    });

    let doc_b = LoroDoc::new();
    doc_b.set_peer_id(201).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while doc_b.get_text("text").to_string() != text_bg {
        assert!(
            Instant::now() < deadline,
            "device B did not receive device A's background upload within 3s"
        );
        while let Ok(ev) = rx_b.try_recv() {
            if let Event::Remote { batches, .. } = ev {
                for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                    if key == DocKey::Note(1) {
                        doc_b.import(&bytes).unwrap();
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // 2. Now device B pushes two sequential edits while device A is still in 30s background sleep.
    let mut b_seen = Seen::new();
    let mut b_epoch = 0u64;
    let mut b_uploaded = 0u64;
    for chunk in [&text_peer_1, &text_peer_2] {
        let from = doc_b.oplog_vv();
        let len = doc_b.get_text("text").len_unicode();
        doc_b.get_text("text").insert(len, chunk).unwrap();
        doc_b.commit();
        sync_b.send(Command::Upload {
            batch: Batch(vec![(DocKey::Note(1), doc_b.export(ExportMode::updates(&from)).unwrap())]),
            generation: 0,
        });
        let target_uploaded = b_uploaded + 1;
        let deadline = Instant::now() + Duration::from_secs(3);
        while b_uploaded < target_uploaded {
            assert!(Instant::now() < deadline, "device B upload did not commit");
            while let Ok(ev) = rx_b.try_recv() {
                match ev {
                    Event::Uploaded { seq, epoch } => {
                        b_uploaded = seq;
                        b_epoch = epoch;
                    }
                    Event::Remote { seen, epoch, .. } => {
                        b_seen = seen;
                        if epoch != 0 {
                            b_epoch = epoch;
                        }
                    }
                    Event::WantSnapshot => {
                        let mut covers = b_seen.clone();
                        covers.insert(2, b_uploaded);
                        sync_b.send(Command::Snapshot {
                            batch: Batch(vec![(
                                DocKey::Note(1),
                                doc_b.export(ExportMode::Snapshot).unwrap(),
                            )]),
                            covers,
                            epoch: b_epoch,
                            generation: 0,
                        });
                    }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    // 3. Wake device A with `Command::Active(true)`: it must wake immediately and converge!
    let expected = doc_b.get_text("text").to_string();
    sync_a.send(Command::Active(true));
    let deadline = Instant::now() + Duration::from_secs(3);
    while doc_a.get_text("text").to_string() != expected {
        assert!(
            Instant::now() < deadline,
            "device A did not wake immediately on Command::Active(true) (got {:?}, expected {:?})",
            doc_a.get_text("text").to_string(),
            expected
        );
        while let Ok(ev) = rx_a.try_recv() {
            if let Event::Remote { batches, .. } = ev {
                for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                    if key == DocKey::Note(1) {
                        doc_a.import(&bytes).unwrap();
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(doc_a.get_text("text").to_string(), expected);
}

#[hegel::test(test_cases = 15)]
fn hegel_netem_empty_and_nested_prefixes_with_201_put_and_aws_404(tc: TestCase) {
    // Exercises S3-compatible server behaviors (201 Created on PUT, AWS 404 NoSuchKey on
    // conditional PUT If-Match) across empty (`""`), flat (`"qe-"`), and nested (`"org/team/notes/"`)
    // bucket prefixes with multi-device uploads, snapshot compaction, and bucket wipe recovery.
    let seed = tc.draw(gs::integers::<u64>());
    let prefix_choice = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let prefix = match prefix_choice {
        0 => "",
        1 => "qe-",
        _ => "org/team/notes/",
    };
    let use_201 = tc.draw(gs::booleans());
    let use_aws_404 = tc.draw(gs::booleans());
    let text_a = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyzé🦀")
            .min_size(1)
            .max_size(12),
    );
    let text_b = tc.draw(
        gs::text()
            .alphabet("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123")
            .min_size(1)
            .max_size(12),
    );

    let bucket = S3Bucket::start();
    if use_201 {
        bucket.set_put_success_status(201);
    }
    if use_aws_404 {
        bucket.set_if_match_missing_status(404);
    }

    let mut a = Device::new_with_config(1, &bucket, prefix, TEST_KEY, seed, 2);
    let mut b = Device::new_with_config(2, &bucket, prefix, TEST_KEY, seed ^ 0x3333, 2);

    // Concurrent edits + compaction across the chosen prefix.
    a.notes[&1].get_text("text").insert(0, &text_a).unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));

    b.notes[&2].get_text("text").insert(0, &text_b).unwrap();
    b.notes[&2].commit();
    b.enqueue_upload(DocKey::Note(2));

    for _ in 0..8 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    // Trigger an external wipe (which hits conditional PUT If-Match -> 404/412 when `a` uploads next)
    // and add more edits from both devices.
    bucket.clear_objects();
    a.notes[&1].get_text("text").insert(0, "post-").unwrap();
    a.notes[&1].commit();
    a.enqueue_upload(DocKey::Note(1));

    for _ in 0..10 {
        let _ = a.step();
        let _ = b.step();
    }
    for _ in 0..6 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    let mut joiner = Device::new_with_config(3, &bucket, prefix, TEST_KEY, seed ^ 0x9999, 2);
    for _ in 0..4 {
        assert_eq!(joiner.step(), Status::Reached);
    }

    assert_ne!(a.epoch, 0);
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.epoch, joiner.epoch);
    for &id in &NOTE_IDS {
        assert_eq!(a.note_text(id), b.note_text(id), "prefix={prefix:?} note {id}");
        assert_eq!(
            a.note_text(id),
            joiner.note_text(id),
            "prefix={prefix:?} joiner note {id}"
        );
    }

    let expected_objs = verify_prefix_objects(&bucket, prefix, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects for prefix={prefix:?}"
    );
}

#[hegel::test(test_cases = 15)]
fn hegel_netem_full_stack_store_workspace_reconcile_and_crash_recovery(tc: TestCase) {
    // End-to-end full-stack test combining real on-disk encrypted `Store`, `Workspace`,
    // `load_workspace_and_state`, `apply_to_stored_note`, `reconcile_doc_dirs`,
    // `build_snapshot_batch`, `find_unsynced_notes`, and `bucket::Worker` over `tokio-netem` S3.
    // Includes mid-run disk corruption (`workspace.qe` or `state.qe`) + restart on Device B,
    // cleared-and-closed notes with history, archive/unarchive transitions, and fresh joiner C.
    use std::collections::HashSet;

    use crate::{
        model::{
            apply_to_stored_note, build_snapshot_batch, find_unsynced_notes,
            load_workspace_and_state, reconcile_doc_dirs, record_received_range,
        },
        state::ArchivedTab,
        store::Store,
    };

    #[derive(serde::Serialize, serde::Deserialize)]
    struct DiskSyncState {
        device: u64,
        epoch: u64,
        seen: Seen,
        uploaded: u64,
        known: Vec<(DocKey, Vec<u8>)>,
    }

    struct DiskDevice {
        id: u64,
        dir: std::path::PathBuf,
        key: [u8; 32],
        store: Store,
        state: State,
        workspace: Workspace,
        link: NetemLink,
        worker: Worker,
        events: UnboundedReceiver<Event>,
        worker_status: Option<Status>,
        epoch: u64,
        seen: Seen,
        uploaded: u64,
        generation: u64,
        known: HashMap<DocKey, VersionVector>,
        sent: HashMap<DocKey, VersionVector>,
        in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    }

    impl DiskDevice {
        fn new(id: u64, bucket: &S3Bucket, seed: u64) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "quick-edit-fullstack-{id}-{}-{}",
                std::process::id(),
                getrandom::u64().unwrap()
            ));
            let key = [0x31u8.wrapping_add(id as u8); 32];
            let store = Store::open_for_test(dir.clone(), key).unwrap();
            let (workspace, state, _) = load_workspace_and_state(&store).unwrap();
            workspace.doc().set_peer_id(id * 1000 + 999).unwrap();
            let link = bucket.new_netem_link(seed);
            let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
            let (tx, events) = mpsc::unbounded();
            let worker = Worker::new_for_test(
                &code,
                id,
                Seen::new(),
                0,
                0,
                tx,
                2,
                Duration::from_secs(2),
            )
            .unwrap();
            Self {
                id,
                dir,
                key,
                store,
                state,
                workspace,
                link,
                worker,
                events,
                worker_status: None,
                epoch: 0,
                seen: Seen::new(),
                uploaded: 0,
                generation: 0,
                known: HashMap::new(),
                sent: HashMap::new(),
                in_flight: VecDeque::new(),
            }
        }

        fn save_disk_state(&mut self) {
            self.workspace.update(&self.state).unwrap();
            self.store
                .save_state(
                    &serde_json::to_vec(&self.state).unwrap(),
                    &self.workspace.snapshot().unwrap(),
                )
                .unwrap();
        }

        fn save_sync_state(&self) {
            let ds = DiskSyncState {
                device: self.id,
                epoch: self.epoch,
                seen: self.seen.clone(),
                uploaded: self.uploaded,
                known: self
                    .known
                    .iter()
                    .map(|(k, vv)| (*k, vv.encode()))
                    .collect(),
            };
            self.store
                .write_sync_state(&serde_json::to_vec(&ds).unwrap())
                .unwrap();
        }

        fn reboot(&mut self, bucket: &S3Bucket, seed: u64) {
            let store = Store::open_for_test(self.dir.clone(), self.key).unwrap();
            let (workspace, state, _) = load_workspace_and_state(&store).unwrap();
            let saved = store
                .read_sync_state()
                .and_then(|b| serde_json::from_slice::<DiskSyncState>(&b).ok())
                .filter(|s| s.device != 0 && s.epoch != 0);
            let (device, epoch, seen, uploaded, known) = match saved {
                Some(s) => {
                    let known = s
                        .known
                        .iter()
                        .filter_map(|(k, v)| Some((*k, VersionVector::decode(v).ok()?)))
                        .collect();
                    (s.device, s.epoch, s.seen, s.uploaded, known)
                }
                // Matches `Model::start_sync`: missing/cleared `sync.qe` allocates a fresh device id.
                None => (self.id + 100, 0, Seen::new(), 0, HashMap::new()),
            };
            workspace.doc().set_peer_id(device * 1000 + 999).unwrap();
            let link = bucket.new_netem_link(seed);
            let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
            let (tx, events) = mpsc::unbounded();
            let worker = Worker::new_for_test(
                &code,
                device,
                seen.clone(),
                epoch,
                uploaded,
                tx,
                2,
                Duration::from_secs(2),
            )
            .unwrap();
            self.id = device;
            self.store = store;
            self.workspace = workspace;
            self.state = state;
            self.link = link;
            self.worker = worker;
            self.events = events;
            self.worker_status = None;
            self.epoch = epoch;
            self.seen = seen;
            self.uploaded = uploaded;
            self.generation = 0;
            self.sent = known.clone();
            self.known = known;
            self.in_flight.clear();

            // Queue any unsynced workspace & stored notes just like `Model::start_sync`.
            self.enqueue_key(DocKey::Workspace);
            for id in find_unsynced_notes(&self.store, &HashSet::new(), &self.sent).unwrap() {
                self.enqueue_key(DocKey::Note(id));
            }
        }

        fn enqueue_key(&mut self, key: DocKey) {
            let doc = match key {
                DocKey::Workspace => self.workspace.doc().clone(),
                DocKey::Note(id) => {
                    let doc = LoroDoc::new();
                    if let Some(bytes) = self.store.read_doc(id).unwrap() {
                        doc.import(&bytes).unwrap();
                    }
                    doc
                }
            };
            let from = self.sent.get(&key).cloned().unwrap_or_default();
            let to = doc.oplog_vv();
            if from.includes_vv(&to) {
                return;
            }
            let bytes = doc.export(ExportMode::updates(&from)).unwrap();
            self.sent.insert(key, to.clone());
            self.in_flight.push_back(vec![(key, to)]);
            self.worker.push_command(Command::Upload {
                batch: Batch(vec![(key, bytes)]),
                generation: self.generation,
            });
        }

        fn step(&mut self) -> Status {
            let st = self.worker.step_once(&mut self.worker_status);
            while let Ok(ev) = self.events.try_recv() {
                match ev {
                    Event::Uploaded { seq, epoch } => {
                        let batch = self.in_flight.pop_front().unwrap_or_default();
                        for (k, vv) in batch {
                            self.known.entry(k).or_default().merge(&vv);
                        }
                        self.uploaded = seq;
                        self.epoch = epoch;
                        self.save_sync_state();
                    }
                    Event::UploadDropped => {
                        self.in_flight.pop_front();
                    }
                    Event::Remote {
                        batches,
                        seen,
                        epoch,
                        generation,
                    } => {
                        let wiped = generation != self.generation;
                        if wiped {
                            self.generation = generation;
                            self.epoch = epoch;
                            self.uploaded = 0;
                            self.known.clear();
                            self.sent.clear();
                            for entry in &mut self.in_flight {
                                entry.clear();
                            }
                        } else if epoch != 0 {
                            self.epoch = epoch;
                        }
                        let mut ws_updates = Vec::new();
                        let mut note_updates: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
                        for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                            match key {
                                DocKey::Workspace => ws_updates.push(bytes),
                                DocKey::Note(id) => note_updates.entry(id).or_default().push(bytes),
                            }
                        }
                        let notes_seen: HashSet<u64> = note_updates.keys().copied().collect();
                        for (id, updates) in note_updates {
                            let (range, has_pending) =
                                apply_to_stored_note(&self.store, id, &updates).unwrap();
                            assert!(!has_pending);
                            record_received_range(
                                self.known.entry(DocKey::Note(id)).or_default(),
                                &range,
                            );
                            if record_received_range(
                                self.sent.entry(DocKey::Note(id)).or_default(),
                                &range,
                            ) {
                                self.enqueue_key(DocKey::Note(id));
                            }
                        }
                        if !ws_updates.is_empty() {
                            let prev_live: HashSet<u64> = self
                                .state
                                .windows
                                .iter()
                                .flat_map(|w| w.tabs.iter().map(|t| t.id))
                                .collect();
                            let prev_archived: HashSet<u64> =
                                self.state.archived.iter().map(|a| a.id).collect();
                            let (range, has_pending) = self.workspace.import(&ws_updates).unwrap();
                            assert!(!has_pending);
                            record_received_range(
                                self.known.entry(DocKey::Workspace).or_default(),
                                &range,
                            );
                            if record_received_range(
                                self.sent.entry(DocKey::Workspace).or_default(),
                                &range,
                            ) {
                                self.enqueue_key(DocKey::Workspace);
                            }
                            let local = std::mem::take(&mut self.state);
                            self.state = self.workspace.project(local);
                            self.state.normalize();
                            let live: HashSet<u64> = self
                                .state
                                .windows
                                .iter()
                                .flat_map(|w| w.tabs.iter().map(|t| t.id))
                                .collect();
                            reconcile_doc_dirs(
                                &self.store,
                                &prev_live,
                                &live,
                                &prev_archived,
                                &self.state.archived,
                            );
                            self.store
                                .save_state(
                                    &serde_json::to_vec(&self.state).unwrap(),
                                    &self.workspace.snapshot().unwrap(),
                                )
                                .unwrap();
                        }
                        let live: HashSet<u64> = self
                            .state
                            .windows
                            .iter()
                            .flat_map(|w| w.tabs.iter().map(|t| t.id))
                            .collect();
                        for &id in &notes_seen {
                            if !live.contains(&id) {
                                let _ = self.store.archive_doc(id);
                            }
                        }
                        self.seen = seen;
                        if wiped {
                            self.enqueue_key(DocKey::Workspace);
                            for id in
                                find_unsynced_notes(&self.store, &HashSet::new(), &self.sent)
                                    .unwrap()
                            {
                                self.enqueue_key(DocKey::Note(id));
                            }
                        }
                        self.save_sync_state();
                    }
                    Event::WantSnapshot => {
                        let open_entries =
                            vec![(DocKey::Workspace, self.workspace.snapshot().unwrap())];
                        let batch =
                            build_snapshot_batch(&self.store, &HashSet::new(), open_entries)
                                .unwrap();
                        let mut covers = self.seen.clone();
                        covers.insert(self.id, self.uploaded);
                        self.worker.push_command(Command::Snapshot {
                            batch,
                            covers,
                            epoch: self.epoch,
                            generation: self.generation,
                        });
                    }
                    Event::Status(_) => {}
                }
            }
            st
        }

        fn edit_note(&mut self, note_id: u64, delta: &str, clear: bool) {
            let doc = LoroDoc::new();
            doc.set_peer_id(self.id * 1000 + note_id).unwrap();
            if let Some(bytes) = self.store.read_doc(note_id).unwrap() {
                doc.import(&bytes).unwrap();
            }
            let text = doc.get_text("text");
            if clear {
                let len = text.len_unicode();
                if len > 0 {
                    text.delete(0, len).unwrap();
                } else {
                    text.insert(0, "x").unwrap();
                    doc.commit();
                    text.delete(0, 1).unwrap();
                }
            } else {
                let len = text.len_unicode();
                text.insert(len, delta).unwrap();
            }
            doc.commit();
            self.store
                .write_doc(note_id, &doc.export(ExportMode::Snapshot).unwrap())
                .unwrap();
            self.enqueue_key(DocKey::Note(note_id));
        }

        fn read_note_text(&self, note_id: u64) -> Option<String> {
            let bytes = self.store.read_doc(note_id).unwrap()?;
            let doc = LoroDoc::new();
            doc.import(&bytes).unwrap();
            Some(doc.get_text("text").to_string())
        }
    }

    impl Drop for DiskDevice {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    let seed = tc.draw(gs::integers::<u64>());
    let corrupt_kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let bucket = S3Bucket::start();
    let mut a = DiskDevice::new(1, &bucket, seed);
    let mut b = DiskDevice::new(2, &bucket, seed ^ 0x4242);
    a.link.slice_bytes.set(64);
    b.link.slice_bytes.set(64);

    // Bootstrap initial window + 3 tabs (10, 11, 12) on Device A and sync to B.
    a.state.windows = vec![WindowState {
        id: 1,
        tabs: vec![
            TabState {
                id: 10,
                ..Default::default()
            },
            TabState {
                id: 11,
                ..Default::default()
            },
            TabState {
                id: 12,
                ..Default::default()
            },
        ],
        active_tab: 10,
        open: true,
        bounds: None,
        last_activated: 1,
    }];
    a.save_disk_state();
    a.enqueue_key(DocKey::Workspace);
    a.edit_note(10, "hello-10", false);
    a.edit_note(11, "hello-11", false);
    // Note 12 intentionally left blank/untouched initially.

    for _ in 0..6 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    // Perform randomized edits, clears, archive/unarchive, and transient faults.
    let rounds = tc.draw(gs::integers::<usize>().min_value(2).max_value(5));
    for round in 0..rounds {
        let on_a = tc.draw(gs::booleans());
        let action = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
        let txt = tc.draw(
            gs::text()
                .alphabet("abcXYZ0123é🦀")
                .min_size(1)
                .max_size(6),
        );
        let dev = if on_a { &mut a } else { &mut b };
        match action {
            0 => {
                // Edit note 10 or 11.
                let id = if tc.draw(gs::booleans()) { 10 } else { 11 };
                dev.edit_note(id, &txt, false);
            }
            1 => {
                // Archive a tab (if window 1 has > 1 tab).
                if let Some(win) = dev.state.windows.first_mut()
                    && win.tabs.len() > 1
                {
                    let removed = win.tabs.pop().unwrap();
                    if win.active_tab == removed.id {
                        win.active_tab = win.tabs[0].id;
                    }
                    let cleared = tc.draw(gs::booleans());
                    if cleared {
                        dev.edit_note(removed.id, "", true);
                    } else {
                        dev.state.archived.push(ArchivedTab {
                            id: removed.id,
                            archived_at: 2000 + round as u64,
                        });
                    }
                    let _ = dev.store.archive_doc(removed.id);
                    dev.save_disk_state();
                    dev.enqueue_key(DocKey::Workspace);
                }
            }
            2 => {
                // Restore an archived tab (if any).
                if let Some(restored) = dev.state.archived.pop()
                    && let Some(win) = dev.state.windows.first_mut()
                {
                    win.tabs.push(TabState {
                        id: restored.id,
                        ..Default::default()
                    });
                    let _ = dev.store.unarchive_doc(restored.id);
                    dev.save_disk_state();
                    dev.enqueue_key(DocKey::Workspace);
                }
            }
            _ => {
                // Inject a transient fault.
                if tc.draw(gs::booleans()) {
                    bucket.inject_fault(ServerFault::TruncateGetBody {
                        key_prefix: TEST_PREFIX.into(),
                    });
                } else {
                    bucket.inject_fault(ServerFault::HttpStatus {
                        method: None,
                        key_prefix: TEST_PREFIX.into(),
                        status: 503,
                    });
                }
            }
        }
        let _ = a.step();
        let _ = b.step();
    }

    // Mid-run crash & disk corruption on Device B, followed by real reboot (`load_workspace_and_state`).
    match corrupt_kind {
        0 => std::fs::write(b.dir.join("workspace.qe"), b"corrupt-ws").unwrap(),
        1 => std::fs::write(b.dir.join("state.qe"), b"corrupt-state").unwrap(),
        _ => {}
    }
    b.reboot(&bucket, seed ^ 0x9090);

    // Also add one more edit on A while B is rebooting.
    a.edit_note(10, "-after-reboot", false);

    // Converge A, B, and a brand-new DiskDevice C joining from scratch.
    bucket.clear_faults();
    a.link.heal();
    b.link.heal();
    for _ in 0..16 {
        let _ = a.step();
        let _ = b.step();
    }
    for _ in 0..6 {
        assert_eq!(a.step(), Status::Reached);
        assert_eq!(b.step(), Status::Reached);
    }

    let mut c = DiskDevice::new(3, &bucket, seed ^ 0xC0DE);
    for _ in 0..6 {
        assert_eq!(c.step(), Status::Reached);
    }

    // Verify full convergence of Workspace, note texts, and docs/ vs archive/ directories!
    assert_eq!(canonical_ws(&a.state), canonical_ws(&b.state));
    assert_eq!(canonical_ws(&a.state), canonical_ws(&c.state));

    let live_ids: HashSet<u64> = a
        .state
        .windows
        .iter()
        .flat_map(|w| w.tabs.iter().map(|t| t.id))
        .collect();
    for id in [10u64, 11, 12] {
        let ta = a.read_note_text(id);
        let tb = b.read_note_text(id);
        let tc_text = c.read_note_text(id);
        assert_eq!(ta, tb, "a vs b note {id}");
        assert_eq!(ta, tc_text, "a vs c note {id}");

        // Every device must keep stored files in `docs/` iff live, and `archive/` iff non-live.
        for dev in [&a, &b, &c] {
            let in_docs = dev.dir.join("docs").join(format!("{id}.qe")).is_file();
            let in_archive = dev.dir.join("archive").join(format!("{id}.qe")).is_file();
            if ta.is_some() {
                assert_eq!(
                    in_docs,
                    live_ids.contains(&id),
                    "device {} note {id} docs/ placement mismatch (live={})",
                    dev.id,
                    live_ids.contains(&id)
                );
                assert_eq!(
                    in_archive,
                    !live_ids.contains(&id),
                    "device {} note {id} archive/ placement mismatch (live={})",
                    dev.id,
                    live_ids.contains(&id)
                );
            } else {
                assert!(!in_docs && !in_archive, "blank note {id} must have no file on disk");
            }
        }
    }

    let expected_objs = verify_prefix_objects(&bucket, TEST_PREFIX, TEST_KEY, None);
    let actual_objs: BTreeSet<String> = bucket.objects().into_keys().collect();
    assert_eq!(
        actual_objs, expected_objs,
        "bucket must have zero leaked objects after full-stack Store+Workspace+Worker run"
    );
}



