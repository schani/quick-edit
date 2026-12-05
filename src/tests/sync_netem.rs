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
    store::open_with,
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
    link: NetemLink,
    worker: Worker,
    events: UnboundedReceiver<Event>,
    worker_status: Option<Status>,
    last_status: Option<Status>,
    notes: BTreeMap<u64, LoroDoc>,
    workspace: Workspace,
    ws_state: State,
    seen: Seen,
    uploaded: u64,
    known: HashMap<DocKey, VersionVector>,
    sent: HashMap<DocKey, VersionVector>,
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    snapshot_after: u64,
}

impl Device {
    fn new(id: u64, bucket: &S3Bucket, seed: u64, snapshot_after: u64) -> Self {
        let link = bucket.new_netem_link(seed);
        let code = link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
        let (tx, events) = mpsc::unbounded();
        let worker = Worker::new_for_test(
            &code,
            id,
            Seen::new(),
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
            link,
            worker,
            events,
            worker_status: None,
            last_status: None,
            notes,
            workspace,
            ws_state: State::default(),
            seen: Seen::new(),
            uploaded: 0,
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
        self.worker
            .push_command(Command::Upload(Batch(vec![(key, bytes)])));
    }

    /// Runs one sync step (`flush` + `poll`) and drains all resulting events just like `Model::sync_event`.
    fn step(&mut self) -> Status {
        let st = self.worker.step_once(&mut self.worker_status);
        self.drain_events();
        st
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Uploaded { seq } => {
                    for (key, vv) in self.in_flight.pop_front().unwrap_or_default() {
                        self.known.entry(key).or_default().merge(&vv);
                    }
                    self.uploaded = seq;
                }
                Event::Remote { batches, seen } => {
                    self.apply_remote(batches);
                    self.seen = seen;
                }
                Event::WantSnapshot => {
                    self.enqueue_snapshot();
                }
                Event::Status(status) => {
                    self.last_status = Some(status);
                }
            }
        }
    }

    fn note_received(&mut self, key: DocKey, range: &VersionRange) {
        for map in [&mut self.known, &mut self.sent] {
            let vv = map.entry(key).or_default();
            for (&peer, &(_, end)) in range.iter() {
                if vv.get(&peer).is_none_or(|&counter| counter < end) {
                    vv.insert(peer, end);
                }
            }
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
            let doc = self.notes.entry(id).or_insert_with(|| {
                let d = LoroDoc::new();
                d.set_peer_id(self.id * 100 + id).unwrap();
                d
            });
            let status = doc.import_batch(&updates).expect("import note updates");
            self.note_received(DocKey::Note(id), &status.success);
        }
        if !ws_updates.is_empty() {
            self.workspace.update(&self.ws_state).unwrap();
            let range = self.workspace.import(&ws_updates).expect("import ws updates");
            self.note_received(DocKey::Workspace, &range);
            let local = std::mem::take(&mut self.ws_state);
            self.ws_state = self.workspace.project(local);
        }
    }

    fn enqueue_snapshot(&mut self) {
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
        let mut covers = self.seen.clone();
        covers.insert(self.id, self.uploaded);
        self.worker.push_command(Command::Snapshot { batch, covers });
    }

    /// Simulates quitting/crashing and restarting the device from persisted `seen` and `known`.
    fn restart(&mut self) {
        let code = self.link.sync_code(TEST_BUCKET, TEST_PREFIX, TEST_KEY);
        let (tx, events) = mpsc::unbounded();
        self.worker = Worker::new_for_test(
            &code,
            self.id,
            self.seen.clone(),
            tx,
            self.snapshot_after,
            Duration::from_secs(2),
        )
        .expect("recreate worker");
        self.events = events;
        self.worker_status = None;
        self.last_status = None;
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

    /// Heals all `tokio-netem` links & server faults, drives all devices until quiescent,
    /// and asserts full convergence to the Oracle across all notes and workspace state.
    fn heal_and_verify_convergence(&mut self) {
        self.bucket.clear_faults();
        for d in &self.devices {
            d.link.heal();
        }

        // Run bounded sync rounds so all pending uploads, snapshots, and remote polls settle.
        for _round in 0..12 {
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
        for d in &self.devices {
            assert_eq!(
                d.canonical_workspace(),
                expected_ws,
                "WORKSPACE CONVERGENCE FAILURE for device {}; trace={:?}",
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
        let s = tc.draw(
            gs::text()
                .alphabet("abc123 \n🚀")
                .min_size(1)
                .max_size(6),
        );

        let update = {
            let dev = &mut c.devices[dev_idx];
            let doc = dev.notes.get(&note_id).unwrap();
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
            text.insert(pos, &s).unwrap();
            doc.commit();
            let upd = doc.export(ExportMode::all_updates()).unwrap();
            dev.enqueue_upload(DocKey::Note(note_id));
            upd
        };
        c.oracle_notes.get(&note_id).unwrap().import(&update).unwrap();
        c.trace.push(format!("edit_note(dev={}, note={note_id}, +{s:?})", dev_idx + 1));
    }

    #[rule(weight = 2)]
    fn edit_workspace(&mut self, tc: TestCase) {
        let mut c = self.cluster.lock().unwrap();
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(c.devices.len() - 1));
        c.next_id += 2;
        let wid = c.next_id - 1;
        let tid = c.next_id;
        let add_window = tc.draw(gs::booleans());

        let update = {
            let dev = &mut c.devices[dev_idx];
            if add_window || dev.ws_state.windows.is_empty() {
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
            } else {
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
            dev.workspace.update(&dev.ws_state).unwrap();
            let upd = dev.workspace.doc().export(ExportMode::all_updates()).unwrap();
            dev.enqueue_upload(DocKey::Workspace);
            upd
        };
        c.oracle_workspace.import(&[update]).unwrap();
        c.trace.push(format!("edit_ws(dev={})", dev_idx + 1));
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
        let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(6));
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
                // Mid-body TCP reset while downloading a remote log!
                c.bucket.inject_fault(ServerFault::TruncateGetBody {
                    key_prefix: format!("{TEST_PREFIX}log/"),
                });
                c.trace.push("fault(TruncateGetBody log/)".into());
            }
            3 => {
                // Transient HTTP 503 on GET log/
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("GET"),
                    key_prefix: format!("{TEST_PREFIX}log/"),
                    status: 503,
                });
                c.trace.push("fault(503 GET log/)".into());
            }
            4 => {
                // Transient HTTP 429 on PUT head
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("PUT"),
                    key_prefix: format!("{TEST_PREFIX}head"),
                    status: 429,
                });
                c.trace.push("fault(429 PUT head)".into());
            }
            5 => {
                // Transient HTTP 500 on DELETE (e.g. during snapshot compaction)
                c.bucket.inject_fault(ServerFault::HttpStatus {
                    method: Some("DELETE"),
                    key_prefix: TEST_PREFIX.into(),
                    status: 500,
                });
                c.trace.push("fault(500 DELETE)".into());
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
        c.devices[dev_idx].restart();
        c.trace.push(format!("restart(dev={})", dev_idx + 1));
    }

    #[invariant(always_run)]
    fn bucket_integrity(&self, _: TestCase) {
        self.cluster.lock().unwrap().check_bucket_integrity();
    }
}

#[hegel::test(test_cases = 25)]
fn hegel_state_machine_sync_under_netem(tc: TestCase) {
    let seed = tc.draw(gs::integers::<u64>());
    let snapshot_after = tc.draw(gs::integers::<u64>().min_value(2).max_value(4));
    let cluster = Arc::new(Mutex::new(Cluster::new(3, seed, snapshot_after)));
    let m = SyncNetemMachine {
        cluster: cluster.clone(),
    };
    machine(m).steps(22).run(tc);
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

/// Concurrent Hegel state machine driving 3 REAL background `bucket::Sync` threads
/// simultaneously against one shared S3 bucket through `tokio-netem` proxies with
/// latency, TCP slicing, throttling, partitions, and transient HTTP 503s.
struct LiveDevice {
    id: u64,
    link: NetemLink,
    sync: Sync,
    events: Mutex<UnboundedReceiver<Event>>,
    notes: Mutex<BTreeMap<u64, LoroDoc>>,
    sent: Mutex<HashMap<DocKey, VersionVector>>,
    known: Mutex<HashMap<DocKey, VersionVector>>,
    in_flight: Mutex<VecDeque<Vec<(DocKey, VersionVector)>>>,
    seen: Mutex<Seen>,
    uploaded: Mutex<u64>,
    last_status: Mutex<Option<Status>>,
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
            events: Mutex::new(rx),
            notes: Mutex::new(notes),
            sent: Mutex::new(HashMap::new()),
            known: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(VecDeque::new()),
            seen: Mutex::new(Seen::new()),
            uploaded: Mutex::new(0),
            last_status: Mutex::new(None),
        }
    }

    fn drain(&self) {
        let mut rx = self.events.lock().unwrap();
        while let Ok(event) = rx.try_recv() {
            match event {
                Event::Uploaded { seq } => {
                    let batch = self.in_flight.lock().unwrap().pop_front().unwrap_or_default();
                    let mut known = self.known.lock().unwrap();
                    for (key, vv) in batch {
                        known.entry(key).or_default().merge(&vv);
                    }
                    *self.uploaded.lock().unwrap() = seq;
                }
                Event::Remote { batches, seen } => {
                    let mut notes = self.notes.lock().unwrap();
                    let mut known = self.known.lock().unwrap();
                    let mut sent = self.sent.lock().unwrap();
                    for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
                        if let DocKey::Note(id) = key {
                            let doc = notes.entry(id).or_insert_with(LoroDoc::new);
                            let status = doc.import_batch(&[bytes]).expect("import remote");
                            for map in [&mut *known, &mut *sent] {
                                let vv = map.entry(key).or_default();
                                for (&peer, &(_, end)) in status.success.iter() {
                                    if vv.get(&peer).is_none_or(|&c| c < end) {
                                        vv.insert(peer, end);
                                    }
                                }
                            }
                        }
                    }
                    *self.seen.lock().unwrap() = seen;
                }
                Event::WantSnapshot => {
                    let notes = self.notes.lock().unwrap();
                    let mut batch = Batch::default();
                    for (&id, doc) in notes.iter() {
                        if !doc.oplog_vv().is_empty() {
                            batch.0.push((
                                DocKey::Note(id),
                                doc.export(ExportMode::Snapshot).unwrap(),
                            ));
                        }
                    }
                    let mut covers = self.seen.lock().unwrap().clone();
                    covers.insert(self.id, *self.uploaded.lock().unwrap());
                    self.sync.send(Command::Snapshot { batch, covers });
                }
                Event::Status(s) => {
                    *self.last_status.lock().unwrap() = Some(s);
                }
            }
        }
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
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            for d in &self.devices {
                d.drain();
            }
            let oracle = self.oracle.lock().unwrap();
            let converged = NOTE_IDS.iter().all(|id| {
                let expected = oracle[id].get_text("text").to_string();
                self.devices.iter().all(|d| {
                    d.notes.lock().unwrap()[id].get_text("text").to_string() == expected
                        && *d.last_status.lock().unwrap() == Some(Status::Reached)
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
                        let actual = d.notes.lock().unwrap()[&id].get_text("text").to_string();
                        assert_eq!(
                            actual,
                            expected,
                            "concurrent netem convergence timeout on note {id}, device {} (status={:?}, seen={:?})",
                            d.id,
                            *d.last_status.lock().unwrap(),
                            *d.seen.lock().unwrap()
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
        let s = tc.draw(gs::text().alphabet("xyz01 ").min_size(1).max_size(4));
        let dev = &self.devices[dev_idx];
        let (batch, to, full_upd) = {
            let notes = dev.notes.lock().unwrap();
            let doc = &notes[&note_id];
            let text = doc.get_text("text");
            let len = text.to_string().chars().count();
            let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
            text.insert(pos, &s).unwrap();
            doc.commit();
            let mut sent = dev.sent.lock().unwrap();
            let from = sent.get(&DocKey::Note(note_id)).cloned().unwrap_or_default();
            let to = doc.oplog_vv();
            let bytes = doc.export(ExportMode::updates(&from)).unwrap();
            sent.insert(DocKey::Note(note_id), to.clone());
            let full = doc.export(ExportMode::all_updates()).unwrap();
            (Batch(vec![(DocKey::Note(note_id), bytes)]), to, full)
        };
        self.oracle.lock().unwrap()[&note_id].import(&full_upd).unwrap();
        dev.in_flight
            .lock()
            .unwrap()
            .push_back(vec![(DocKey::Note(note_id), to)]);
        dev.sync.send(Command::Upload(batch));
        dev.drain();
    }

    #[rule(groups = ["concurrent"], weight = 2)]
    fn churn_netem(&self, tc: TestCase) {
        let dev_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(self.devices.len() - 1));
        let delay_ms = tc.draw(gs::integers::<u64>().min_value(0).max_value(5));
        let slice = if tc.draw(gs::booleans()) { 32 } else { 0 };
        let link = &self.devices[dev_idx].link;
        link.delay.set(Duration::from_millis(delay_ms));
        link.slice_bytes.set(slice);
        if tc.draw(gs::booleans()) {
            self.bucket.inject_fault(ServerFault::HttpStatus {
                method: None,
                key_prefix: TEST_PREFIX.into(),
                status: 503,
            });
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

#[hegel::test(test_cases = 5)]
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

        #[rule(groups = ["concurrent"], weight = 2)]
        fn churn_netem(&self, tc: TestCase) {
            self.0.churn_netem(tc);
        }

        #[invariant]
        fn no_plaintext_in_bucket(&self, tc: TestCase) {
            self.0.no_plaintext_in_bucket(tc);
        }
    }

    machine(Runner(harness.clone()))
        .steps(12)
        .min_concurrency(2)
        .max_concurrency(3)
        .run_concurrent(tc);
    harness.verify_convergence();
}
