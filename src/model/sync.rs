//! Model layer: what to send to other devices and what to do with what they send.
//! Each document's changes are exported as Loro updates since the version the bucket
//! is known to have; incoming updates are merged into notes (open ones included) and
//! the workspace.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};

use anyhow::Result;
use futures::StreamExt as _;
use gpui::{App, AppContext as _, Task};
use loro::{ExportMode, LoroDoc, VersionRange, VersionVector};
use serde::{Deserialize, Serialize};

use super::{Model, TEXT, title_of};
use crate::{
    bucket::{Batch, Command, DocKey, Event, Seen, Status, Sync, SyncCode},
    state::new_id,
};

const UPLOAD_DELAY: Duration = Duration::from_millis(500);

/// What has been synced, kept across launches.
#[derive(Serialize, Deserialize)]
struct SyncState {
    /// The bucket this is about; another one starts over.
    bucket: String,
    device: u64,
    /// Bucket epoch last observed (`0` for buckets predating epochs or before first head).
    #[serde(default)]
    epoch: u64,
    /// The newest batch of each other device that has been merged.
    seen: Seen,
    /// This device's newest batch in the bucket.
    uploaded: u64,
    /// The version of each document the bucket is known to have.
    known: Vec<(DocKey, Vec<u8>)>,
}

pub struct Session {
    code: SyncCode,
    sync: Sync,
    state: SyncState,
    known: HashMap<DocKey, VersionVector>,
    /// Like `known`, plus uploads that haven't been confirmed yet.
    sent: HashMap<DocKey, VersionVector>,
    /// The versions in each unconfirmed upload, oldest first.
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    changed: HashSet<DocKey>,
    /// Matches `Worker::generation`; bumped on bucket wipe/rollback.
    generation: u64,
    upload_task: Option<Task<()>>,
    scan_task: Option<Task<()>>,
    snapshot_task: Option<Task<()>>,
    /// How the last attempt to reach the bucket went, once there was one.
    reached: Option<Status>,
    /// What `status` returned last.
    shown: SyncStatus,
    /// Once any remote batch fails to apply in this session, freeze `state.seen` so
    /// subsequent cumulative `Event::Remote.seen` updates cannot skip the failed batch.
    remote_apply_failed: bool,
    _events: Task<()>,
}

#[derive(Clone, PartialEq)]
pub enum SyncStatus {
    Connecting,
    UpToDate,
    /// How many documents have changes the bucket doesn't have yet.
    Uploading(usize),
    Offline(usize),
    Failed(String),
}

impl Session {
    pub fn code(&self) -> String {
        self.code.encode()
    }

    pub fn status(&self) -> SyncStatus {
        let pending = self
            .in_flight
            .iter()
            .flatten()
            .map(|(key, _)| key)
            .collect::<HashSet<_>>()
            .len();
        match &self.reached {
            Some(Status::Failed(err)) => SyncStatus::Failed(err.clone()),
            Some(Status::Unreachable) => SyncStatus::Offline(pending),
            _ if pending > 0 => SyncStatus::Uploading(pending),
            Some(Status::Reached) => SyncStatus::UpToDate,
            None => SyncStatus::Connecting,
        }
    }

    fn reset_for_wipe(&mut self, epoch: u64, uploaded: u64, generation: u64) {
        self.state.epoch = epoch;
        self.state.uploaded = uploaded;
        self.state.seen.clear();
        self.known.clear();
        self.sent.clear();
        for entry in &mut self.in_flight {
            entry.clear();
        }
        self.generation = generation;
        self.remote_apply_failed = false;
        self.scan_task = None;
        self.snapshot_task = None;
    }
}

impl Model {
    /// Resumes syncing if this device was set up for it.
    pub fn resume_sync(cx: &mut App) {
        let store = Model::global(cx).store.clone();
        cx.spawn(async move |cx| {
            let code = cx.background_spawn(async move { store.sync_code() }).await;
            let code = match code.and_then(|code| code.map(|c| SyncCode::parse(&c)).transpose()) {
                Ok(Some(code)) => code,
                Ok(None) => return,
                Err(err) => {
                    log::error!("sync: reading the sync code: {err:#}");
                    return;
                }
            };
            cx.update(|cx| {
                Model::update(cx, |model, cx| {
                    if model.sync.is_some() {
                        return;
                    }
                    if let Err(err) = model.start_sync(code, cx) {
                        log::error!("sync: {err:#}");
                    }
                })
            });
        })
        .detach();
    }

    /// Syncs with the bucket in `code` from now on.
    pub fn join_sync(&mut self, code: SyncCode, cx: &mut App) -> Result<()> {
        self.store.set_sync_code(&code.encode())?;
        self.start_sync(code, cx)
    }

    /// Starts syncing with the bucket in `code`.
    fn start_sync(&mut self, code: SyncCode, cx: &mut App) -> Result<()> {
        let bucket = code.bucket_id()?;
        let saved = self
            .store
            .read_sync_state()
            .and_then(|bytes| serde_json::from_slice::<SyncState>(&bytes).ok())
            .filter(|state| state.bucket == bucket && state.device != 0 && state.epoch != 0);
        let mut state = saved.unwrap_or_else(|| SyncState {
            bucket,
            device: new_id(),
            epoch: 0,
            seen: Seen::new(),
            uploaded: 0,
            known: Vec::new(),
        });
        state.seen.remove(&state.device);
        state.seen.retain(|_, n| *n > 0);
        let known: HashMap<_, _> = state
            .known
            .iter()
            .filter_map(|(key, vv)| Some((*key, VersionVector::decode(vv).ok()?)))
            .collect();
        let (events, mut receiver) = futures::channel::mpsc::unbounded();
        let sync = Sync::start(
            &code,
            state.device,
            state.seen.clone(),
            state.epoch,
            state.uploaded,
            events,
        )?;
        let events = cx.spawn(async move |cx| {
            while let Some(event) = receiver.next().await {
                cx.update(|cx| Model::update(cx, |model, cx| model.sync_event(event, cx)));
            }
        });
        self.sync = Some(Session {
            code,
            sync,
            state,
            sent: known.clone(),
            known,
            in_flight: VecDeque::new(),
            changed: HashSet::new(),
            generation: 0,
            upload_task: None,
            scan_task: None,
            snapshot_task: None,
            reached: None,
            shown: SyncStatus::Connecting,
            remote_apply_failed: false,
            _events: events,
        });
        // Whatever the bucket doesn't have yet — open docs immediately, and closed stored
        // notes on a background thread so startup doesn't decrypt every note on the UI thread.
        self.queue_all_docs(cx);
        self.refresh_titles(&HashSet::new(), &HashMap::new(), cx);
        self.menus_changed(cx);
        Ok(())
    }

    fn queue_all_docs(&mut self, cx: &mut App) {
        let open: HashSet<u64> = self.docs.keys().copied().collect();
        self.sync_changed(DocKey::Workspace, cx);
        for &id in &open {
            self.sync_changed(DocKey::Note(id), cx);
        }
        let Some(session) = &mut self.sync else {
            return;
        };
        let store = self.store.clone();
        let sent = session.sent.clone();
        session.scan_task = Some(cx.spawn(async move |cx| {
            let unsynced = cx
                .background_spawn(async move { find_unsynced_notes(&store, &open, &sent) })
                .await;
            match unsynced {
                Ok(ids) if !ids.is_empty() => {
                    cx.update(|cx| {
                        Model::update(cx, |model, cx| {
                            for id in ids {
                                model.sync_changed(DocKey::Note(id), cx);
                            }
                        });
                    });
                }
                Ok(_) => {}
                Err(err) => log::error!("sync: scanning stored notes: {err:#}"),
            }
        }));
    }

    pub fn sync_session(&self) -> Option<&Session> {
        self.sync.as_ref()
    }

    pub(super) fn set_sync_active(&mut self, active: bool) {
        if let Some(session) = &self.sync {
            session.sync.send(Command::Active(active));
        }
    }

    /// Notes that `key` may have changes to upload.
    pub(super) fn sync_changed(&mut self, key: DocKey, cx: &mut App) {
        let Some(session) = &mut self.sync else {
            return;
        };
        session.changed.insert(key);
        if session.upload_task.is_none() {
            session.upload_task = Some(cx.spawn(async move |cx| {
                cx.background_executor().timer(UPLOAD_DELAY).await;
                cx.update(|cx| Model::update(cx, |model, cx| model.upload(cx)));
            }));
        }
    }

    fn upload(&mut self, cx: &mut App) {
        let Some(session) = &mut self.sync else {
            return;
        };
        session.upload_task = None;
        let changed: Vec<_> = session.changed.drain().collect();
        let mut batch = Batch::default();
        let mut versions = Vec::new();
        for key in changed {
            let doc = match self.loro_doc(key, cx) {
                Ok(doc) => doc,
                Err(err) => {
                    log::error!("sync: reading {key:?}: {err:#}");
                    continue;
                }
            };
            let session = self.sync.as_mut().expect("session");
            let from = session.sent.get(&key).cloned().unwrap_or_default();
            let to = doc.oplog_vv();
            if from.includes_vv(&to) {
                continue;
            }
            match doc.export(ExportMode::updates(&from)) {
                Ok(bytes) => {
                    batch.0.push((key, bytes));
                    session.sent.entry(key).or_default().merge(&to);
                    versions.push((key, to));
                }
                Err(err) => log::error!("sync: exporting {key:?}: {err:#}"),
            }
        }
        let session = self.sync.as_mut().expect("session");
        if !batch.0.is_empty() {
            session.in_flight.push_back(versions);
            session.sync.send(Command::Upload {
                batch,
                generation: session.generation,
            });
            self.sync_status_changed();
        }
    }

    fn sync_status_changed(&mut self) {
        let Some(session) = &mut self.sync else {
            return;
        };
        let status = session.status();
        if status != session.shown {
            session.shown = status;
            self.sync_status_generation += 1;
        }
    }

    /// The current Loro document for `key`, loaded from disk if it isn't open.
    fn loro_doc(&self, key: DocKey, cx: &App) -> Result<LoroDoc> {
        Ok(match key {
            DocKey::Workspace => self.workspace.doc().clone(),
            DocKey::Note(id) => match self.docs.get(&id) {
                Some(doc) => {
                    let doc = doc.read(cx);
                    if let Some(err) = &doc.load_error {
                        anyhow::bail!("not loaded: {err}");
                    }
                    doc.note().clone()
                }
                None => {
                    let doc = LoroDoc::new();
                    if let Some(bytes) = self.store.read_doc(id)? {
                        doc.import(&bytes)?;
                    }
                    doc
                }
            },
        })
    }

    fn sync_event(&mut self, event: Event, cx: &mut App) {
        let Some(session) = &mut self.sync else {
            return;
        };
        match event {
            Event::Uploaded { seq, epoch } => {
                let batch = session.in_flight.pop_front().unwrap_or_default();
                for (key, vv) in batch {
                    session.known.entry(key).or_default().merge(&vv);
                }
                session.state.uploaded = seq;
                session.state.epoch = epoch;
                self.save_sync_state();
                self.sync_status_changed();
            }
            Event::UploadDropped => {
                session.in_flight.pop_front();
                self.sync_status_changed();
            }
            Event::Remote {
                batches,
                seen,
                epoch,
                generation,
            } => {
                let wiped = generation != session.generation;
                if wiped {
                    session.reset_for_wipe(epoch, 0, generation);
                } else if epoch != 0 {
                    session.state.epoch = epoch;
                }
                if batches.is_empty() {
                    if let Some(session) = &mut self.sync {
                        if !session.remote_apply_failed {
                            session.state.seen = seen;
                        } else {
                            session
                                .state
                                .seen
                                .retain(|d, s| seen.get(d).is_some_and(|&n| *s <= n));
                        }
                    }
                } else {
                    let applied = self.apply_remote(batches, cx);
                    if let Some(session) = &mut self.sync {
                        if !applied {
                            session.remote_apply_failed = true;
                        } else if !session.remote_apply_failed {
                            session.state.seen = seen;
                        }
                    }
                }
                if wiped {
                    self.queue_all_docs(cx);
                    self.sync_status_changed();
                }
                self.save_sync_state();
            }
            Event::WantSnapshot => self.send_snapshot(cx),
            Event::Status(status) => {
                session.reached = Some(status);
                self.sync_status_changed();
            }
        }
    }

    fn save_sync_state(&mut self) {
        let Some(session) = &mut self.sync else {
            return;
        };
        session.state.known = session
            .known
            .iter()
            .map(|(key, vv)| (*key, vv.encode()))
            .collect();
        let result = serde_json::to_vec(&session.state)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| self.store.write_sync_state(&bytes));
        if let Err(err) = result {
            log::error!("saving sync state: {err:#}");
        }
    }

    /// Records that the bucket has the updates in `range` for `key`, which came from it.
    fn note_received(&mut self, key: DocKey, range: &VersionRange, cx: &mut App) {
        let Some(session) = &mut self.sync else {
            return;
        };
        record_received_range(session.known.entry(key).or_default(), range);
        let sent_gap = record_received_range(session.sent.entry(key).or_default(), range);
        if sent_gap {
            self.sync_changed(key, cx);
        }
    }

    /// Merges other devices' batches: notes first, so tabs that appear have content.
    /// Returns whether every note and workspace update applied without error.
    fn apply_remote(&mut self, batches: Vec<Batch>, cx: &mut App) -> bool {
        let mut all_ok = true;
        let mut workspace = Vec::new();
        let mut notes: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        for (key, bytes) in batches.into_iter().flat_map(|batch| batch.0) {
            match key {
                DocKey::Workspace => workspace.push(bytes),
                DocKey::Note(0) => log::warn!("sync: ignoring note with invalid id 0"),
                DocKey::Note(id) => notes.entry(id).or_default().push(bytes),
            }
        }
        let notes_seen: HashSet<u64> = notes.keys().copied().collect();
        let mut closed_titles: HashMap<u64, String> = HashMap::new();
        for (id, updates) in notes {
            let result = match self.docs.get(&id) {
                Some(doc) => doc.update(cx, |doc, cx| doc.apply_remote(&updates, cx)),
                None => apply_to_stored_note_with_title(&self.store, id, &updates).map(
                    |(range, has_pending, has_history, title)| {
                        if has_history {
                            self.fresh_tabs.remove(&id);
                        }
                        closed_titles.insert(id, title);
                        (range, has_pending, false)
                    },
                ),
            };
            match result {
                Ok((range, has_pending, saved_local)) => {
                    self.note_received(DocKey::Note(id), &range, cx);
                    if saved_local {
                        self.sync_changed(DocKey::Note(id), cx);
                    }
                    if has_pending {
                        all_ok = false;
                    }
                }
                Err(err) => {
                    log::error!("sync: merging note {id}: {err:#}");
                    all_ok = false;
                }
            }
        }
        if !workspace.is_empty() {
            match self.apply_remote_workspace(&workspace, cx) {
                Ok(has_pending) => {
                    if has_pending {
                        all_ok = false;
                    }
                }
                Err(err) => {
                    log::error!("sync: merging windows and tabs: {err:#}");
                    all_ok = false;
                }
            }
        }
        // A concurrent remote edit for a non-live tab (already archived or cleared-and-closed)
        // whose file did not yet exist on disk writes to `docs/<id>.qe` via `Store::write_doc`;
        // move it to `archive/` even when this batch carried no workspace updates.
        let live: HashSet<u64> = self
            .state
            .windows
            .iter()
            .flat_map(|w| w.tabs.iter().map(|t| t.id))
            .collect();
        for &id in &notes_seen {
            if !live.contains(&id)
                && let Err(err) = self.store.archive_doc(id)
            {
                log::error!("archiving doc {id}: {err:#}");
            }
        }
        self.refresh_titles(&notes_seen, &closed_titles, cx);
        all_ok
    }

    /// Updates the menus' titles of closed notes that changed or are new here.
    fn refresh_titles(
        &mut self,
        changed: &HashSet<u64>,
        known_titles: &HashMap<u64, String>,
        cx: &mut App,
    ) {
        let stale: Vec<u64> = self
            .state
            .windows
            .iter()
            .flat_map(|w| &w.tabs)
            .filter(|t| !self.docs.contains_key(&t.id))
            .filter(|t| t.title.is_empty() || changed.contains(&t.id))
            .map(|t| t.id)
            .collect();
        let mut renamed = false;
        for id in stale {
            let title = match known_titles.get(&id) {
                Some(title) => title.clone(),
                None => {
                    let Ok(doc) = self.loro_doc(DocKey::Note(id), cx) else {
                        continue;
                    };
                    title_of(&doc.get_text(TEXT).to_string())
                }
            };
            if let Some(tab) = self.tab_mut(id)
                && tab.title != title
            {
                tab.title = title;
                renamed = true;
            }
        }
        if renamed {
            self.menus_changed(cx);
        }
    }

    fn apply_remote_workspace(&mut self, updates: &[Vec<u8>], cx: &mut App) -> Result<bool> {
        // Flush pending local edits into the tree first so the merge keeps them; if there
        // are none, keep the receive path a pure CRDT merge so arrival order cannot
        // synthesize divergent local ops or echo-upload back to the bucket.
        let had_local_edits = self.save_state_task.take().is_some();
        if had_local_edits {
            if let Err(err) = self.workspace.update(&self.state) {
                self.mark_dirty(cx);
                return Err(err);
            }
        }
        let prev_live: HashSet<u64> = self
            .state
            .windows
            .iter()
            .flat_map(|w| w.tabs.iter().map(|t| t.id))
            .collect();
        let prev_archived: HashSet<u64> = self.state.archived.iter().map(|t| t.id).collect();
        let (range, has_pending) = match self.workspace.import(updates) {
            Ok(result) => result,
            Err(err) => {
                if had_local_edits {
                    self.mark_dirty(cx);
                }
                return Err(err);
            }
        };
        self.note_received(DocKey::Workspace, &range, cx);
        let local = std::mem::take(&mut self.state);
        self.state = self.workspace.project(local);
        self.state.normalize();

        // Notes that left every window were archived or deleted elsewhere.
        let live: HashSet<u64> = self
            .state
            .windows
            .iter()
            .flat_map(|w| w.tabs.iter().map(|t| t.id))
            .collect();
        self.fresh_tabs.retain(|id| live.contains(id));
        let gone: Vec<u64> = self
            .docs
            .keys()
            .copied()
            .filter(|id| !live.contains(id))
            .collect();
        for id in gone {
            if let Some(doc) = self.docs.remove(&id)
                && doc.update(cx, |doc, cx| doc.save(cx))
            {
                self.sync_changed(DocKey::Note(id), cx);
            }
        }
        reconcile_doc_dirs(
            &self.store,
            &prev_live,
            &live,
            &prev_archived,
            &self.state.archived,
        );
        self.structure_generation += 1;
        self.menu_generation += 1;
        if had_local_edits {
            self.sync_changed(DocKey::Workspace, cx);
        }
        let state = serde_json::to_vec(&self.state)?;
        let workspace = self.workspace.snapshot()?;
        if let Err(err) = self.store.save_state(&state, &workspace) {
            self.mark_dirty(cx);
            return Err(err);
        }
        Ok(has_pending)
    }

    /// Sends everything there is, so the bucket can drop the batches it includes.
    /// Open docs are snapshotted on the UI thread; closed stored notes are decrypted and
    /// exported on a background thread so compaction never blocks the UI.
    fn send_snapshot(&mut self, cx: &mut App) {
        let Some(session) = &self.sync else {
            return;
        };
        let generation = session.generation;
        if session.remote_apply_failed {
            session.sync.send(Command::CancelSnapshot { generation });
            return;
        }
        let open_ids: HashSet<u64> = self.docs.keys().copied().collect();
        let open_entries = (|| -> Result<Vec<(DocKey, Vec<u8>)>> {
            let mut entries = Vec::with_capacity(open_ids.len() + 1);
            entries.push((DocKey::Workspace, self.workspace.snapshot()?));
            for &id in &open_ids {
                let doc = self.loro_doc(DocKey::Note(id), cx)?;
                if !doc.oplog_vv().is_empty() {
                    entries.push((DocKey::Note(id), doc.export(ExportMode::Snapshot)?));
                }
            }
            Ok(entries)
        })();
        let open_entries = match open_entries {
            Ok(entries) => entries,
            Err(err) => {
                log::error!("sync: building snapshot: {err:#}");
                if let Some(session) = &self.sync {
                    session.sync.send(Command::CancelSnapshot { generation });
                }
                return;
            }
        };
        let Some(session) = &mut self.sync else {
            return;
        };
        let mut covers = session.state.seen.clone();
        covers.insert(session.state.device, session.state.uploaded);
        let epoch = session.state.epoch;
        let store = self.store.clone();
        session.snapshot_task = Some(cx.spawn(async move |cx| {
            let result = cx
                .background_spawn(async move {
                    build_snapshot_batch(&store, &open_ids, open_entries)
                })
                .await;
            cx.update(|cx| {
                Model::update(cx, |model, _| {
                    let Some(session) = &mut model.sync else {
                        return;
                    };
                    session.snapshot_task = None;
                    if session.generation != generation {
                        return;
                    }
                    if session.remote_apply_failed {
                        session.sync.send(Command::CancelSnapshot { generation });
                        return;
                    }
                    match result {
                        Ok(batch) => {
                            session.sync.send(Command::Snapshot {
                                batch,
                                covers,
                                epoch,
                                generation,
                            });
                        }
                        Err(err) => {
                            log::error!("sync: building snapshot: {err:#}");
                            session.sync.send(Command::CancelSnapshot { generation });
                        }
                    }
                });
            });
        }));
    }
}

/// Completes a compaction snapshot on a background thread by reading, decrypting, and
/// exporting all closed stored notes not already included in `open_entries`.
pub(crate) fn build_snapshot_batch(
    store: &crate::store::Store,
    open_ids: &HashSet<u64>,
    mut entries: Vec<(DocKey, Vec<u8>)>,
) -> Result<Batch> {
    for id in store.doc_ids()? {
        if open_ids.contains(&id) {
            continue;
        }
        let Some(bytes) = store.read_doc(id)? else {
            continue;
        };
        let doc = LoroDoc::new();
        doc.import(&bytes)?;
        if !doc.oplog_vv().is_empty() {
            entries.push((DocKey::Note(id), doc.export(ExportMode::Snapshot)?));
        }
    }
    Ok(Batch(entries))
}

/// Advances `vv` by the ranges in `range` that connect contiguously to `vv`
/// (`start <= current < end`). Returns `true` if any non-empty range had a causal
/// gap (`start > current`), indicating the bucket is missing `[current..start)`
/// that this device already has locally and should upload to heal the bucket.
pub(crate) fn record_received_range(vv: &mut VersionVector, range: &VersionRange) -> bool {
    let mut has_gap = false;
    for (&peer, &(start, end)) in range.iter() {
        if start < 0 || end <= start {
            continue;
        }
        let current = vv.get(&peer).copied().unwrap_or(0);
        if start > current {
            has_gap = true;
        } else if current < end {
            vv.insert(peer, end);
        }
    }
    has_gap
}

/// Scans closed stored notes on disk and returns those with operations not yet in `sent`.
pub(crate) fn find_unsynced_notes(
    store: &crate::store::Store,
    open: &HashSet<u64>,
    sent: &HashMap<DocKey, VersionVector>,
) -> Result<Vec<u64>> {
    let mut unsynced = Vec::new();
    for id in store.doc_ids()? {
        if open.contains(&id) {
            continue;
        }
        let bytes = match store.read_doc(id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(err) => {
                log::error!("sync: reading note {id}: {err:#}");
                continue;
            }
        };
        let doc = LoroDoc::new();
        if let Err(err) = doc.import(&bytes) {
            log::error!("sync: importing note {id}: {err:#}");
            continue;
        }
        let to = doc.oplog_vv();
        let already_sent = sent
            .get(&DocKey::Note(id))
            .map_or_else(|| to.is_empty(), |from| from.includes_vv(&to));
        if !already_sent {
            unsynced.push(id);
        }
    }
    Ok(unsynced)
}

#[cfg(test)]
pub(crate) fn apply_to_stored_note(
    store: &crate::store::Store,
    id: u64,
    updates: &[Vec<u8>],
) -> Result<(VersionRange, bool)> {
    let (range, has_pending, _, _) = apply_to_stored_note_with_title(store, id, updates)?;
    Ok((range, has_pending))
}

fn apply_to_stored_note_with_title(
    store: &crate::store::Store,
    id: u64,
    updates: &[Vec<u8>],
) -> Result<(VersionRange, bool, bool, String)> {
    let doc = LoroDoc::new();
    if let Some(bytes) = store.read_doc(id)? {
        doc.import(&bytes)?;
    }
    let status = doc.import_batch(updates)?;
    let has_pending = status.pending.is_some();
    if let Some(pending) = &status.pending {
        log::warn!("sync: note {id} has pending causal updates: {pending:?}");
    }
    let has_history = !doc.oplog_vv().is_empty();
    if has_history {
        store.write_doc(id, &doc.export(ExportMode::Snapshot)?)?;
    }
    let title = title_of(&doc.get_text(TEXT).to_string());
    Ok((status.success, has_pending, has_history, title))
}

/// Keeps `docs/` and `archive/` aligned with the live window tabs and archive list:
/// notes that left every window (archived, cleared-and-closed, or remotely deleted)
/// move to `archive/`, and notes that entered a window move back to `docs/`.
pub(crate) fn reconcile_doc_dirs(
    store: &crate::store::Store,
    prev_live: &HashSet<u64>,
    live: &HashSet<u64>,
    prev_archived: &HashSet<u64>,
    archived: &[crate::state::ArchivedTab],
) {
    for &id in prev_live {
        if !live.contains(&id)
            && let Err(err) = store.archive_doc(id)
        {
            log::error!("archiving doc {id}: {err:#}");
        }
    }
    for tab in archived {
        if !prev_archived.contains(&tab.id)
            && !prev_live.contains(&tab.id)
            && !live.contains(&tab.id)
            && let Err(err) = store.archive_doc(tab.id)
        {
            log::error!("archiving doc {}: {err:#}", tab.id);
        }
    }
    for &id in live {
        if !prev_live.contains(&id)
            && let Err(err) = store.unarchive_doc(id)
        {
            log::error!("unarchiving doc {id}: {err:#}");
        }
    }
}
