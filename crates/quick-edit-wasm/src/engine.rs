//! Transport- and storage-agnostic PWA engine shared between native property tests
//! and the `wasm32-unknown-unknown` browser bundle.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::{Result, anyhow};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use futures::{
    channel::mpsc::{self, UnboundedReceiver},
    lock::Mutex as AsyncMutex,
};
use loro::{ExportMode, LoroDoc, VersionRange, VersionVector};
use quick_edit_core::{
    bucket::{
        BACKGROUND_POLL, Batch, Command, DocKey, Event, FOREGROUND_POLL, HttpTransport, RETRY,
        SNAPSHOT_AFTER, Seen, Status, SyncCode, Worker,
    },
    crypto::{doc_aad, open_with, random_key, seal_with},
    note::{
        TEXT, Utf16Edit, apply_utf16_edits, count_words, normalize_line_endings, note_from_text,
        title_of, utf16_edits_from_diff,
    },
    state::{ArchivedTab, MoveTarget, State, TabId, TabState, WindowId, WindowState, new_id, now},
    sync_model::{SyncState, SyncStatus, VaultPayload, record_received_range},
    workspace::Workspace,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::storage::{AsyncStore, META_STATE, META_SYNC, META_VAULT, META_WORKSPACE};

/// Factory that creates an [`HttpTransport`] for a sync session.
pub trait TransportFactory {
    type Transport: HttpTransport;
    fn create(&self) -> Self::Transport;
}

/// Result returned after applying local CodeMirror 6 UTF-16 edits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditAck {
    pub title_changed: bool,
    pub title: String,
    pub word_count: usize,
    pub dirty: bool,
}

/// Content + view state returned when opening a tab in the editor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenedTab {
    pub id: String,
    pub text: String,
    pub title: String,
    pub word_count: usize,
    pub selection: (usize, usize),
    pub scroll_row: u32,
    pub scroll_offset: (f64, f64),
}

/// Serialized UI snapshot of all windows, tabs, and sync status.
/// All 64-bit IDs are decimal strings so JavaScript never truncates past 2^53.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    pub active_window_id: Option<String>,
    pub windows: Vec<WindowView>,
    pub sync_configured: bool,
    pub sync_status: SyncStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowView {
    pub id: String,
    pub title: String,
    pub active_tab_id: String,
    pub open: bool,
    pub tabs: Vec<TabView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabView {
    pub id: String,
    pub title: String,
}

/// Incremental remote edits for an already-open tab so CodeMirror 6 updates smoothly
/// without losing cursor/scroll/undo history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTabDiff {
    pub tab_id: String,
    pub edits: Vec<Utf16Edit>,
    /// Full replacement fallback if `replace_all` is true.
    pub replace_all: Option<String>,
    pub title: String,
    pub word_count: usize,
}

/// Output of one [`PwaEngine::sync_step`] cycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStepReport {
    pub status: SyncStatus,
    pub structure_changed: bool,
    pub remote_edits: Vec<RemoteTabDiff>,
    pub next_poll_ms: u32,
}

struct OpenDoc {
    note: LoroDoc,
    text: String,
    title: String,
    word_count: usize,
    dirty: bool,
}

struct SyncSession<T: HttpTransport> {
    session_id: u64,
    worker: Option<Worker<T>>,
    events: UnboundedReceiver<Event>,
    worker_status: Option<Status>,
    state: SyncState,
    known: HashMap<DocKey, VersionVector>,
    sent: HashMap<DocKey, VersionVector>,
    in_flight: VecDeque<Vec<(DocKey, VersionVector)>>,
    changed: HashSet<DocKey>,
    generation: u64,
    reached: Option<Status>,
    remote_apply_failed: bool,
    active: bool,
}

impl<T: HttpTransport> SyncSession<T> {
    fn status(&self) -> SyncStatus {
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
    }
}

struct Unlocked<T: HttpTransport> {
    local_key: [u8; 32],
    cipher: XChaCha20Poly1305,
    state: State,
    workspace: Workspace,
    active_window: Option<WindowId>,
    /// Auto-created empty window on first boot; never synced until edited and replaced
    /// automatically when remote windows arrive on initial sync.
    placeholder_window: Option<WindowId>,
    docs: HashMap<TabId, OpenDoc>,
    fresh_tabs: HashSet<TabId>,
    state_dirty: bool,
    sync: Option<SyncSession<T>>,
    sync_code_str: Option<String>,
}

impl<T: HttpTransport> Drop for Unlocked<T> {
    fn drop(&mut self) {
        self.local_key.zeroize();
        if let Some(code) = &mut self.sync_code_str {
            code.zeroize();
        }
        for doc in self.docs.values_mut() {
            doc.text.zeroize();
            doc.title.zeroize();
        }
    }
}

pub struct PwaEngine<S: AsyncStore, F: TransportFactory> {
    store: S,
    transports: F,
    snapshot_after: u64,
    unlocked: RefCell<Option<Unlocked<F::Transport>>>,
    io_lock: AsyncMutex<()>,
    next_sync_session_id: Cell<u64>,
}

impl<S: AsyncStore, F: TransportFactory> PwaEngine<S, F> {
    pub fn new(store: S, transports: F) -> Self {
        Self {
            store,
            transports,
            snapshot_after: SNAPSHOT_AFTER,
            unlocked: RefCell::new(None),
            io_lock: AsyncMutex::new(()),
            next_sync_session_id: Cell::new(1),
        }
    }

    pub fn with_snapshot_after(mut self, snapshot_after: u64) -> Self {
        self.snapshot_after = snapshot_after;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.borrow().is_some()
    }

    /// Returns `true` if a Face ID / WebAuthn PRF-wrapped vault already exists in storage.
    pub async fn has_vault(&self) -> Result<bool> {
        Ok(self.store.get_meta(META_VAULT).await?.is_some())
    }

    /// First-time onboarding: generates a fresh local encryption key, optionally validates
    /// and binds `sync_code`, seals the vault under the 32-byte WebAuthn PRF `wrapping_key`,
    /// and unlocks the engine.
    pub async fn setup_vault(
        &self,
        wrapping_key: &[u8; 32],
        sync_code: Option<String>,
    ) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        let parsed_code = sync_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(SyncCode::parse)
            .transpose()?;
        let normalized_code = parsed_code.as_ref().map(SyncCode::encode);
        let local_key = random_key()?;
        let payload = VaultPayload {
            local_key,
            sync_code: normalized_code,
        };
        let sealed = payload.seal(wrapping_key)?;
        self.store.put_meta(META_VAULT, &sealed).await?;
        self.finish_unlock_locked(payload).await
    }

    /// Unlocks an existing vault using the 32-byte WebAuthn PRF `wrapping_key`.
    pub async fn unlock(&self, wrapping_key: &[u8; 32]) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        let sealed = self
            .store
            .get_meta(META_VAULT)
            .await?
            .ok_or_else(|| anyhow!("no QuickEdit vault found"))?;
        let payload = VaultPayload::open(wrapping_key, &sealed)?;
        self.finish_unlock_locked(payload).await
    }

    /// Flushes dirty local data if unlocked, then drops and zeroizes all in-memory secrets
    /// and decrypted note content.
    pub async fn lock(&self) {
        let _guard = self.io_lock.lock().await;
        let _ = self.flush_dirty_locked().await;
        *self.unlocked.borrow_mut() = None;
    }

    /// Configures or replaces the S3 sync code, re-sealing the vault under `wrapping_key`.
    pub async fn join_sync(&self, wrapping_key: &[u8; 32], code_str: &str) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        let code = SyncCode::parse(code_str)?;
        let encoded = code.encode();
        let local_key = self
            .unlocked
            .borrow()
            .as_ref()
            .ok_or_else(|| anyhow!("engine is locked"))?
            .local_key;
        let payload = VaultPayload {
            local_key,
            sync_code: Some(encoded.clone()),
        };
        let sealed = payload.seal(wrapping_key)?;
        self.store.put_meta(META_VAULT, &sealed).await?;
        if let Some(u) = self.unlocked.borrow_mut().as_mut() {
            u.sync_code_str = Some(encoded);
        }
        self.start_sync_locked(code).await
    }

    async fn finish_unlock_locked(&self, payload: VaultPayload) -> Result<()> {
        let cipher = XChaCha20Poly1305::new(&payload.local_key.into());
        let (workspace, mut state, rebuilt) = self.load_workspace_and_state(&cipher).await?;

        let mut fresh_tabs = HashSet::new();
        let mut placeholder_window = None;
        if state.windows.is_empty() {
            let wid = new_id();
            let tid = new_id();
            state.windows.push(WindowState {
                id: wid,
                tabs: vec![TabState {
                    id: tid,
                    ..Default::default()
                }],
                active_tab: tid,
                open: true,
                bounds: None,
                last_activated: 1,
            });
            state.activation_counter = 1;
            fresh_tabs.insert(tid);
            placeholder_window = Some(wid);
        }

        let active_window = pick_active_window(&state);
        let sync_code_str = payload.sync_code.clone();

        *self.unlocked.borrow_mut() = Some(Unlocked {
            local_key: payload.local_key,
            cipher,
            state,
            workspace,
            active_window,
            placeholder_window,
            docs: HashMap::new(),
            fresh_tabs,
            state_dirty: rebuilt && placeholder_window.is_none(),
            sync: None,
            sync_code_str: sync_code_str.clone(),
        });

        if let Some(code_str) = sync_code_str {
            match SyncCode::parse(&code_str) {
                Ok(code) => {
                    if let Err(err) = self.start_sync_locked(code).await {
                        log::error!("sync: starting session: {err:#}");
                    }
                }
                Err(err) => log::error!("sync: invalid stored sync code: {err:#}"),
            }
        }
        Ok(())
    }

    async fn load_workspace_and_state(
        &self,
        cipher: &XChaCha20Poly1305,
    ) -> Result<(Workspace, State, bool)> {
        let state = match self.store.get_meta(META_STATE).await? {
            None => State::default(),
            Some(sealed) => match open_with(cipher, &sealed, b"state")
                .and_then(|bytes| Ok(serde_json::from_slice::<State>(&bytes)?))
            {
                Ok(mut s) => {
                    s.normalize();
                    s
                }
                Err(err) => {
                    log::error!("unreadable state, starting fresh: {err:#}");
                    State::default()
                }
            },
        };

        let workspace = match self.store.get_meta(META_WORKSPACE).await? {
            None => None,
            Some(sealed) => open_with(cipher, &sealed, b"workspace")
                .and_then(|bytes| Workspace::load(Some(&bytes)))
                .inspect_err(|err| log::error!("unreadable workspace: {err:#}"))
                .ok(),
        };

        let (mut workspace, mut state, rebuilt) = match workspace {
            Some(ws) => {
                let state = ws.project(state);
                (ws, state, false)
            }
            None => {
                self.convert_legacy_docs(cipher).await?;
                (Workspace::load(None)?, state, true)
            }
        };
        state.normalize();
        if rebuilt {
            workspace.update(&state)?;
            let _ = self.store.delete_meta(META_SYNC).await;
            let state_bytes = serde_json::to_vec(&state)?;
            let ws_bytes = workspace.snapshot()?;
            let _ = self
                .store
                .put_meta(META_WORKSPACE, &seal_with(cipher, &ws_bytes, b"workspace")?)
                .await;
            let _ = self
                .store
                .put_meta(META_STATE, &seal_with(cipher, &state_bytes, b"state")?)
                .await;
        }
        Ok((workspace, state, rebuilt))
    }

    async fn convert_legacy_docs(&self, cipher: &XChaCha20Poly1305) -> Result<()> {
        for id in self.store.list_doc_ids().await? {
            let Some(sealed) = self.store.get_doc(id).await? else {
                continue;
            };
            let aad = doc_aad(id);
            let res = open_with(cipher, &sealed, &aad)
                .and_then(|bytes| note_from_text(&bytes))
                .and_then(|converted| match converted {
                    Some(bytes) => Ok(Some(seal_with(cipher, &bytes, &aad)?)),
                    None => Ok(None),
                });
            match res {
                Ok(Some(sealed_new)) => {
                    let _ = self.store.put_doc(id, &sealed_new).await;
                }
                Ok(None) => {}
                Err(err) => log::error!("converting doc {id}: {err:#}"),
            }
        }
        Ok(())
    }

    async fn start_sync_locked(&self, code: SyncCode) -> Result<()> {
        let bucket = code.bucket_id()?;
        let cipher = self
            .unlocked
            .borrow()
            .as_ref()
            .ok_or_else(|| anyhow!("engine is locked"))?
            .cipher
            .clone();
        let saved = self
            .store
            .get_meta(META_SYNC)
            .await?
            .and_then(|sealed| open_with(&cipher, &sealed, b"sync").ok())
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
        let (tx, rx) = mpsc::unbounded();
        let worker = Worker::new(
            self.transports.create(),
            &code,
            state.device,
            state.seen.clone(),
            state.epoch,
            state.uploaded,
            tx,
            self.snapshot_after,
        )?;
        let session_id = self.next_sync_session_id.get();
        self.next_sync_session_id.set(session_id.wrapping_add(1).max(1));
        {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked.as_mut().ok_or_else(|| anyhow!("engine is locked"))?;
            u.sync = Some(SyncSession {
                session_id,
                worker: Some(worker),
                events: rx,
                worker_status: None,
                state,
                sent: known.clone(),
                known,
                in_flight: VecDeque::new(),
                changed: HashSet::new(),
                generation: 0,
                reached: None,
                remote_apply_failed: false,
                active: true,
            });
        }
        self.queue_all_docs_locked().await?;
        self.refresh_closed_titles_locked(&HashSet::new(), &HashMap::new())
            .await;
        Ok(())
    }

    pub fn set_active(&self, active: bool) {
        if let Some(u) = self.unlocked.borrow_mut().as_mut()
            && let Some(session) = &mut u.sync
        {
            session.active = active;
        }
    }

    pub fn workspace_snapshot(&self) -> Result<WorkspaceSnapshot> {
        let unlocked = self.unlocked.borrow();
        let u = unlocked
            .as_ref()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let windows = u
            .state
            .windows
            .iter()
            .map(|w| {
                let title = w
                    .tab(w.active_tab)
                    .map(|t| t.title.as_str())
                    .filter(|t| !t.is_empty())
                    .unwrap_or("Untitled")
                    .to_string();
                let tabs = w
                    .tabs
                    .iter()
                    .map(|t| TabView {
                        id: t.id.to_string(),
                        title: if t.title.is_empty() {
                            "Untitled".to_string()
                        } else {
                            t.title.clone()
                        },
                    })
                    .collect();
                WindowView {
                    id: w.id.to_string(),
                    title,
                    active_tab_id: w.active_tab.to_string(),
                    open: w.open,
                    tabs,
                }
            })
            .collect();
        let (sync_configured, sync_status) = match &u.sync {
            Some(s) => (true, s.status()),
            None => (u.sync_code_str.is_some(), SyncStatus::Connecting),
        };
        Ok(WorkspaceSnapshot {
            active_window_id: u.active_window.map(|id| id.to_string()),
            windows,
            sync_configured,
            sync_status,
        })
    }

    /// Lazily loads & decrypts `tab_id` from storage into memory (or returns the cached copy).
    pub async fn open_tab(&self, tab_id: TabId) -> Result<OpenedTab> {
        let _guard = self.io_lock.lock().await;
        let (already_loaded, fresh, cipher) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let already_loaded = u.docs.contains_key(&tab_id);
            let fresh = if already_loaded {
                false
            } else {
                u.fresh_tabs.remove(&tab_id)
            };
            (already_loaded, fresh, u.cipher.clone())
        };
        if !already_loaded {
            let note = LoroDoc::new();
            let mut dirty = false;
            if !fresh {
                let sealed = self.store.get_doc(tab_id).await?;
                if let Some(sealed) = sealed {
                    let bytes = open_with(&cipher, &sealed, &doc_aad(tab_id))?;
                    note.import(&bytes)?;
                }
            }
            let mut text = note.get_text(TEXT).to_string();
            if normalize_line_endings(&mut text) {
                let _ = note.get_text(TEXT).update(&text, Default::default());
                note.commit();
                dirty = true;
            }
            let title = title_of(&text);
            let word_count = count_words(&text);
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            if let Some(tab) = tab_mut(&mut u.state, tab_id)
                && tab.title != title
            {
                tab.title = title.clone();
                u.state_dirty = true;
            }
            u.docs.insert(
                tab_id,
                OpenDoc {
                    note,
                    text,
                    title,
                    word_count,
                    dirty,
                },
            );
        }

        let unlocked = self.unlocked.borrow();
        let u = unlocked
            .as_ref()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let doc = u.docs.get(&tab_id).expect("loaded");
        let tab_state = u
            .state
            .windows
            .iter()
            .find_map(|w| w.tab(tab_id))
            .cloned()
            .unwrap_or(TabState {
                id: tab_id,
                ..Default::default()
            });
        Ok(OpenedTab {
            id: tab_id.to_string(),
            text: doc.text.clone(),
            title: doc.title.clone(),
            word_count: doc.word_count,
            selection: tab_state.selection,
            scroll_row: tab_state.scroll_row,
            scroll_offset: tab_state.scroll_offset,
        })
    }

    /// Applies ordered, non-overlapping CodeMirror 6 UTF-16 edits to an already-open tab.
    /// Zero disk/IndexedDB I/O — call [`flush_dirty`] on a 300ms debounce timer.
    pub fn apply_edits(&self, tab_id: TabId, edits: &[Utf16Edit]) -> Result<EditAck> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let doc = u
            .docs
            .get_mut(&tab_id)
            .ok_or_else(|| anyhow!("tab {tab_id} is not open"))?;
        let changed = apply_utf16_edits(&doc.note, edits)?;
        let mut title_changed = false;
        if changed {
            doc.text = doc.note.get_text(TEXT).to_string();
            doc.word_count = count_words(&doc.text);
            doc.dirty = true;
            if u.placeholder_window.take().is_some() {
                u.state_dirty = true;
            }
            let new_title = title_of(&doc.text);
            if new_title != doc.title {
                doc.title = new_title.clone();
                title_changed = true;
                if let Some(tab) = tab_mut(&mut u.state, tab_id)
                    && tab.title != new_title
                {
                    tab.title = new_title;
                    u.state_dirty = true;
                }
            }
        }
        Ok(EditAck {
            title_changed,
            title: doc.title.clone(),
            word_count: doc.word_count,
            dirty: doc.dirty,
        })
    }

    /// Persists all dirty open documents and dirty workspace/state to encrypted storage,
    /// and marks changed keys for upload on the next sync step.
    pub async fn flush_dirty(&self) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        self.flush_dirty_locked().await
    }

    async fn flush_dirty_locked(&self) -> Result<()> {
        let dirty_ids: Vec<TabId> = {
            let unlocked = self.unlocked.borrow();
            let Some(u) = unlocked.as_ref() else {
                return Ok(());
            };
            u.docs
                .iter()
                .filter_map(|(&id, doc)| doc.dirty.then_some(id))
                .collect()
        };

        for id in dirty_ids {
            let (has_history, sealed_opt) = {
                let mut unlocked = self.unlocked.borrow_mut();
                let Some(u) = unlocked.as_mut() else {
                    return Ok(());
                };
                let Some(doc) = u.docs.get_mut(&id) else {
                    continue;
                };
                let has_history = !doc.note.oplog_vv().is_empty();
                let sealed = if has_history {
                    let bytes = doc.note.export(ExportMode::Snapshot)?;
                    Some(seal_with(&u.cipher, &bytes, &doc_aad(id))?)
                } else {
                    None
                };
                (has_history, sealed)
            };
            if let Some(sealed) = sealed_opt {
                self.store.put_doc(id, &sealed).await?;
            } else if !has_history {
                self.store.delete_doc(id).await?;
            }
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            if let Some(doc) = u.docs.get_mut(&id) {
                doc.dirty = false;
            }
            if has_history
                && let Some(session) = &mut u.sync
            {
                session.changed.insert(DocKey::Note(id));
            }
        }

        let state_flush = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            if !u.state_dirty {
                None
            } else if u.placeholder_window.is_some() {
                // Never publish an untouched bootstrap placeholder window into the synced
                // Loro Workspace CRDT (otherwise pairing a new iPad leaks an empty "Untitled"
                // window into the bucket alongside real desktop windows).
                let state_bytes = serde_json::to_vec(&u.state)?;
                Some((None, seal_with(&u.cipher, &state_bytes, b"state")?))
            } else {
                u.workspace.update(&u.state)?;
                let ws_bytes = u.workspace.snapshot()?;
                let state_bytes = serde_json::to_vec(&u.state)?;
                Some((
                    Some(seal_with(&u.cipher, &ws_bytes, b"workspace")?),
                    seal_with(&u.cipher, &state_bytes, b"state")?,
                ))
            }
        };
        if let Some((sealed_ws, sealed_state)) = state_flush {
            let published_ws = sealed_ws.is_some();
            if let Some(ws) = sealed_ws {
                self.store.put_meta(META_WORKSPACE, &ws).await?;
            }
            self.store.put_meta(META_STATE, &sealed_state).await?;
            let mut unlocked = self.unlocked.borrow_mut();
            if let Some(u) = unlocked.as_mut() {
                u.state_dirty = false;
                if published_ws
                    && let Some(session) = &mut u.sync
                {
                    session.changed.insert(DocKey::Workspace);
                }
            }
        }
        Ok(())
    }

    pub fn new_window(&self) -> Result<WindowId> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let id = new_id();
        let tab_id = new_id();
        u.state.activation_counter = u.state.activation_counter.saturating_add(1);
        let counter = u.state.activation_counter;
        u.state.windows.push(WindowState {
            id,
            tabs: vec![TabState {
                id: tab_id,
                ..Default::default()
            }],
            active_tab: tab_id,
            open: true,
            bounds: None,
            last_activated: counter,
        });
        u.fresh_tabs.insert(tab_id);
        u.active_window = Some(id);
        u.placeholder_window = None;
        u.state_dirty = true;
        Ok(id)
    }

    pub fn select_window(&self, window_id: WindowId) -> Result<()> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        if u.state.window(window_id).is_none() {
            anyhow::bail!("no such window");
        }
        u.state.activation_counter = u.state.activation_counter.saturating_add(1);
        let counter = u.state.activation_counter;
        if let Some(w) = u.state.window_mut(window_id) {
            w.open = true;
            w.last_activated = counter;
        }
        u.active_window = Some(window_id);
        u.state_dirty = true;
        Ok(())
    }

    pub fn new_tab(&self, window_id: WindowId) -> Result<TabId> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let id = new_id();
        let window = u
            .state
            .window_mut(window_id)
            .ok_or_else(|| anyhow!("no such window"))?;
        let index = window
            .tab_index(window.active_tab)
            .map_or(window.tabs.len(), |i| i + 1);
        window.tabs.insert(
            index,
            TabState {
                id,
                ..Default::default()
            },
        );
        window.active_tab = id;
        u.fresh_tabs.insert(id);
        u.placeholder_window = None;
        u.state_dirty = true;
        Ok(id)
    }

    pub fn select_tab(&self, window_id: WindowId, tab_id: TabId) -> Result<()> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let window = u
            .state
            .window_mut(window_id)
            .ok_or_else(|| anyhow!("no such window"))?;
        if window.tab(tab_id).is_none() {
            anyhow::bail!("no such tab");
        }
        if window.active_tab != tab_id {
            window.active_tab = tab_id;
            u.state_dirty = true;
        }
        Ok(())
    }

    pub async fn close_tab(&self, window_id: WindowId, tab_id: TabId) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        let empty_window = {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let Some(window) = u.state.window_mut(window_id) else {
                return Ok(());
            };
            let Some(index) = window.tab_index(tab_id) else {
                return Ok(());
            };
            window.tabs.remove(index);
            if window.active_tab == tab_id {
                let next = window.tabs.get(index).or_else(|| window.tabs.last());
                window.active_tab = next.map_or(0, |t| t.id);
            }
            window.tabs.is_empty()
        };

        self.archive_tab_doc_locked(tab_id).await?;
        if empty_window {
            let _ = self.new_tab(window_id);
        }
        if let Some(u) = self.unlocked.borrow_mut().as_mut() {
            u.state_dirty = true;
        }
        Ok(())
    }

    pub async fn close_window(&self, window_id: WindowId) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        self.flush_dirty_locked().await?;
        let tab_ids: Vec<TabId> = {
            let unlocked = self.unlocked.borrow();
            let u = unlocked
                .as_ref()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let Some(window) = u.state.window(window_id) else {
                return Ok(());
            };
            window.tabs.iter().map(|t| t.id).collect()
        };

        let mut discard = true;
        let mut empty_tabs = Vec::with_capacity(tab_ids.len());
        for &id in &tab_ids {
            let (is_empty, has_history) = self.inspect_doc_status(id).await;
            if !is_empty {
                discard = false;
                break;
            }
            empty_tabs.push((id, has_history));
        }

        {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            for &id in &tab_ids {
                u.docs.remove(&id);
            }
        }
        if discard {
            for (id, has_history) in empty_tabs {
                if let Some(u) = self.unlocked.borrow_mut().as_mut() {
                    u.fresh_tabs.remove(&id);
                }
                if has_history {
                    let _ = self.store.archive_doc(id).await;
                } else {
                    let _ = self.store.delete_doc(id).await;
                }
            }
            if let Some(u) = self.unlocked.borrow_mut().as_mut() {
                if u.placeholder_window == Some(window_id) {
                    u.placeholder_window = None;
                }
                u.state.windows.retain(|w| w.id != window_id);
            }
        } else if let Some(w) = self
            .unlocked
            .borrow_mut()
            .as_mut()
            .and_then(|u| u.state.window_mut(window_id))
        {
            w.open = false;
        }

        {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            if u.state.windows.is_empty() {
                let wid = new_id();
                let tid = new_id();
                u.state.windows.push(WindowState {
                    id: wid,
                    tabs: vec![TabState {
                        id: tid,
                        ..Default::default()
                    }],
                    active_tab: tid,
                    open: true,
                    bounds: None,
                    last_activated: u.state.activation_counter.saturating_add(1),
                });
                u.fresh_tabs.insert(tid);
            }
            u.active_window = pick_active_window(&u.state);
            u.state_dirty = true;
        }
        self.flush_dirty_locked().await
    }

    pub fn reorder_tab(
        &self,
        window_id: WindowId,
        tab_id: TabId,
        insert_at: usize,
    ) -> Result<()> {
        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked
            .as_mut()
            .ok_or_else(|| anyhow!("engine is locked"))?;
        let window = u
            .state
            .window_mut(window_id)
            .ok_or_else(|| anyhow!("no such window"))?;
        let Some(from) = window.tab_index(tab_id) else {
            return Ok(());
        };
        let to = if insert_at > from {
            insert_at - 1
        } else {
            insert_at
        }
        .min(window.tabs.len().saturating_sub(1));
        if from != to {
            let tab = window.tabs.remove(from);
            window.tabs.insert(to, tab);
            u.state_dirty = true;
        }
        Ok(())
    }

    pub fn move_tab_to(
        &self,
        tab_id: TabId,
        target: MoveTarget,
        insert_at: Option<usize>,
    ) -> Result<WindowId> {
        let source = {
            let unlocked = self.unlocked.borrow();
            let u = unlocked
                .as_ref()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            u.state
                .windows
                .iter()
                .find(|w| w.tab(tab_id).is_some())
                .map(|w| w.id)
                .ok_or_else(|| anyhow!("no such tab"))?
        };
        let target_id = match target {
            MoveTarget::Window(id) if id == source => {
                if let Some(index) = insert_at {
                    self.reorder_tab(source, tab_id, index)?;
                }
                return Ok(source);
            }
            MoveTarget::Window(id) => {
                if self
                    .unlocked
                    .borrow()
                    .as_ref()
                    .and_then(|u| u.state.window(id))
                    .is_none()
                {
                    anyhow::bail!("no such window");
                }
                id
            }
            MoveTarget::NewWindow => self.new_window()?,
        };

        let mut unlocked = self.unlocked.borrow_mut();
        let u = unlocked.as_mut().expect("unlocked");
        let source_window = u.state.window_mut(source).expect("source");
        let index = source_window.tab_index(tab_id).expect("tab");
        let tab = source_window.tabs.remove(index);
        if source_window.active_tab == tab_id
            && let Some(next) = source_window
                .tabs
                .get(index)
                .or_else(|| source_window.tabs.last())
        {
            source_window.active_tab = next.id;
        }
        let source_empty = source_window.tabs.is_empty();

        let target_window = u.state.window_mut(target_id).expect("target");
        let insert_idx = insert_at.map_or_else(
            || {
                target_window
                    .tab_index(target_window.active_tab)
                    .map_or(target_window.tabs.len(), |i| i + 1)
            },
            |i| i.min(target_window.tabs.len()),
        );
        target_window.tabs.insert(insert_idx, tab);
        target_window.active_tab = tab_id;
        target_window.open = true;

        if source_empty {
            u.state.windows.retain(|w| w.id != source);
        }
        u.active_window = Some(target_id);
        u.state_dirty = true;
        Ok(target_id)
    }

    pub fn record_view(
        &self,
        window_id: WindowId,
        tab_id: TabId,
        selection: (usize, usize),
        scroll_row: u32,
        scroll_offset: (f64, f64),
    ) {
        let mut unlocked = self.unlocked.borrow_mut();
        let Some(u) = unlocked.as_mut() else {
            return;
        };
        if u.placeholder_window == Some(window_id) {
            return;
        }
        if let Some(tab) = u
            .state
            .window_mut(window_id)
            .and_then(|w| w.tab_mut(tab_id))
        {
            tab.selection = selection;
            tab.scroll_row = scroll_row;
            tab.scroll_offset = (
                if scroll_offset.0.is_finite() {
                    scroll_offset.0
                } else {
                    0.0
                },
                if scroll_offset.1.is_finite() {
                    scroll_offset.1
                } else {
                    0.0
                },
            );
            u.state_dirty = true;
        }
    }

    async fn archive_tab_doc_locked(&self, tab_id: TabId) -> Result<()> {
        // Flush if open & dirty first so history is saved before archiving.
        let was_dirty = self
            .unlocked
            .borrow()
            .as_ref()
            .and_then(|u| u.docs.get(&tab_id))
            .is_some_and(|d| d.dirty);
        if was_dirty {
            self.flush_dirty_locked().await?;
        }
        let (fresh, removed) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            (u.fresh_tabs.remove(&tab_id), u.docs.remove(&tab_id))
        };
        let (is_empty, has_history) = match removed {
            Some(doc) => (doc.text.is_empty(), !doc.note.oplog_vv().is_empty()),
            None if fresh => (true, false),
            None => self.inspect_doc_status(tab_id).await,
        };
        if is_empty {
            if has_history {
                let _ = self.store.archive_doc(tab_id).await;
            } else {
                let _ = self.store.delete_doc(tab_id).await;
            }
            return Ok(());
        }
        let _ = self.store.archive_doc(tab_id).await;
        if let Some(u) = self.unlocked.borrow_mut().as_mut() {
            u.state.archived.retain(|t| t.id != tab_id);
            u.state.archived.push(ArchivedTab {
                id: tab_id,
                archived_at: now(),
            });
        }
        Ok(())
    }

    async fn inspect_doc_status(&self, id: TabId) -> (bool, bool) {
        let cipher = {
            let unlocked = self.unlocked.borrow();
            let Some(u) = unlocked.as_ref() else {
                return (false, true);
            };
            if let Some(doc) = u.docs.get(&id) {
                return (doc.text.is_empty(), !doc.note.oplog_vv().is_empty());
            }
            if u.fresh_tabs.contains(&id) {
                return (true, false);
            }
            u.cipher.clone()
        };
        let sealed = match self.store.get_doc(id).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return (true, false),
            Err(_) => return (false, true),
        };
        let Ok(bytes) = open_with(&cipher, &sealed, &doc_aad(id)) else {
            return (false, true);
        };
        let doc = LoroDoc::new();
        if doc.import(&bytes).is_err() {
            return (false, true);
        }
        (doc.get_text(TEXT).is_empty(), !doc.oplog_vv().is_empty())
    }

    async fn queue_all_docs_locked(&self) -> Result<()> {
        let (open_ids, sent_snapshot, cipher) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            let open_ids: HashSet<u64> = u.docs.keys().copied().collect();
            let Some(session) = &mut u.sync else {
                return Ok(());
            };
            session.changed.insert(DocKey::Workspace);
            for &id in &open_ids {
                session.changed.insert(DocKey::Note(id));
            }
            (open_ids, session.sent.clone(), u.cipher.clone())
        };

        let all_ids = self.store.list_doc_ids().await?;
        let mut unsynced = Vec::new();
        for id in all_ids {
            if open_ids.contains(&id) {
                continue;
            }
            let Ok(Some(sealed)) = self.store.get_doc(id).await else {
                continue;
            };
            let Ok(bytes) = open_with(&cipher, &sealed, &doc_aad(id)) else {
                continue;
            };
            let doc = LoroDoc::new();
            if doc.import(&bytes).is_err() {
                continue;
            }
            let to = doc.oplog_vv();
            let already_sent = sent_snapshot
                .get(&DocKey::Note(id))
                .map_or_else(|| to.is_empty(), |from| from.includes_vv(&to));
            if !already_sent {
                unsynced.push(id);
            }
        }
        if let Some(u) = self.unlocked.borrow_mut().as_mut()
            && let Some(session) = &mut u.sync
        {
            for id in unsynced {
                session.changed.insert(DocKey::Note(id));
            }
        }
        Ok(())
    }

    async fn load_loro_doc(&self, key: DocKey) -> Result<LoroDoc> {
        let (doc_opt, cipher) = {
            let unlocked = self.unlocked.borrow();
            let u = unlocked
                .as_ref()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let doc_opt = match key {
                DocKey::Workspace => Some(u.workspace.doc().clone()),
                DocKey::Note(id) => u.docs.get(&id).map(|doc| doc.note.clone()),
            };
            (doc_opt, u.cipher.clone())
        };
        if let Some(doc) = doc_opt {
            return Ok(doc);
        }
        let DocKey::Note(id) = key else {
            unreachable!();
        };
        let doc = LoroDoc::new();
        if let Some(sealed) = self.store.get_doc(id).await? {
            let bytes = open_with(&cipher, &sealed, &doc_aad(id))?;
            doc.import(&bytes)?;
        }
        Ok(doc)
    }

    async fn prepare_uploads_locked(&self) -> Result<()> {
        let changed: Vec<DocKey> = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return Ok(());
            };
            let Some(session) = &mut u.sync else {
                return Ok(());
            };
            session.changed.drain().collect()
        };
        if changed.is_empty() {
            return Ok(());
        }
        let mut batch = Batch::default();
        let mut versions = Vec::new();
        for key in changed {
            let doc = match self.load_loro_doc(key).await {
                Ok(doc) => doc,
                Err(err) => {
                    log::error!("sync: reading {key:?}: {err:#}");
                    continue;
                }
            };
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut()) else {
                return Ok(());
            };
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
        if !batch.0.is_empty() {
            let mut unlocked = self.unlocked.borrow_mut();
            if let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut())
                && let Some(worker) = session.worker.as_mut()
            {
                let generation = session.generation;
                session.in_flight.push_back(versions);
                worker.push_command(Command::Upload { batch, generation });
            }
        }
        Ok(())
    }

    /// Runs one full sync round-trip: flushes dirty docs, enqueues incremental uploads,
    /// executes one `Worker::step_async()` **without holding any lock or RefCell borrow**
    /// (so typing, tab switches, and closing windows never contend with network I/O),
    /// and applies all remote batches and compaction requests.
    pub async fn sync_step(&self) -> Result<SyncStepReport> {
        let taken = {
            let _guard = self.io_lock.lock().await;
            {
                let unlocked = self.unlocked.borrow();
                let u = unlocked
                    .as_ref()
                    .ok_or_else(|| anyhow!("engine is locked"))?;
                let Some(session) = &u.sync else {
                    return Ok(SyncStepReport {
                        status: SyncStatus::Connecting,
                        structure_changed: false,
                        remote_edits: Vec::new(),
                        next_poll_ms: BACKGROUND_POLL.as_millis() as u32,
                    });
                };
                if session.worker.is_none() {
                    // Another sync_step is already awaiting network I/O.
                    return Ok(SyncStepReport {
                        status: session.status(),
                        structure_changed: false,
                        remote_edits: Vec::new(),
                        next_poll_ms: FOREGROUND_POLL.as_millis() as u32,
                    });
                }
            }

            self.flush_dirty_locked().await?;
            self.prepare_uploads_locked().await?;

            let mut unlocked = self.unlocked.borrow_mut();
            let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut()) else {
                return Ok(SyncStepReport {
                    status: SyncStatus::Connecting,
                    structure_changed: false,
                    remote_edits: Vec::new(),
                    next_poll_ms: BACKGROUND_POLL.as_millis() as u32,
                });
            };
            session
                .worker
                .take()
                .map(|w| (session.session_id, w, session.worker_status.take()))
        };

        let Some((session_id, mut worker, mut worker_status)) = taken else {
            return Ok(SyncStepReport {
                status: SyncStatus::Connecting,
                structure_changed: false,
                remote_edits: Vec::new(),
                next_poll_ms: FOREGROUND_POLL.as_millis() as u32,
            });
        };

        // Network I/O runs completely unlocked so UI edits & actions never block or alias.
        let step_status = worker.step_async(&mut worker_status).await;

        let _guard = self.io_lock.lock().await;
        let drained = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(session) = unlocked
                .as_mut()
                .and_then(|u| u.sync.as_mut())
                .filter(|s| s.session_id == session_id)
            else {
                // Engine was locked or switched to a different sync session while in flight.
                return Ok(SyncStepReport {
                    status: SyncStatus::Connecting,
                    structure_changed: false,
                    remote_edits: Vec::new(),
                    next_poll_ms: BACKGROUND_POLL.as_millis() as u32,
                });
            };
            session.worker = Some(worker);
            session.worker_status = worker_status;
            let mut drained = Vec::new();
            while let Ok(ev) = session.events.try_recv() {
                drained.push(ev);
            }
            drained
        };

        let mut structure_changed = false;
        let mut remote_edits = Vec::new();
        for event in drained {
            match event {
                Event::Uploaded { seq, epoch } => {
                    {
                        let mut unlocked = self.unlocked.borrow_mut();
                        let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut()) else {
                            break;
                        };
                        let batch = session.in_flight.pop_front().unwrap_or_default();
                        for (key, vv) in batch {
                            session.known.entry(key).or_default().merge(&vv);
                        }
                        session.state.uploaded = seq;
                        session.state.epoch = epoch;
                    }
                    self.save_sync_state_locked().await;
                }
                Event::UploadDropped => {
                    if let Some(session) = self
                        .unlocked
                        .borrow_mut()
                        .as_mut()
                        .and_then(|u| u.sync.as_mut())
                    {
                        session.in_flight.pop_front();
                    }
                }
                Event::Remote {
                    batches,
                    seen,
                    epoch,
                    generation,
                } => {
                    let wiped = {
                        let mut unlocked = self.unlocked.borrow_mut();
                        let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut()) else {
                            break;
                        };
                        let wiped = generation != session.generation;
                        if wiped {
                            session.reset_for_wipe(epoch, 0, generation);
                        } else if epoch != 0 {
                            session.state.epoch = epoch;
                        }
                        wiped
                    };
                    if batches.is_empty() {
                        if let Some(session) = self
                            .unlocked
                            .borrow_mut()
                            .as_mut()
                            .and_then(|u| u.sync.as_mut())
                        {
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
                        let (applied, changed_ws, diffs) = self.apply_remote_locked(batches).await;
                        structure_changed |= changed_ws;
                        remote_edits.extend(diffs);
                        if let Some(session) = self
                            .unlocked
                            .borrow_mut()
                            .as_mut()
                            .and_then(|u| u.sync.as_mut())
                        {
                            if !applied {
                                session.remote_apply_failed = true;
                            } else if !session.remote_apply_failed {
                                session.state.seen = seen;
                            }
                        }
                    }
                    if wiped {
                        let _ = self.queue_all_docs_locked().await;
                    }
                    self.save_sync_state_locked().await;
                }
                Event::WantSnapshot => {
                    self.send_snapshot_locked().await;
                }
                Event::Status(st) => {
                    if let Some(session) = self
                        .unlocked
                        .borrow_mut()
                        .as_mut()
                        .and_then(|u| u.sync.as_mut())
                    {
                        session.reached = Some(st);
                    }
                }
            }
        }

        let unlocked = self.unlocked.borrow();
        let Some(session) = unlocked.as_ref().and_then(|u| u.sync.as_ref()) else {
            return Ok(SyncStepReport {
                status: SyncStatus::Connecting,
                structure_changed,
                remote_edits,
                next_poll_ms: BACKGROUND_POLL.as_millis() as u32,
            });
        };
        let next_poll = match (step_status, session.active) {
            (Status::Reached, true) => FOREGROUND_POLL,
            (Status::Reached, false) => BACKGROUND_POLL,
            _ => RETRY,
        };
        Ok(SyncStepReport {
            status: session.status(),
            structure_changed,
            remote_edits,
            next_poll_ms: next_poll.as_millis() as u32,
        })
    }

    async fn save_sync_state_locked(&self) {
        let sealed = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return;
            };
            let Some(session) = &mut u.sync else {
                return;
            };
            session.state.known = session
                .known
                .iter()
                .map(|(key, vv)| (*key, vv.encode()))
                .collect();
            serde_json::to_vec(&session.state)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| seal_with(&u.cipher, &bytes, b"sync"))
        };
        match sealed {
            Ok(bytes) => {
                if let Err(err) = self.store.put_meta(META_SYNC, &bytes).await {
                    log::error!("saving sync state: {err:#}");
                }
            }
            Err(err) => log::error!("sealing sync state: {err:#}"),
        }
    }

    fn note_received(&self, key: DocKey, range: &VersionRange) {
        let mut unlocked = self.unlocked.borrow_mut();
        let Some(session) = unlocked.as_mut().and_then(|u| u.sync.as_mut()) else {
            return;
        };
        record_received_range(session.known.entry(key).or_default(), range);
        let sent_gap = record_received_range(session.sent.entry(key).or_default(), range);
        if sent_gap {
            session.changed.insert(key);
        }
    }

    async fn apply_remote_locked(&self, batches: Vec<Batch>) -> (bool, bool, Vec<RemoteTabDiff>) {
        let mut all_ok = true;
        let mut structure_changed = false;
        let mut diffs = Vec::new();
        let mut workspace_updates = Vec::new();
        let mut notes: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        for (key, bytes) in batches.into_iter().flat_map(|b| b.0) {
            match key {
                DocKey::Workspace => workspace_updates.push(bytes),
                DocKey::Note(0) => log::warn!("sync: ignoring note with invalid id 0"),
                DocKey::Note(id) => notes.entry(id).or_default().push(bytes),
            }
        }
        let notes_seen: HashSet<u64> = notes.keys().copied().collect();
        let mut closed_titles: HashMap<u64, String> = HashMap::new();

        for (id, updates) in notes {
            let is_open = self
                .unlocked
                .borrow()
                .as_ref()
                .is_some_and(|u| u.docs.contains_key(&id));
            if is_open {
                match self.apply_remote_to_open_doc_locked(id, &updates).await {
                    Ok((range, has_pending, needs_sync, diff, title_changed)) => {
                        self.note_received(DocKey::Note(id), &range);
                        if needs_sync
                            && let Some(session) = self
                                .unlocked
                                .borrow_mut()
                                .as_mut()
                                .and_then(|u| u.sync.as_mut())
                        {
                            session.changed.insert(DocKey::Note(id));
                        }
                        if has_pending {
                            all_ok = false;
                        }
                        if title_changed {
                            structure_changed = true;
                        }
                        if let Some(diff) = diff {
                            diffs.push(diff);
                        }
                    }
                    Err(err) => {
                        log::error!("sync: merging open note {id}: {err:#}");
                        all_ok = false;
                    }
                }
            } else {
                match self.apply_remote_to_stored_doc(id, &updates).await {
                    Ok((range, has_pending, has_history, title)) => {
                        if has_history
                            && let Some(u) = self.unlocked.borrow_mut().as_mut()
                        {
                            u.fresh_tabs.remove(&id);
                        }
                        closed_titles.insert(id, title);
                        self.note_received(DocKey::Note(id), &range);
                        if has_pending {
                            all_ok = false;
                        }
                    }
                    Err(err) => {
                        log::error!("sync: merging stored note {id}: {err:#}");
                        all_ok = false;
                    }
                }
            }
        }

        if !workspace_updates.is_empty() {
            match self.apply_remote_workspace_locked(&workspace_updates).await {
                Ok(has_pending) => {
                    structure_changed = true;
                    if has_pending {
                        all_ok = false;
                    }
                }
                Err(err) => {
                    log::error!("sync: merging workspace: {err:#}");
                    all_ok = false;
                }
            }
        }

        let live: HashSet<u64> = self
            .unlocked
            .borrow()
            .as_ref()
            .map(|u| {
                u.state
                    .windows
                    .iter()
                    .flat_map(|w| w.tabs.iter().map(|t| t.id))
                    .collect()
            })
            .unwrap_or_default();
        for &id in &notes_seen {
            if !live.contains(&id) {
                let _ = self.store.archive_doc(id).await;
            }
        }

        if self
            .refresh_closed_titles_locked(&notes_seen, &closed_titles)
            .await
        {
            structure_changed = true;
        }
        (all_ok, structure_changed, diffs)
    }

    async fn apply_remote_to_open_doc_locked(
        &self,
        id: TabId,
        updates: &[Vec<u8>],
    ) -> Result<(VersionRange, bool, bool, Option<RemoteTabDiff>, bool)> {
        let (range, has_pending, needs_sync, diff, title_changed, sealed_opt) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let doc = u.docs.get_mut(&id).expect("open doc");
            let mut needs_sync = doc.dirty;
            let before = doc.note.state_frontiers();
            let status = doc.note.import_batch(updates)?;
            let has_pending = status.pending.is_some();

            let mut edits = utf16_edits_from_diff(&doc.note, &doc.text, &before)?;
            let mut new_text = doc.note.get_text(TEXT).to_string();
            let had_cr = normalize_line_endings(&mut new_text);
            let replace_all = if had_cr {
                let _ = doc.note.get_text(TEXT).update(&new_text, Default::default());
                doc.note.commit();
                needs_sync = true;
                edits.clear();
                Some(new_text.clone())
            } else {
                None
            };

            let changed = new_text != doc.text;
            doc.text = new_text;
            doc.word_count = count_words(&doc.text);
            let new_title = title_of(&doc.text);
            let title_changed = new_title != doc.title;
            doc.title = new_title.clone();
            if let Some(tab) = tab_mut(&mut u.state, id)
                && tab.title != new_title
            {
                tab.title = new_title;
            }

            let sealed_opt = if !doc.note.oplog_vv().is_empty() {
                let bytes = doc.note.export(ExportMode::Snapshot)?;
                Some(seal_with(&u.cipher, &bytes, &doc_aad(id))?)
            } else {
                None
            };
            doc.dirty = false;

            let diff = if changed || !edits.is_empty() || replace_all.is_some() {
                Some(RemoteTabDiff {
                    tab_id: id.to_string(),
                    edits,
                    replace_all,
                    title: doc.title.clone(),
                    word_count: doc.word_count,
                })
            } else {
                None
            };
            (
                status.success,
                has_pending,
                needs_sync,
                diff,
                title_changed,
                sealed_opt,
            )
        };

        if let Some(sealed) = sealed_opt {
            self.store.put_doc(id, &sealed).await?;
        }
        Ok((range, has_pending, needs_sync, diff, title_changed))
    }

    async fn apply_remote_to_stored_doc(
        &self,
        id: TabId,
        updates: &[Vec<u8>],
    ) -> Result<(VersionRange, bool, bool, String)> {
        let cipher = self
            .unlocked
            .borrow()
            .as_ref()
            .ok_or_else(|| anyhow!("engine is locked"))?
            .cipher
            .clone();
        let doc = LoroDoc::new();
        if let Some(sealed) = self.store.get_doc(id).await? {
            let bytes = open_with(&cipher, &sealed, &doc_aad(id))?;
            doc.import(&bytes)?;
        }
        let status = doc.import_batch(updates)?;
        let has_pending = status.pending.is_some();
        let has_history = !doc.oplog_vv().is_empty();
        if has_history {
            let snap = doc.export(ExportMode::Snapshot)?;
            let sealed = seal_with(&cipher, &snap, &doc_aad(id))?;
            self.store.put_doc(id, &sealed).await?;
        }
        let title = title_of(&doc.get_text(TEXT).to_string());
        Ok((status.success, has_pending, has_history, title))
    }

    async fn apply_remote_workspace_locked(&self, updates: &[Vec<u8>]) -> Result<bool> {
        let (prev_window_ids, prev_live, prev_archived, had_local_edits, range, has_pending) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let had_local_edits = u.state_dirty && u.placeholder_window.is_none();
            if had_local_edits {
                u.workspace.update(&u.state)?;
            }
            let prev_window_ids: HashSet<WindowId> =
                u.state.windows.iter().map(|w| w.id).collect();
            let prev_live: HashSet<u64> = u
                .state
                .windows
                .iter()
                .flat_map(|w| w.tabs.iter().map(|t| t.id))
                .collect();
            let prev_archived: HashSet<u64> = u.state.archived.iter().map(|t| t.id).collect();
            let (range, has_pending) = u.workspace.import(updates)?;
            (
                prev_window_ids,
                prev_live,
                prev_archived,
                had_local_edits,
                range,
                has_pending,
            )
        };

        self.note_received(DocKey::Workspace, &range);

        let (live, archived, gone_open, sealed_ws, sealed_state) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let u = unlocked
                .as_mut()
                .ok_or_else(|| anyhow!("engine is locked"))?;
            let prev_active = u.active_window;
            let was_placeholder = u.placeholder_window.take();
            let local = std::mem::take(&mut u.state);
            u.state = u.workspace.project(local);
            u.state.normalize();

            // On iPad (4 - Frame), newly synced windows from other devices should appear
            // immediately on the left window rail rather than hidden as closed windows.
            for w in &mut u.state.windows {
                if !prev_window_ids.contains(&w.id) {
                    w.open = true;
                }
            }
            if u.state.windows.is_empty() {
                let wid = new_id();
                let tid = new_id();
                u.state.windows.push(WindowState {
                    id: wid,
                    tabs: vec![TabState {
                        id: tid,
                        ..Default::default()
                    }],
                    active_tab: tid,
                    open: true,
                    bounds: None,
                    last_activated: u.state.activation_counter.saturating_add(1),
                });
                u.fresh_tabs.insert(tid);
                u.placeholder_window = Some(wid);
            }
            u.active_window = prev_active
                .filter(|id| Some(*id) != was_placeholder && u.state.window(*id).is_some())
                .or_else(|| pick_active_window(&u.state));

            let live: HashSet<u64> = u
                .state
                .windows
                .iter()
                .flat_map(|w| w.tabs.iter().map(|t| t.id))
                .collect();
            u.fresh_tabs.retain(|id| live.contains(id));

            let gone: Vec<u64> = u
                .docs
                .keys()
                .copied()
                .filter(|id| !live.contains(id))
                .collect();
            let mut gone_open = Vec::new();
            for id in gone {
                if let Some(doc) = u.docs.remove(&id)
                    && doc.dirty
                    && !doc.note.oplog_vv().is_empty()
                {
                    let bytes = doc.note.export(ExportMode::Snapshot)?;
                    gone_open.push((id, seal_with(&u.cipher, &bytes, &doc_aad(id))?));
                }
            }

            if had_local_edits
                && let Some(session) = &mut u.sync
            {
                session.changed.insert(DocKey::Workspace);
            }
            u.state_dirty = false;
            let ws_bytes = u.workspace.snapshot()?;
            let state_bytes = serde_json::to_vec(&u.state)?;
            (
                live,
                u.state.archived.clone(),
                gone_open,
                seal_with(&u.cipher, &ws_bytes, b"workspace")?,
                seal_with(&u.cipher, &state_bytes, b"state")?,
            )
        };

        for (id, sealed) in gone_open {
            let _ = self.store.put_doc(id, &sealed).await;
            if let Some(session) = self
                .unlocked
                .borrow_mut()
                .as_mut()
                .and_then(|u| u.sync.as_mut())
            {
                session.changed.insert(DocKey::Note(id));
            }
        }
        // Reconcile docs/archive dirs.
        for &id in &prev_live {
            if !live.contains(&id) {
                let _ = self.store.archive_doc(id).await;
            }
        }
        for tab in &archived {
            if !prev_archived.contains(&tab.id)
                && !prev_live.contains(&tab.id)
                && !live.contains(&tab.id)
            {
                let _ = self.store.archive_doc(tab.id).await;
            }
        }
        for &id in &live {
            if !prev_live.contains(&id) {
                let _ = self.store.unarchive_doc(id).await;
            }
        }

        self.store.put_meta(META_WORKSPACE, &sealed_ws).await?;
        self.store.put_meta(META_STATE, &sealed_state).await?;
        Ok(has_pending)
    }

    async fn refresh_closed_titles_locked(
        &self,
        changed: &HashSet<u64>,
        known_titles: &HashMap<u64, String>,
    ) -> bool {
        let stale: Vec<u64> = {
            let unlocked = self.unlocked.borrow();
            let Some(u) = unlocked.as_ref() else {
                return false;
            };
            u.state
                .windows
                .iter()
                .flat_map(|w| &w.tabs)
                .filter(|t| !u.docs.contains_key(&t.id))
                .filter(|t| t.title.is_empty() || changed.contains(&t.id))
                .map(|t| t.id)
                .collect()
        };
        let mut renamed = false;
        for id in stale {
            let title = match known_titles.get(&id) {
                Some(t) => t.clone(),
                None => match self.load_loro_doc(DocKey::Note(id)).await {
                    Ok(doc) => title_of(&doc.get_text(TEXT).to_string()),
                    Err(_) => continue,
                },
            };
            if let Some(u) = self.unlocked.borrow_mut().as_mut()
                && let Some(tab) = tab_mut(&mut u.state, id)
                && tab.title != title
            {
                tab.title = title;
                renamed = true;
            }
        }
        if renamed
            && let Some(u) = self.unlocked.borrow_mut().as_mut()
        {
            u.state_dirty = true;
        }
        renamed
    }

    async fn send_snapshot_locked(&self) {
        let (generation, covers, epoch, open_ids, mut entries, cipher) = {
            let mut unlocked = self.unlocked.borrow_mut();
            let Some(u) = unlocked.as_mut() else {
                return;
            };
            let cipher = u.cipher.clone();
            let Some(session) = &mut u.sync else {
                return;
            };
            let generation = session.generation;
            if session.remote_apply_failed {
                if let Some(worker) = session.worker.as_mut() {
                    worker.push_command(Command::CancelSnapshot { generation });
                }
                return;
            }
            let open_ids: HashSet<u64> = u.docs.keys().copied().collect();
            let mut entries = Vec::with_capacity(open_ids.len() + 1);
            match u.workspace.snapshot() {
                Ok(ws) => entries.push((DocKey::Workspace, ws)),
                Err(err) => {
                    log::error!("sync: snapshot workspace: {err:#}");
                    if let Some(worker) = session.worker.as_mut() {
                        worker.push_command(Command::CancelSnapshot { generation });
                    }
                    return;
                }
            }
            for &id in &open_ids {
                let doc = &u.docs[&id].note;
                if !doc.oplog_vv().is_empty() {
                    match doc.export(ExportMode::Snapshot) {
                        Ok(bytes) => entries.push((DocKey::Note(id), bytes)),
                        Err(err) => {
                            log::error!("sync: snapshot open note {id}: {err:#}");
                            if let Some(worker) = session.worker.as_mut() {
                                worker.push_command(Command::CancelSnapshot { generation });
                            }
                            return;
                        }
                    }
                }
            }
            let mut covers = session.state.seen.clone();
            covers.insert(session.state.device, session.state.uploaded);
            (generation, covers, session.state.epoch, open_ids, entries, cipher)
        };

        let all_ids = match self.store.list_doc_ids().await {
            Ok(ids) => ids,
            Err(err) => {
                log::error!("sync: listing docs for snapshot: {err:#}");
                if let Some(worker) = self
                    .unlocked
                    .borrow_mut()
                    .as_mut()
                    .and_then(|u| u.sync.as_mut())
                    .and_then(|s| s.worker.as_mut())
                {
                    worker.push_command(Command::CancelSnapshot { generation });
                }
                return;
            }
        };
        for id in all_ids {
            if open_ids.contains(&id) {
                continue;
            }
            let Ok(Some(sealed)) = self.store.get_doc(id).await else {
                continue;
            };
            let Ok(bytes) = open_with(&cipher, &sealed, &doc_aad(id)) else {
                continue;
            };
            let doc = LoroDoc::new();
            if doc.import(&bytes).is_err() {
                continue;
            }
            if !doc.oplog_vv().is_empty()
                && let Ok(snap) = doc.export(ExportMode::Snapshot)
            {
                entries.push((DocKey::Note(id), snap));
            }
        }
        if let Some(session) = self
            .unlocked
            .borrow_mut()
            .as_mut()
            .and_then(|u| u.sync.as_mut())
        {
            if session.generation != generation {
                return;
            }
            if let Some(worker) = session.worker.as_mut() {
                if session.remote_apply_failed {
                    worker.push_command(Command::CancelSnapshot { generation });
                } else {
                    worker.push_command(Command::Snapshot {
                        batch: Batch(entries),
                        covers,
                        epoch,
                        generation,
                    });
                }
            }
        }
    }
}

fn tab_mut(state: &mut State, tab_id: TabId) -> Option<&mut TabState> {
    state.windows.iter_mut().find_map(|w| w.tab_mut(tab_id))
}

fn pick_active_window(state: &State) -> Option<WindowId> {
    state
        .windows
        .iter()
        .filter(|w| w.open)
        .max_by_key(|w| w.last_activated)
        .or_else(|| state.windows.iter().max_by_key(|w| w.last_activated))
        .map(|w| w.id)
}
