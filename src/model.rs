//! Model layer: documents and the persistent window/tab state.
//! Talks to the storage and sync layers; knows nothing about views.

mod sync;

pub use sync::SyncStatus;
#[cfg(test)]
pub(crate) use sync::{
    apply_to_stored_note, build_snapshot_batch, find_unsynced_notes, reconcile_doc_dirs,
    record_received_range,
};

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    rc::Rc,
    time::Duration,
};

use anyhow::{Result, anyhow};
use gpui::{
    App, AppContext as _, BorrowAppContext, Context, Entity, EventEmitter, Global, SharedString,
    Subscription, Task,
};
use language::{Buffer, BufferEvent};
use loro::{ContainerTrait as _, ExportMode, LoroDoc, TextDelta, VersionRange, event::Diff};
use theme::ActiveTheme as _;

use crate::{
    bucket::DocKey,
    markdown::Markdown,
    state::{
        ArchivedTab, MoveTarget, SavedBounds, State, TabId, TabState, WindowId, WindowState, new_id,
    },
    store::{self, Store},
    workspace::Workspace,
};

const DOC_SAVE_DELAY: Duration = Duration::from_millis(300);
const STATE_SAVE_DELAY: Duration = Duration::from_millis(500);
const TITLE_MAX_CHARS: usize = 40;
/// The text container in a note's Loro document.
const TEXT: &str = "text";

pub struct Doc {
    pub id: TabId,
    pub buffer: Option<Entity<Buffer>>,
    pub title: SharedString,
    pub load_error: Option<SharedString>,
    pub word_count: usize,
    store: Store,
    /// The note's text with its history; the buffer's edits are mirrored into it.
    note: LoroDoc,
    edits: Option<text::Subscription<usize>>,
    dirty: bool,
    pending_save: Option<Task<()>>,
    _buffer_subscription: Option<Subscription>,
    markdown: Option<Rc<Markdown>>,
}

pub enum DocEvent {
    Loaded,
    TitleChanged,
    Saved,
}

impl EventEmitter<DocEvent> for Doc {}

impl Doc {
    fn new(
        id: TabId,
        store: Store,
        fresh: bool,
        markdown: Option<Rc<Markdown>>,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut doc = Self {
            id,
            buffer: None,
            title: SharedString::default(),
            load_error: None,
            word_count: 0,
            store,
            note: LoroDoc::new(),
            edits: None,
            dirty: false,
            pending_save: None,
            _buffer_subscription: None,
            markdown,
        };
        match if fresh {
            Ok(None)
        } else {
            doc.store.read_doc(id)
        }
        .and_then(|bytes| {
            if let Some(bytes) = bytes {
                doc.note.import(&bytes)?;
            }
            Ok(doc.note.get_text(TEXT).to_string())
        }) {
            Ok(text) => doc.set_loaded(text, cx),
            Err(err) => {
                log::error!("reading doc {id}: {err:#}");
                doc.load_error = Some(format!("{err:#}").into());
            }
        }
        doc
    }

    fn set_loaded(&mut self, text: String, cx: &mut Context<Self>) {
        self.word_count = count_words(&text);
        let had_cr = text.contains('\r');
        let buffer = cx.new(|cx| Buffer::local(text, cx));
        if had_cr {
            // `text::Buffer` normalizes `\r\n` and `\r` to `\n`; align the Loro text
            // immediately so future `mirror_buffer_edits` byte offsets stay exact.
            let normalized = buffer.read(cx).text();
            let _ = self
                .note
                .get_text(TEXT)
                .update(&normalized, Default::default());
            self.note.commit();
            self.schedule_save(cx);
        }
        self.edits = Some(buffer.update(cx, |buffer, _| buffer.subscribe()));
        self._buffer_subscription = Some(cx.subscribe(&buffer, |this, _, event, cx| {
            if let BufferEvent::Edited { .. } = event {
                this.edited(cx);
            }
        }));
        self.buffer = Some(buffer);
        if let Some(markdown) = self.markdown.clone() {
            self.set_markdown(markdown, cx);
        }
        self.title = self.compute_title(cx);
        cx.emit(DocEvent::Loaded);
        cx.notify();
    }

    pub fn set_markdown(&mut self, markdown: Rc<Markdown>, cx: &mut Context<Self>) {
        if let Some(buffer) = &self.buffer {
            buffer.update(cx, |buffer, cx| {
                buffer.set_language_registry(markdown.registry.clone());
                buffer.set_language(Some(markdown.language.clone()), cx);
            });
        }
        self.markdown = Some(markdown);
    }

    /// True while edits are waiting to be written.
    pub fn is_saving(&self) -> bool {
        self.dirty
    }

    pub fn is_loaded(&self) -> bool {
        self.buffer.is_some()
    }

    pub fn text(&self, cx: &App) -> Option<String> {
        self.buffer.as_ref().map(|b| b.read(cx).text())
    }

    fn compute_title(&self, cx: &App) -> SharedString {
        let Some(buffer) = &self.buffer else {
            return SharedString::default();
        };
        let mut head = String::new();
        for chunk in buffer.read(cx).as_rope().chunks() {
            head.push_str(chunk);
            if head.len() > 4096 {
                break;
            }
        }
        title_of(&head).into()
    }

    fn schedule_save(&mut self, cx: &mut Context<Self>) {
        if !self.dirty {
            self.dirty = true;
            cx.notify();
        }
        self.pending_save = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(DOC_SAVE_DELAY).await;
            this.update(cx, |this, cx| this.save(cx)).ok();
        }));
    }

    fn edited(&mut self, cx: &mut Context<Self>) {
        match self.mirror_edits(cx) {
            // `apply_remote` already consumed its own buffer edits and saved.
            Ok(false) => return,
            Ok(true) => {}
            Err(err) => log::error!("recording edits to doc {}: {err:#}", self.id),
        }
        self.update_title(cx);
        self.schedule_save(cx);
    }

    fn update_title(&mut self, cx: &mut Context<Self>) {
        let title = self.compute_title(cx);
        if title != self.title {
            self.title = title;
            cx.emit(DocEvent::TitleChanged);
        }
    }

    pub fn note(&self) -> &LoroDoc {
        &self.note
    }

    pub fn has_history(&self) -> bool {
        !self.note.oplog_vv().is_empty()
    }

    /// Merges another device's updates into the note and the buffer, and saves.
    /// Returns the applied version range, whether any updates remain causally pending,
    /// and whether local changes were persisted and need to be synced.
    pub fn apply_remote(
        &mut self,
        updates: &[Vec<u8>],
        cx: &mut Context<Self>,
    ) -> Result<(VersionRange, bool, bool)> {
        if let Some(err) = &self.load_error {
            return Err(anyhow!("not loaded: {err}"));
        }
        let had_local_edits = self.mirror_edits(cx)?;
        let mut notify_sync = self.dirty || had_local_edits;
        if let Some(buffer) = &self.buffer {
            let current = buffer.read(cx).text();
            let note_text = self.note.get_text(TEXT);
            if note_text.to_string() != current {
                log::error!(
                    "doc {} drifted from its buffer before remote merge; resyncing",
                    self.id
                );
                let _ = note_text.update(&current, Default::default());
                self.note.commit();
                notify_sync = true;
            }
        }
        if notify_sync {
            // `mirror_edits` already consumed `self.edits` (so any deferred `edited`
            // callback will exit early); mark dirty and schedule a save before
            // `import_batch` so a failed remote import cannot drop local edits.
            self.update_title(cx);
            if !self.dirty || self.pending_save.is_none() {
                self.schedule_save(cx);
            }
        }
        let before = self.note.state_frontiers();
        let status = self.note.import_batch(updates)?;
        let has_pending = status.pending.is_some();
        if let Some(pending) = &status.pending {
            log::warn!(
                "sync: note {} has pending causal updates: {pending:?}",
                self.id
            );
        }
        let text = self.note.get_text(TEXT);
        if let Some(buffer) = self.buffer.clone() {
            let old = buffer.read(cx).text();
            let diff = self.note.diff(&before, &self.note.state_frontiers())?;
            let edits = diff
                .iter()
                .filter(|(id, _)| **id == text.id())
                .flat_map(|(_, diff)| match diff {
                    Diff::Text(deltas) => byte_edits(&old, deltas),
                    _ => Vec::new(),
                })
                .collect::<Vec<_>>();
            let mut expected = text.to_string();
            let had_cr = expected.contains('\r');
            if had_cr {
                text::LineEnding::normalize(&mut expected);
            }
            buffer.update(cx, |buffer, cx| {
                if !edits.is_empty() {
                    buffer.edit(edits, None, cx);
                }
                if buffer.text() != expected {
                    log::error!("doc {}: remote edits didn't line up; replacing", self.id);
                    buffer.set_text(expected.clone(), cx);
                }
            });
            if had_cr {
                // Normalize CR/CRLF from legacy peers so `self.note` stays aligned with `buffer`.
                let _ = text.update(&expected, Default::default());
                self.note.commit();
                notify_sync = true;
            }
            // Those edits are already in the note.
            if let Some(edits) = &self.edits {
                edits.consume();
            }
            self.update_title(cx);
        }
        self.dirty = true;
        let saved_local = self.persist(notify_sync, cx)?;
        Ok((status.success, has_pending, saved_local))
    }

    /// Applies the buffer's edits since the last call to the note.
    /// Returns whether any edits were applied.
    fn mirror_edits(&mut self, cx: &App) -> Result<bool> {
        let (Some(buffer), Some(edits)) = (&self.buffer, &self.edits) else {
            return Ok(false);
        };
        mirror_buffer_edits(buffer.read(cx), edits, &self.note)
    }

    /// Persists pending edits now. Returns whether dirty state was persisted.
    pub fn save(&mut self, cx: &mut Context<Self>) -> bool {
        self.persist(true, cx).unwrap_or(false)
    }

    fn persist(&mut self, emit_saved: bool, cx: &mut Context<Self>) -> Result<bool> {
        self.pending_save = None;
        if let Ok(true) = self.mirror_edits(cx) {
            self.dirty = true;
        }
        if self.dirty {
            let Some(text) = self.text(cx) else {
                return Ok(false);
            };
            self.dirty = false;
            let note_text = self.note.get_text(TEXT);
            if note_text.to_string() != text {
                log::error!("doc {} drifted from its buffer; resyncing", self.id);
                let _ = note_text.update(&text, Default::default());
                self.note.commit();
            }
            self.word_count = count_words(&text);
            cx.notify();
            // A note that was never written to has nothing to keep. One that was keeps
            // its history even when empty, for merging with other devices.
            let result = if self.note.oplog_vv().is_empty() {
                self.store.delete_doc(self.id);
                Ok(())
            } else {
                self.note
                    .export(ExportMode::Snapshot)
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| self.store.write_doc(self.id, &bytes))
            };
            match result {
                Ok(()) => {
                    if emit_saved {
                        cx.emit(DocEvent::Saved);
                    }
                    return Ok(emit_saved);
                }
                Err(err) => {
                    log::error!("saving doc {}: {err:#}", self.id);
                    self.dirty = true;
                    return Err(err);
                }
            }
        }
        Ok(false)
    }
}

/// A note's title: its first non-empty line, without Markdown heading marks.
pub(crate) fn title_of(text: &str) -> String {
    let line = text
        .split(['\n', '\r'])
        .map(|l| {
            let clean: String = l
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            clean.trim().trim_start_matches('#').trim().to_string()
        })
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    let mut title: String = line.chars().take(TITLE_MAX_CHARS).collect();
    if line.chars().count() > TITLE_MAX_CHARS {
        title.push('…');
    }
    title
}

/// Byte-range edits to `old` that a text diff (in characters) makes.
pub(crate) fn byte_edits(old: &str, deltas: &[TextDelta]) -> Vec<(std::ops::Range<usize>, String)> {
    let advance = |from: usize, chars: usize| {
        old[from..]
            .char_indices()
            .nth(chars)
            .map_or(old.len(), |(i, _)| from + i)
    };
    let mut pos = 0;
    let mut edits = Vec::new();
    for delta in deltas {
        match delta {
            TextDelta::Retain { retain, .. } => pos = advance(pos, *retain),
            TextDelta::Insert { insert, .. } => edits.push((pos..pos, insert.clone())),
            TextDelta::Delete { delete } => {
                let end = advance(pos, *delete);
                edits.push((pos..end, String::new()));
                pos = end;
            }
        }
    }
    edits
}

/// Applies `edits` recorded on `buffer` into `note`'s text container.
/// Returns whether any edits were applied.
pub(crate) fn mirror_buffer_edits(
    buffer: &text::Buffer,
    edits: &text::Subscription<usize>,
    note: &LoroDoc,
) -> Result<bool> {
    let edits = edits.consume().into_inner();
    if edits.is_empty() {
        return Ok(false);
    }
    let text = note.get_text(TEXT);
    // Edits are in order and don't overlap, so each one starts at its new offset.
    let mut ok = true;
    for edit in edits {
        if !edit.old.is_empty() && text.delete_utf8(edit.new.start, edit.old.len()).is_err() {
            ok = false;
            break;
        }
        if !edit.new.is_empty() {
            let inserted: String = buffer.text_for_range(edit.new.clone()).collect();
            if text.insert_utf8(edit.new.start, &inserted).is_err() {
                ok = false;
                break;
            }
        }
    }
    if !ok || text.len_utf8() != buffer.len() {
        log::error!("mirror_buffer_edits drifted from buffer; resyncing");
        text.update(&buffer.text(), Default::default())?;
    }
    note.commit();
    Ok(true)
}

pub struct Model {
    pub store: Store,
    pub state: State,
    workspace: Workspace,
    docs: HashMap<TabId, Entity<Doc>>,
    markdown: Option<Rc<Markdown>>,
    /// Tabs created this session that have never been saved, so need no loading.
    fresh_tabs: HashSet<TabId>,
    save_state_task: Option<Task<()>>,
    sync: Option<sync::Session>,
    /// Bumped whenever something shown in the menu bar changes.
    pub menu_generation: u64,
    /// Bumped whenever only the sync status changes.
    pub sync_status_generation: u64,
    /// Bumped when another device changed which windows there are or their tabs.
    pub structure_generation: u64,
    pub quitting: bool,
}

impl Global for Model {}

pub(crate) fn load_workspace_and_state(store: &Store) -> Result<(Workspace, State, bool)> {
    let state = store.load_state()?;
    let workspace = store.read_workspace()?.and_then(|bytes| {
        Workspace::load(Some(&bytes))
            .inspect_err(|err| {
                log::error!("unreadable workspace: {err:#}");
                store.set_aside_workspace();
            })
            .ok()
    });
    let (mut workspace, mut state, rebuilt) = match workspace {
        Some(workspace) => {
            let state = workspace.project(state);
            (workspace, state, false)
        }
        // Rebuilt from the state, which has the same structure.
        None => {
            store.convert_docs(note_from_text)?;
            (Workspace::load(None)?, state, true)
        }
    };
    state.normalize();
    if rebuilt {
        workspace.update(&state)?;
        // A rebuilt Workspace has none of the bucket's prior Loro history; clear
        // `sync.qe` so `start_sync` re-pulls remote workspace state and converges.
        store.delete_sync_state();
        // Persist the repaired workspace immediately so the next launch doesn't
        // rebuild again and wipe `sync.qe` a second time.
        let state_bytes = serde_json::to_vec(&state)?;
        let workspace_bytes = workspace.snapshot()?;
        if let Err(err) = store.save_state(&state_bytes, &workspace_bytes) {
            log::error!("saving rebuilt workspace: {err:#}");
        }
    }
    Ok((workspace, state, rebuilt))
}

impl Model {
    pub fn init(store: Store, cx: &mut App) -> Result<()> {
        let (workspace, state, _) = load_workspace_and_state(&store)?;
        cx.set_global(Model {
            store,
            state,
            workspace,
            docs: HashMap::new(),
            markdown: None,
            fresh_tabs: HashSet::new(),
            save_state_task: None,
            sync: None,
            menu_generation: 0,
            sync_status_generation: 0,
            structure_generation: 0,
            quitting: false,
        });
        Ok(())
    }

    pub fn global(cx: &App) -> &Model {
        cx.global::<Model>()
    }

    pub fn update<R>(cx: &mut App, f: impl FnOnce(&mut Model, &mut App) -> R) -> R {
        cx.update_global::<Model, R>(f)
    }

    /// Turns on Markdown highlighting for every document, now and from here on.
    pub fn enable_markdown(&mut self, markdown: Markdown, cx: &mut App) {
        markdown.set_theme(cx.theme().clone());
        let markdown = Rc::new(markdown);
        for doc in self.docs.values() {
            doc.update(cx, |doc, cx| doc.set_markdown(markdown.clone(), cx));
        }
        self.markdown = Some(markdown);
    }

    pub fn theme_changed(&self, cx: &App) {
        if let Some(markdown) = &self.markdown {
            markdown.set_theme(cx.theme().clone());
        }
    }

    fn mark_dirty(&mut self, cx: &mut App) {
        if self.save_state_task.is_some() || self.quitting {
            return;
        }
        self.save_state_task = Some(cx.spawn(async move |cx| {
            cx.background_executor().timer(STATE_SAVE_DELAY).await;
            cx.update(|cx| Model::update(cx, |model, cx| model.save_state_in_background(cx)));
        }));
    }

    /// The state and the workspace, brought up to date with it, serialized.
    fn serialize(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.workspace.update(&self.state)?;
        Ok((serde_json::to_vec(&self.state)?, self.workspace.snapshot()?))
    }

    fn save_state_in_background(&mut self, cx: &mut App) {
        self.save_state_task = None;
        match self.serialize() {
            Ok((state, workspace)) => {
                self.sync_changed(DocKey::Workspace, cx);
                let write = self.store.save_state_in_background(state, workspace, cx);
                cx.background_spawn(async move {
                    if let Err(err) = write.await {
                        log::error!("saving state: {err:#}");
                    }
                })
                .detach();
            }
            Err(err) => log::error!("serializing state: {err:#}"),
        }
    }

    fn menus_changed(&mut self, cx: &mut App) {
        self.menu_generation += 1;
        self.mark_dirty(cx);
    }

    pub fn save_state_now(&mut self, cx: &mut App) {
        self.save_state_task = None;
        match self.serialize() {
            Ok((state, workspace)) => {
                self.sync_changed(DocKey::Workspace, cx);
                if let Err(err) = self.store.save_state(&state, &workspace) {
                    log::error!("saving state: {err:#}");
                }
            }
            Err(err) => log::error!("serializing state: {err:#}"),
        }
    }

    /// Flushes everything to disk.
    pub fn flush_all(&mut self, cx: &mut App) {
        let saved: Vec<TabId> = self
            .docs
            .iter()
            .filter_map(|(&id, doc)| doc.update(cx, |doc, cx| doc.save(cx)).then_some(id))
            .collect();
        for id in saved {
            self.sync_changed(DocKey::Note(id), cx);
        }
        self.save_state_now(cx);
    }

    fn flush_window_docs(&mut self, window_id: WindowId, cx: &mut App) -> bool {
        if cx.active_window().is_none() {
            self.set_sync_active(false);
        }
        let Some(window) = self.state.window(window_id) else {
            return false;
        };
        let saved: Vec<TabId> = window
            .tabs
            .iter()
            .filter_map(|tab| {
                let doc = self.docs.get(&tab.id)?;
                doc.update(cx, |doc, cx| doc.save(cx)).then_some(tab.id)
            })
            .collect();
        for id in saved {
            self.sync_changed(DocKey::Note(id), cx);
        }
        true
    }

    pub fn flush_window(&mut self, window_id: WindowId, cx: &mut App) {
        if self.flush_window_docs(window_id, cx) {
            self.save_state_now(cx);
        }
    }

    pub fn doc(&mut self, tab_id: TabId, cx: &mut App) -> Entity<Doc> {
        if let Some(doc) = self.docs.get(&tab_id) {
            return doc.clone();
        }
        let store = self.store.clone();
        let fresh = self.fresh_tabs.remove(&tab_id);
        let markdown = self.markdown.clone();
        let doc = cx.new(|cx| Doc::new(tab_id, store, fresh, markdown, cx));
        if doc.read(cx).is_loaded() {
            let title = doc.read(cx).title.to_string();
            if let Some(tab) = self.tab_mut(tab_id)
                && tab.title != title
            {
                tab.title = title;
                self.menus_changed(cx);
            }
        }
        cx.subscribe(&doc, move |doc, event: &DocEvent, cx| {
            if let DocEvent::Saved = event {
                Model::update(cx, |model, cx| model.sync_changed(DocKey::Note(tab_id), cx));
                return;
            }
            let title = doc.read(cx).title.to_string();
            Model::update(cx, |model, cx| {
                if let Some(tab) = model.tab_mut(tab_id)
                    && tab.title != title
                {
                    tab.title = title;
                    model.menus_changed(cx);
                }
            });
        })
        .detach();
        self.docs.insert(tab_id, doc.clone());
        doc
    }

    pub fn new_window(&mut self, bounds: Option<SavedBounds>, cx: &mut App) -> WindowId {
        let id = new_id();
        let tab_id = new_id();
        self.state.windows.push(WindowState {
            id,
            tabs: vec![TabState {
                id: tab_id,
                ..Default::default()
            }],
            active_tab: tab_id,
            open: false,
            bounds,
            last_activated: 0,
        });
        self.fresh_tabs.insert(tab_id);
        self.menus_changed(cx);
        id
    }

    pub fn set_open(&mut self, window_id: WindowId, open: bool, cx: &mut App) {
        if let Some(window) = self.state.window_mut(window_id)
            && window.open != open
        {
            window.open = open;
            self.menus_changed(cx);
        }
    }

    pub fn set_bounds(&mut self, window_id: WindowId, bounds: SavedBounds, cx: &mut App) {
        if self.quitting || !bounds.is_valid() {
            return;
        }
        if let Some(window) = self.state.window_mut(window_id)
            && window.bounds != Some(bounds)
        {
            window.bounds = Some(bounds);
            self.mark_dirty(cx);
        }
    }

    pub fn set_last_save_dir(&mut self, dir: PathBuf, cx: &mut App) {
        if self.state.last_save_dir.as_ref() != Some(&dir) {
            self.state.last_save_dir = Some(dir);
            self.mark_dirty(cx);
        }
    }

    pub fn window_activated(&mut self, window_id: WindowId, cx: &mut App) {
        self.set_sync_active(true);
        self.state.activation_counter = self.state.activation_counter.saturating_add(1);
        let counter = self.state.activation_counter;
        if let Some(window) = self.state.window_mut(window_id) {
            window.last_activated = counter;
            self.mark_dirty(cx);
        }
    }

    /// Records cursor and scroll position so the tab reopens where it was left.
    pub fn record_view(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        selection: (usize, usize),
        scroll_row: u32,
        scroll_offset: (f64, f64),
        cx: &mut App,
    ) {
        if self.quitting {
            return;
        }
        if let Some(tab) = self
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
            self.mark_dirty(cx);
        }
    }

    fn tab_mut(&mut self, tab_id: TabId) -> Option<&mut TabState> {
        self.state
            .windows
            .iter_mut()
            .find_map(|w| w.tab_mut(tab_id))
    }

    /// New windows open slightly offset from the most recently used one.
    pub fn cascaded_bounds(&self) -> Option<SavedBounds> {
        let bounds = self
            .state
            .windows
            .iter()
            .filter(|w| w.open && w.bounds.is_some_and(|b| b.is_valid()))
            .max_by_key(|w| w.last_activated)?
            .bounds?;
        Some(SavedBounds {
            mode: crate::state::BoundsMode::Windowed,
            x: bounds.x + 24.,
            y: bounds.y + 24.,
            ..bounds
        })
    }

    /// Whether a tab holds nothing and was never touched, so it can just go away.
    fn is_blank(&self, tab_id: TabId, cx: &App) -> bool {
        if self.fresh_tabs.contains(&tab_id) {
            return true;
        }
        match self.docs.get(&tab_id) {
            Some(doc) => {
                let doc = doc.read(cx);
                !doc.has_history() && doc.text(cx).is_some_and(|t| t.is_empty())
            }
            None => self.store.doc_is_empty(tab_id),
        }
    }

    /// Moves a tab, inserting it before `insert_at` in the target window (after the
    /// active tab if `None`). Within its own window, an index reorders the tab.
    /// Returns the target window and whether the source window was left empty (and
    /// is now gone).
    pub fn move_tab_to(
        &mut self,
        tab_id: TabId,
        target: MoveTarget,
        insert_at: Option<usize>,
        cx: &mut App,
    ) -> Result<(WindowId, bool)> {
        let source = self
            .state
            .windows
            .iter()
            .find(|w| w.tab(tab_id).is_some())
            .map(|w| w.id)
            .ok_or_else(|| anyhow!("no such tab"))?;
        let target = match target {
            MoveTarget::Window(id) if id == source => {
                if let Some(index) = insert_at {
                    self.reorder_tab(source, tab_id, index, cx);
                }
                return Ok((source, false));
            }
            MoveTarget::Window(id) => {
                self.state
                    .window(id)
                    .ok_or_else(|| anyhow!("no such window"))?;
                id
            }
            MoveTarget::NewWindow => {
                let bounds = self.cascaded_bounds();
                self.new_window(bounds, cx)
            }
        };

        let source_window = self.state.window_mut(source).expect("source window");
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

        // A window's only tab, if blank, gives way to the incoming one.
        let blank = self
            .state
            .window(target)
            .and_then(|w| match w.tabs.as_slice() {
                [only] if self.is_blank(only.id, cx) => Some(only.id),
                _ => None,
            });
        let target_window = self.state.window_mut(target).expect("target window");
        if let Some(blank) = blank {
            target_window.tabs.clear();
            self.fresh_tabs.remove(&blank);
            self.docs.remove(&blank);
            self.store.delete_doc(blank);
        }
        let target_window = self.state.window_mut(target).expect("target window");
        let index = insert_at.map_or_else(
            || {
                target_window
                    .tab_index(target_window.active_tab)
                    .map_or(target_window.tabs.len(), |i| i + 1)
            },
            |index| index.min(target_window.tabs.len()),
        );
        target_window.tabs.insert(index, tab);
        target_window.active_tab = tab_id;

        if source_empty {
            self.state.windows.retain(|w| w.id != source);
        }
        self.menus_changed(cx);
        self.save_state_now(cx);
        Ok((target, source_empty))
    }

    fn reorder_tab(&mut self, window_id: WindowId, tab_id: TabId, index: usize, cx: &mut App) {
        let Some(window) = self.state.window_mut(window_id) else {
            return;
        };
        let Some(from) = window.tab_index(tab_id) else {
            return;
        };
        let to = if index > from { index - 1 } else { index }.min(window.tabs.len() - 1);
        if from != to {
            let tab = window.tabs.remove(from);
            window.tabs.insert(to, tab);
            self.mark_dirty(cx);
        }
    }

    pub fn new_tab(&mut self, window_id: WindowId, cx: &mut App) -> Option<TabId> {
        let id = new_id();
        let window = self.state.window_mut(window_id)?;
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
        self.fresh_tabs.insert(id);
        self.menus_changed(cx);
        Some(id)
    }

    pub fn activate_tab(&mut self, window_id: WindowId, tab_id: TabId, cx: &mut App) {
        if let Some(window) = self.state.window_mut(window_id)
            && window.active_tab != tab_id
            && window.tab(tab_id).is_some()
        {
            window.active_tab = tab_id;
            self.menus_changed(cx);
        }
    }

    /// Closes a tab, archiving its document (empty documents are simply deleted).
    pub fn close_tab(&mut self, window_id: WindowId, tab_id: TabId, cx: &mut App) {
        let Some(window) = self.state.window_mut(window_id) else {
            return;
        };
        let Some(index) = window.tab_index(tab_id) else {
            return;
        };
        window.tabs.remove(index);
        if window.active_tab == tab_id {
            let next = window.tabs.get(index).or_else(|| window.tabs.last());
            window.active_tab = next.map_or(0, |t| t.id);
        }
        let empty_window = window.tabs.is_empty();

        self.archive_doc(tab_id, cx);
        if empty_window {
            self.new_tab(window_id, cx);
        }
        self.menus_changed(cx);
    }

    fn archive_doc(&mut self, tab_id: TabId, cx: &mut App) {
        let fresh = self.fresh_tabs.remove(&tab_id);
        let (is_empty, has_history, saved) = match self.docs.remove(&tab_id) {
            Some(doc) => doc.update(cx, |doc, cx| {
                let saved = doc.save(cx);
                let (is_empty, has_history) = match doc.text(cx) {
                    Some(text) => (text.is_empty(), doc.has_history()),
                    None => stored_doc_status(&self.store, tab_id),
                };
                (is_empty, has_history, saved)
            }),
            None if fresh => (true, false, false),
            None => {
                let (is_empty, has_history) = stored_doc_status(&self.store, tab_id);
                (is_empty, has_history, false)
            }
        };
        if is_empty {
            if has_history {
                // Keep the Loro history on disk so pending sync uploads and future
                // snapshots still include the clear op, without listing an empty note
                // in `state.archived`.
                log_err(self.store.archive_doc(tab_id), "archiving cleared doc");
            } else {
                self.store.delete_doc(tab_id);
            }
            if saved {
                self.sync_changed(DocKey::Note(tab_id), cx);
            }
            return;
        }
        log_err(self.store.archive_doc(tab_id), "archiving doc");
        if saved {
            self.sync_changed(DocKey::Note(tab_id), cx);
        }
        self.state.archived.retain(|t| t.id != tab_id);
        self.state.archived.push(ArchivedTab {
            id: tab_id,
            archived_at: store::now(),
        });
    }

    /// Called when a window is closed by the user. Windows are kept so they can be
    /// reopened, except normal windows with nothing in them.
    pub fn close_window(&mut self, window_id: WindowId, cx: &mut App) {
        if self.quitting {
            return;
        }
        if !self.flush_window_docs(window_id, cx) {
            return;
        }
        let Some(window) = self.state.window(window_id) else {
            return;
        };
        let tab_ids: Vec<TabId> = window.tabs.iter().map(|t| t.id).collect();
        let mut discard = true;
        let mut empty_tabs = Vec::with_capacity(tab_ids.len());
        let mut unloaded = Vec::new();
        for &id in &tab_ids {
            if let Some(doc) = self.docs.get(&id) {
                let doc = doc.read(cx);
                if let Some(text) = doc.text(cx) {
                    if !text.is_empty() {
                        discard = false;
                        break;
                    }
                    empty_tabs.push((id, doc.has_history()));
                    continue;
                }
            } else if self.fresh_tabs.contains(&id) {
                empty_tabs.push((id, false));
                continue;
            }
            unloaded.push(id);
        }
        if discard {
            for id in unloaded {
                let (empty, has_history) = stored_doc_status(&self.store, id);
                if !empty {
                    discard = false;
                    break;
                }
                empty_tabs.push((id, has_history));
            }
        }
        for id in &tab_ids {
            self.docs.remove(id);
        }
        if discard {
            for (id, has_history) in empty_tabs {
                self.fresh_tabs.remove(&id);
                if has_history {
                    log_err(self.store.archive_doc(id), "archiving cleared doc");
                } else {
                    self.store.delete_doc(id);
                }
            }
            self.state.windows.retain(|w| w.id != window_id);
        } else if let Some(window) = self.state.window_mut(window_id) {
            window.open = false;
        }
        self.menus_changed(cx);
        self.save_state_now(cx);
    }
}

/// Inspects a stored note on disk, returning `(is_empty, has_history)`.
/// Unreadable or corrupt files are treated as `(false, true)` so they are never discarded.
pub(crate) fn stored_doc_status(store: &Store, id: TabId) -> (bool, bool) {
    let bytes = match store.read_doc(id) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return (true, false),
        Err(_) => return (false, true),
    };
    let doc = LoroDoc::new();
    if doc.import(&bytes).is_err() {
        return (false, true);
    }
    (
        doc.get_text(TEXT).is_empty(),
        !doc.oplog_vv().is_empty(),
    )
}

/// Notes used to be stored as plain text.
pub(crate) fn note_from_text(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    if bytes.starts_with(b"loro") && LoroDoc::new().import(bytes).is_ok() {
        return Ok(None);
    }
    let mut text = std::str::from_utf8(bytes)?.to_string();
    text::LineEnding::normalize(&mut text);
    let note = LoroDoc::new();
    note.get_text(TEXT).insert(0, &text)?;
    note.commit();
    Ok(Some(note.export(ExportMode::Snapshot)?))
}

pub(crate) fn count_words(text: &str) -> usize {
    text.split_whitespace().count()
}

fn log_err(result: Result<()>, what: &str) {
    if let Err(err) = result {
        log::error!("{what}: {err:#}");
    }
}
