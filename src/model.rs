//! Model layer: documents and the persistent window/tab state.
//! Talks to the storage layer; knows nothing about views.

use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
    time::Duration,
};

use anyhow::{Result, anyhow};
use futures::{FutureExt as _, future::Shared};
use gpui::{
    App, AppContext as _, BorrowAppContext, Context, Entity, EventEmitter, Global, SharedString,
    Subscription, Task,
};
use language::{Buffer, BufferEvent};
use theme::ActiveTheme as _;

use crate::{
    markdown::Markdown,
    state::{
        ArchivedTab, MoveTarget, SavedBounds, State, TabId, TabState, WindowId, WindowKind,
        WindowState,
    },
    store::{self, Store, secrets},
};

const DOC_SAVE_DELAY: Duration = Duration::from_millis(300);
const SECRET_SAVE_DELAY: Duration = Duration::from_millis(750);
const STATE_SAVE_DELAY: Duration = Duration::from_millis(500);
const TITLE_MAX_CHARS: usize = 40;

pub struct Doc {
    pub id: TabId,
    pub kind: WindowKind,
    pub buffer: Option<Entity<Buffer>>,
    pub title: SharedString,
    pub load_error: Option<SharedString>,
    pub word_count: usize,
    store: Store,
    dirty: bool,
    pending_save: Option<Task<()>>,
    /// Keychain writes are chained so they land in order.
    secret_write: Option<Shared<Task<()>>>,
    secret_writes_in_flight: usize,
    _buffer_subscription: Option<Subscription>,
    markdown: Option<Rc<Markdown>>,
}

pub enum DocEvent {
    Loaded,
    TitleChanged,
}

impl EventEmitter<DocEvent> for Doc {}

impl Doc {
    fn new(
        id: TabId,
        kind: WindowKind,
        store: Store,
        fresh: bool,
        markdown: Option<Rc<Markdown>>,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut doc = Self {
            id,
            kind,
            buffer: None,
            title: SharedString::default(),
            load_error: None,
            word_count: 0,
            store,
            dirty: false,
            pending_save: None,
            secret_write: None,
            secret_writes_in_flight: 0,
            _buffer_subscription: None,
            markdown,
        };
        match kind {
            _ if fresh => doc.set_loaded(String::new(), cx),
            WindowKind::Normal => {
                let text = doc.store.read_doc(id);
                doc.set_loaded(text, cx);
            }
            WindowKind::Secrets => doc.load_secret(cx),
        }
        doc
    }

    /// Reads a secret from the keychain. Retried by the user if access was denied.
    pub fn load_secret(&mut self, cx: &mut Context<Self>) {
        if self.is_loaded() {
            return;
        }
        self.load_error = None;
        let id = self.id;
        let read = secrets::read(id, cx);
        cx.spawn(async move |this, cx| {
            let result = read.await;
            this.update(cx, |this, cx| match result {
                Ok(text) => this.set_loaded(text, cx),
                Err(err) => {
                    log::error!("reading secret {id}: {err:#}");
                    this.load_error = Some(format!("{err:#}").into());
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn set_loaded(&mut self, text: String, cx: &mut Context<Self>) {
        self.word_count = count_words(&text);
        let buffer = cx.new(|cx| Buffer::local(text, cx));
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

    /// Moves the document's storage between the docs folder and the keychain.
    fn set_kind(&mut self, kind: WindowKind, cx: &mut Context<Self>) {
        if kind == self.kind {
            return;
        }
        let id = self.id;
        match kind {
            WindowKind::Secrets => {
                self.kind = kind;
                self.dirty = true;
                self.save(cx);
                self.store.delete_doc(id);
            }
            WindowKind::Normal => {
                let pending = self.save(cx);
                self.secret_write = None;
                self.kind = kind;
                self.dirty = true;
                self.save(cx);
                cx.spawn(async move |_, cx| {
                    if let Some(pending) = pending {
                        pending.await;
                    }
                    let delete = cx.update(|cx| secrets::delete(id, cx));
                    log_err(delete.await, "removing moved secret");
                })
                .detach();
            }
        }
    }

    /// True while edits are waiting to be written.
    pub fn is_saving(&self) -> bool {
        self.dirty || self.secret_writes_in_flight > 0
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
        let line = head
            .lines()
            .map(|l| l.trim().trim_start_matches('#').trim())
            .find(|l| !l.is_empty())
            .unwrap_or("");
        let mut title: String = line.chars().take(TITLE_MAX_CHARS).collect();
        if line.chars().count() > TITLE_MAX_CHARS {
            title.push('…');
        }
        title.into()
    }

    fn edited(&mut self, cx: &mut Context<Self>) {
        if !self.dirty {
            self.dirty = true;
            cx.notify();
        }
        let title = self.compute_title(cx);
        if title != self.title {
            self.title = title;
            cx.emit(DocEvent::TitleChanged);
        }
        let delay = match self.kind {
            WindowKind::Normal => DOC_SAVE_DELAY,
            WindowKind::Secrets => SECRET_SAVE_DELAY,
        };
        self.pending_save = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            this.update(cx, |this, cx| this.save(cx)).ok();
        }));
    }

    /// Persists pending edits now. Secret writes complete asynchronously; the
    /// returned task resolves once all of them have landed.
    pub fn save(&mut self, cx: &mut Context<Self>) -> Option<Shared<Task<()>>> {
        self.pending_save = None;
        if self.dirty {
            self.dirty = false;
            let text = self.text(cx).unwrap_or_default();
            self.word_count = count_words(&text);
            cx.notify();
            match self.kind {
                WindowKind::Normal => {
                    if let Err(err) = self.store.write_doc(self.id, &text) {
                        log::error!("saving doc {}: {err:#}", self.id);
                        self.dirty = true;
                    }
                }
                WindowKind::Secrets => {
                    let previous = self.secret_write.take();
                    let id = self.id;
                    self.secret_writes_in_flight += 1;
                    self.secret_write = Some(
                        cx.spawn(async move |this, cx| {
                            if let Some(previous) = previous {
                                previous.await;
                            }
                            let write = cx.update(|cx| secrets::write(id, &text, cx));
                            if let Err(err) = write.await {
                                log::error!("saving secret {id}: {err:#}");
                            }
                            this.update(cx, |this, cx| {
                                this.secret_writes_in_flight -= 1;
                                cx.notify();
                            })
                            .ok();
                        })
                        .shared(),
                    );
                }
            }
        }
        self.secret_write.clone()
    }
}

pub struct Model {
    pub store: Store,
    pub state: State,
    docs: HashMap<TabId, Entity<Doc>>,
    markdown: Option<Rc<Markdown>>,
    /// Tabs created this session that have never been saved, so need no loading.
    fresh_tabs: HashSet<TabId>,
    save_state_task: Option<Task<()>>,
    /// Bumped whenever something shown in the menu bar changes.
    pub menu_generation: u64,
    pub quitting: bool,
}

impl Global for Model {}

impl Model {
    pub fn init(store: Store, cx: &mut App) {
        let state = store.load_state();
        cx.set_global(Model {
            store,
            state,
            docs: HashMap::new(),
            markdown: None,
            fresh_tabs: HashSet::new(),
            save_state_task: None,
            menu_generation: 0,
            quitting: false,
        });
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

    fn save_state_in_background(&mut self, cx: &mut App) {
        self.save_state_task = None;
        match serde_json::to_vec(&self.state) {
            Ok(bytes) => {
                let write = self.store.save_state_in_background(bytes, cx);
                cx.background_spawn(async move {
                    if let Err(err) = write.await {
                        log::error!("saving state: {err:#}");
                    }
                })
                .detach();
            }
            Err(err) => log::error!("serializing state: {err}"),
        }
    }

    fn menus_changed(&mut self, cx: &mut App) {
        self.menu_generation += 1;
        self.mark_dirty(cx);
    }

    pub fn save_state_now(&mut self) {
        self.save_state_task = None;
        match serde_json::to_vec(&self.state) {
            Ok(bytes) => {
                if let Err(err) = self.store.save_state(&bytes) {
                    log::error!("saving state: {err:#}");
                }
            }
            Err(err) => log::error!("serializing state: {err}"),
        }
    }

    /// Flushes everything to disk/keychain. Returns a task for outstanding keychain writes.
    pub fn flush_all(&mut self, cx: &mut App) -> Task<()> {
        let tasks: Vec<_> = self
            .docs
            .values()
            .filter_map(|doc| doc.update(cx, |doc, cx| doc.save(cx)))
            .collect();
        self.save_state_now();
        cx.spawn(async move |_| {
            futures::future::join_all(tasks).await;
        })
    }

    pub fn flush_window(&mut self, window_id: WindowId, cx: &mut App) {
        let Some(window) = self.state.window(window_id) else {
            return;
        };
        let writes: Vec<_> = window
            .tabs
            .iter()
            .filter_map(|tab| self.docs.get(&tab.id))
            .filter_map(|doc| doc.update(cx, |doc, cx| doc.save(cx)))
            .collect();
        // Keep keychain writes alive even if their docs are dropped.
        cx.foreground_executor()
            .spawn(futures::future::join_all(writes))
            .detach();
        self.save_state_now();
    }

    pub fn doc(&mut self, window_id: WindowId, tab_id: TabId, cx: &mut App) -> Entity<Doc> {
        if let Some(doc) = self.docs.get(&tab_id) {
            return doc.clone();
        }
        let kind = self
            .state
            .window(window_id)
            .map_or(WindowKind::Normal, |w| w.kind);
        let store = self.store.clone();
        let fresh = self.fresh_tabs.remove(&tab_id);
        let markdown = self.markdown.clone();
        let doc = cx.new(|cx| Doc::new(tab_id, kind, store, fresh, markdown, cx));
        // Titles of secret documents never go into the state file.
        cx.subscribe(&doc, move |doc, _: &DocEvent, cx| {
            let doc = doc.read(cx);
            if doc.kind != WindowKind::Normal {
                return;
            }
            let title = doc.title.to_string();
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

    pub fn new_window(
        &mut self,
        kind: WindowKind,
        bounds: Option<SavedBounds>,
        cx: &mut App,
    ) -> WindowId {
        let id = self.state.next_id();
        let tab_id = self.state.next_id();
        self.state.windows.push(WindowState {
            id,
            kind,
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

    pub fn secrets_window_id(&mut self, bounds: Option<SavedBounds>, cx: &mut App) -> WindowId {
        match self.state.secrets_window() {
            Some(window) => window.id,
            None => self.new_window(WindowKind::Secrets, bounds, cx),
        }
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
        if self.quitting {
            return;
        }
        if let Some(window) = self.state.window_mut(window_id)
            && window.bounds != Some(bounds)
        {
            window.bounds = Some(bounds);
            self.mark_dirty(cx);
        }
    }

    pub fn window_activated(&mut self, window_id: WindowId, cx: &mut App) {
        self.state.activation_counter += 1;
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
            tab.scroll_offset = scroll_offset;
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
            .filter(|w| w.open)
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
    fn is_blank(&self, tab_id: TabId, kind: WindowKind, cx: &App) -> bool {
        if self.fresh_tabs.contains(&tab_id) {
            return true;
        }
        match self.docs.get(&tab_id) {
            Some(doc) => doc.read(cx).text(cx).is_some_and(|t| t.is_empty()),
            None => kind == WindowKind::Normal && self.store.doc_is_empty(tab_id),
        }
    }

    /// Moves a tab into another window, converting its storage if it crosses
    /// between the Secrets window and a normal one. Returns the target window
    /// and whether the source window was left empty (and is now gone).
    /// Moves a tab, inserting it before `insert_at` in the target window (after the
    /// active tab if `None`). Within its own window, an index reorders the tab.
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
            .map(|w| (w.id, w.kind))
            .ok_or_else(|| anyhow!("no such tab"))?;
        let target_kind = match target {
            MoveTarget::Secrets => WindowKind::Secrets,
            MoveTarget::NewWindow => WindowKind::Normal,
            MoveTarget::Window(id) => {
                self.state
                    .window(id)
                    .ok_or_else(|| anyhow!("no such window"))?
                    .kind
            }
        };
        if target == MoveTarget::Window(source.0) {
            if let Some(index) = insert_at {
                self.reorder_tab(source.0, tab_id, index, cx);
            }
            return Ok((source.0, false));
        }
        let doc = (target_kind != source.1).then(|| self.doc(source.0, tab_id, cx));
        if doc.as_ref().is_some_and(|doc| !doc.read(cx).is_loaded()) {
            return Err(anyhow!("the secret couldn't be read from the keychain"));
        }
        let target = match target {
            MoveTarget::NewWindow => {
                let bounds = self.cascaded_bounds();
                self.new_window(WindowKind::Normal, bounds, cx)
            }
            MoveTarget::Secrets => self.secrets_window_id(self.cascaded_bounds(), cx),
            MoveTarget::Window(id) => id,
        };
        if target == source.0 {
            return Ok((target, false));
        }

        let source_window = self.state.window_mut(source.0).expect("source window");
        let index = source_window.tab_index(tab_id).expect("tab");
        let mut tab = source_window.tabs.remove(index);
        if source_window.active_tab == tab_id
            && let Some(next) = source_window
                .tabs
                .get(index)
                .or_else(|| source_window.tabs.last())
        {
            source_window.active_tab = next.id;
        }
        let source_empty = source_window.tabs.is_empty();

        if let Some(doc) = doc {
            doc.update(cx, |doc, cx| doc.set_kind(target_kind, cx));
            tab.title = match target_kind {
                WindowKind::Normal => doc.read(cx).title.to_string(),
                WindowKind::Secrets => String::new(),
            };
        }

        // A window's only tab, if blank, gives way to the incoming one.
        let blank = self.state.window(target).and_then(|w| match w.tabs.as_slice() {
            [only] if self.is_blank(only.id, w.kind, cx) => Some(only.id),
            _ => None,
        });
        let target_window = self.state.window_mut(target).expect("target window");
        if let Some(blank) = blank {
            target_window.tabs.clear();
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
            self.state.windows.retain(|w| w.id != source.0);
        }
        self.menus_changed(cx);
        self.save_state_now();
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
        let id = self.state.next_id();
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
        let kind = window.kind;
        window.tabs.remove(index);
        if window.active_tab == tab_id {
            let next = window.tabs.get(index).or_else(|| window.tabs.last());
            window.active_tab = next.map_or(0, |t| t.id);
        }
        let empty_window = window.tabs.is_empty();

        self.archive_doc(tab_id, kind, cx);
        if empty_window {
            self.new_tab(window_id, cx);
        }
        self.menus_changed(cx);
    }

    fn archive_doc(&mut self, tab_id: TabId, kind: WindowKind, cx: &mut App) {
        let doc = self.docs.remove(&tab_id);
        let text = doc.as_ref().and_then(|doc| doc.read(cx).text(cx));
        let is_empty = match (&text, kind) {
            (Some(text), _) => text.is_empty(),
            (None, WindowKind::Normal) => self.store.doc_is_empty(tab_id),
            // Never loaded: leave the keychain item where it is.
            (None, WindowKind::Secrets) => false,
        };
        match kind {
            WindowKind::Normal => {
                if is_empty {
                    self.store.delete_doc(tab_id);
                } else {
                    let result = match &text {
                        Some(text) => self.store.write_doc(tab_id, text),
                        None => Ok(()),
                    }
                    .and_then(|_| self.store.archive_doc(tab_id));
                    log_err(result, "archiving doc");
                }
            }
            WindowKind::Secrets => {
                if let Some(text) = &text {
                    // Let queued writes land before moving the item.
                    let pending = doc.and_then(|doc| {
                        doc.update(cx, |doc, cx| {
                            doc.dirty = false;
                            doc.save(cx)
                        })
                    });
                    let text = text.clone();
                    cx.spawn(async move |cx| {
                        if let Some(pending) = pending {
                            pending.await;
                        }
                        let task = cx.update(|cx| secrets::archive(tab_id, &text, cx));
                        log_err(task.await, "archiving secret");
                    })
                    .detach();
                }
            }
        }
        if !is_empty {
            self.state.archived.push(ArchivedTab {
                id: tab_id,
                kind,
                archived_at: store::now(),
            });
        }
    }

    /// Called when a window is closed by the user. Windows are kept so they can be
    /// reopened, except normal windows with nothing in them.
    pub fn close_window(&mut self, window_id: WindowId, cx: &mut App) {
        if self.quitting {
            return;
        }
        self.flush_window(window_id, cx);
        let Some(window) = self.state.window(window_id) else {
            return;
        };
        let tab_ids: Vec<TabId> = window.tabs.iter().map(|t| t.id).collect();
        let discard = window.kind == WindowKind::Normal
            && tab_ids.iter().all(|id| match self.docs.get(id) {
                Some(doc) => doc.read(cx).text(cx).is_some_and(|t| t.is_empty()),
                None => self.store.doc_is_empty(*id),
            });
        for id in &tab_ids {
            self.docs.remove(id);
        }
        if discard {
            for id in tab_ids {
                self.store.delete_doc(id);
            }
            self.state.windows.retain(|w| w.id != window_id);
        } else if let Some(window) = self.state.window_mut(window_id) {
            window.open = false;
        }
        self.menus_changed(cx);
        self.save_state_now();
    }
}

fn count_words(text: &str) -> usize {
    text.split_whitespace().count()
}

fn log_err(result: Result<()>, what: &str) {
    if let Err(err) = result {
        log::error!("{what}: {err:#}");
    }
}
