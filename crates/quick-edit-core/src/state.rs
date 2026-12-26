use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use web_time::{SystemTime, UNIX_EPOCH};

pub type WindowId = u64;
pub type TabId = u64;

/// Where a tab is moved to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveTarget {
    NewWindow,
    Window(WindowId),
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct State {
    /// Monotonic counter used to order windows by last activation.
    pub activation_counter: u64,
    pub windows: Vec<WindowState>,
    pub archived: Vec<ArchivedTab>,
    #[serde(default)]
    pub last_save_dir: Option<PathBuf>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WindowState {
    pub id: WindowId,
    pub tabs: Vec<TabState>,
    pub active_tab: TabId,
    pub open: bool,
    #[serde(default)]
    pub bounds: Option<SavedBounds>,
    #[serde(default)]
    pub last_activated: u64,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct TabState {
    pub id: TabId,
    /// Cached title, for the menus and window/tab bars.
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub selection: (usize, usize),
    #[serde(default)]
    pub scroll_row: u32,
    #[serde(default)]
    pub scroll_offset: (f64, f64),
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub enum BoundsMode {
    Windowed,
    Maximized,
    Fullscreen,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub struct SavedBounds {
    pub mode: BoundsMode,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl SavedBounds {
    pub fn is_valid(&self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width >= 100.
            && self.height >= 60.
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ArchivedTab {
    pub id: TabId,
    pub archived_at: u64,
}

/// A random id for a window or tab, unique across devices.
pub fn new_id() -> u64 {
    getrandom::u64().expect("system randomness").max(1)
}

/// Current Unix timestamp in seconds (works on both native and `wasm32`).
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl State {
    pub fn window(&self, id: WindowId) -> Option<&WindowState> {
        self.windows.iter().find(|w| w.id == id)
    }

    pub fn window_mut(&mut self, id: WindowId) -> Option<&mut WindowState> {
        self.windows.iter_mut().find(|w| w.id == id)
    }

    /// Repairs invariants after loading from disk.
    pub fn normalize(&mut self) {
        let mut seen_windows: std::collections::HashMap<WindowId, usize> =
            std::collections::HashMap::new();
        let mut seen_tabs: std::collections::HashSet<TabId> = std::collections::HashSet::new();
        let mut windows: Vec<WindowState> = Vec::with_capacity(self.windows.len());

        for mut window in std::mem::take(&mut self.windows) {
            if window.id == 0 {
                window.id = fresh_id(&seen_windows);
            }
            let mut unique_tabs = Vec::with_capacity(window.tabs.len());
            for mut tab in window.tabs {
                if tab.id == 0 {
                    tab.id = fresh_tab_id(&seen_tabs);
                }
                if seen_tabs.insert(tab.id) {
                    unique_tabs.push(tab);
                }
            }
            if let Some(&idx) = seen_windows.get(&window.id) {
                windows[idx].open |= window.open;
                windows[idx].last_activated =
                    windows[idx].last_activated.max(window.last_activated);
                windows[idx].tabs.extend(unique_tabs);
                continue;
            }
            window.tabs = unique_tabs;
            let idx = windows.len();
            seen_windows.insert(window.id, idx);
            windows.push(window);
        }

        for window in &mut windows {
            self.activation_counter = self.activation_counter.max(window.last_activated);
            if window.bounds.is_some_and(|b| !b.is_valid()) {
                window.bounds = None;
            }
            for tab in &mut window.tabs {
                if !tab.scroll_offset.0.is_finite() {
                    tab.scroll_offset.0 = 0.0;
                }
                if !tab.scroll_offset.1.is_finite() {
                    tab.scroll_offset.1 = 0.0;
                }
            }
            if window.tabs.is_empty() {
                let id = fresh_tab_id(&seen_tabs);
                seen_tabs.insert(id);
                window.tabs.push(TabState {
                    id,
                    ..Default::default()
                });
                window.active_tab = id;
            }
            if !window.tabs.iter().any(|t| t.id == window.active_tab) {
                window.active_tab = window.tabs[0].id;
            }
        }
        self.windows = windows;

        let mut archived_index: std::collections::HashMap<TabId, usize> =
            std::collections::HashMap::new();
        let mut archived: Vec<ArchivedTab> = Vec::with_capacity(self.archived.len());
        for tab in std::mem::take(&mut self.archived) {
            if tab.id == 0 || seen_tabs.contains(&tab.id) {
                continue;
            }
            if let Some(&idx) = archived_index.get(&tab.id) {
                archived[idx].archived_at = archived[idx].archived_at.max(tab.archived_at);
            } else {
                archived_index.insert(tab.id, archived.len());
                archived.push(tab);
            }
        }
        self.archived = archived;
    }
}

fn fresh_id(used: &std::collections::HashMap<WindowId, usize>) -> WindowId {
    loop {
        let id = new_id();
        if !used.contains_key(&id) {
            return id;
        }
    }
}

fn fresh_tab_id(used: &std::collections::HashSet<TabId>) -> TabId {
    loop {
        let id = new_id();
        if !used.contains(&id) {
            return id;
        }
    }
}

impl WindowState {
    pub fn tab(&self, id: TabId) -> Option<&TabState> {
        self.tabs.iter().find(|t| t.id == id)
    }

    pub fn tab_mut(&mut self, id: TabId) -> Option<&mut TabState> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn tab_index(&self, id: TabId) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == id)
    }
}
