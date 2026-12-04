use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub type WindowId = u64;
pub type TabId = u64;

/// Where a tab is moved to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveTarget {
    NewWindow,
    Window(WindowId),
}

#[derive(Serialize, Deserialize, Default)]
pub struct State {
    /// Monotonic counter used to order windows by last activation.
    pub activation_counter: u64,
    pub windows: Vec<WindowState>,
    pub archived: Vec<ArchivedTab>,
    #[serde(default)]
    pub last_save_dir: Option<PathBuf>,
}

#[derive(Serialize, Deserialize, Clone)]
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

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct TabState {
    pub id: TabId,
    /// Cached title, for the menus.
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

#[derive(Serialize, Deserialize, Clone)]
pub struct ArchivedTab {
    pub id: TabId,
    pub archived_at: u64,
}

/// A random id for a window or tab, unique across devices.
pub fn new_id() -> u64 {
    getrandom::u64().expect("system randomness").max(1)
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
        for i in 0..self.windows.len() {
            if self.windows[i].tabs.is_empty() {
                let id = new_id();
                let window = &mut self.windows[i];
                window.tabs.push(TabState {
                    id,
                    ..Default::default()
                });
                window.active_tab = id;
            }
            let window = &mut self.windows[i];
            if !window.tabs.iter().any(|t| t.id == window.active_tab) {
                window.active_tab = window.tabs[0].id;
            }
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
