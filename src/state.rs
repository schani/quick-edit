use serde::{Deserialize, Serialize};

pub type WindowId = u64;
pub type TabId = u64;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum WindowKind {
    Normal,
    Secrets,
}

/// Where a tab is moved to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveTarget {
    NewWindow,
    Secrets,
    Window(WindowId),
}

#[derive(Serialize, Deserialize, Default)]
pub struct State {
    pub next_id: u64,
    /// Monotonic counter used to order windows by last activation.
    pub activation_counter: u64,
    pub windows: Vec<WindowState>,
    pub archived: Vec<ArchivedTab>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct WindowState {
    pub id: WindowId,
    pub kind: WindowKind,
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
    /// Cached title. Always empty for secret tabs so nothing secret hits the disk.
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
    pub kind: WindowKind,
    pub archived_at: u64,
}

impl State {
    pub fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub fn window(&self, id: WindowId) -> Option<&WindowState> {
        self.windows.iter().find(|w| w.id == id)
    }

    pub fn window_mut(&mut self, id: WindowId) -> Option<&mut WindowState> {
        self.windows.iter_mut().find(|w| w.id == id)
    }

    pub fn secrets_window(&self) -> Option<&WindowState> {
        self.windows.iter().find(|w| w.kind == WindowKind::Secrets)
    }

    /// Repairs invariants after loading from disk.
    pub fn normalize(&mut self) {
        let mut max_id = self.next_id;
        let mut seen_secrets = false;
        self.windows.retain(|w| {
            if w.kind == WindowKind::Secrets {
                if seen_secrets {
                    return false;
                }
                seen_secrets = true;
            }
            true
        });
        for window in &mut self.windows {
            max_id = max_id.max(window.id);
            for tab in &window.tabs {
                max_id = max_id.max(tab.id);
            }
        }
        for tab in &self.archived {
            max_id = max_id.max(tab.id);
        }
        self.next_id = max_id;
        for i in 0..self.windows.len() {
            if self.windows[i].tabs.is_empty() {
                let id = self.next_id();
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
