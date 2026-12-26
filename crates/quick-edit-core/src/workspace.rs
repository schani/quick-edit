//! Model layer: which windows there are, their tabs in order, and the archive, kept
//! in a Loro tree so they can be merged with other devices. Windows are root nodes
//! with their tabs as children; archived tabs are root nodes of their own. Everything
//! else in `State` (positions, cursors, which windows are open) is local.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use loro::{
    ExportMode, LoroDoc, LoroTree, LoroValue, TreeID, TreeParentId, ValueOrContainer, VersionRange,
};

use crate::state::{ArchivedTab, State, TabId, TabState, WindowState};

const TREE: &str = "tabs";
const KIND: &str = "kind";
const ID: &str = "id";
const ARCHIVED_AT: &str = "archived_at";
const WINDOW: &str = "window";
const TAB: &str = "tab";

pub struct Workspace {
    doc: LoroDoc,
    /// Canonical live node per `(is_window, id)`.
    nodes: HashMap<(bool, u64), TreeID>,
}

impl Workspace {
    pub fn load(snapshot: Option<&[u8]>) -> Result<Self> {
        let doc = LoroDoc::new();
        if let Some(bytes) = snapshot {
            doc.import(bytes)?;
        }
        doc.get_tree(TREE).enable_fractional_index(0);
        let mut workspace = Self {
            doc,
            nodes: HashMap::new(),
        };
        workspace.index();
        Ok(workspace)
    }

    fn index(&mut self) {
        let tree = self.tree();
        self.nodes.clear();
        for node in tree.get_nodes(false) {
            let Some(id) = meta_i64(&tree, node.id, ID)
                .map(|id| id as u64)
                .filter(|&id| id != 0)
            else {
                continue;
            };
            let is_window = match node_kind(&tree, node.id) {
                Some(NodeKind::Window) => true,
                Some(NodeKind::Tab) => false,
                None => continue,
            };
            // Deterministic canonical choice across peers when duplicate TreeIDs exist
            // for the same logical ID (e.g. after a `workspace.qe` corruption rebuild).
            self.nodes
                .entry((is_window, id))
                .and_modify(|existing| {
                    if (node.id.peer, node.id.counter) < (existing.peer, existing.counter) {
                        *existing = node.id;
                    }
                })
                .or_insert(node.id);
        }
    }

    fn tree(&self) -> LoroTree {
        self.doc.get_tree(TREE)
    }

    pub fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    /// Merges another device's changes; `project` shows the result.
    /// Returns the applied version range and whether any updates remain causally pending.
    pub fn import(&mut self, updates: &[Vec<u8>]) -> Result<(VersionRange, bool)> {
        let status = self.doc.import_batch(updates)?;
        let has_pending = status.pending.is_some();
        if let Some(pending) = &status.pending {
            log::warn!("sync: workspace has pending causal updates: {pending:?}");
        }
        self.index();
        Ok((status.success, has_pending))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>> {
        Ok(self.doc.export(ExportMode::Snapshot)?)
    }

    /// The windows, tabs and archive in the tree, with what's local taken from `local`.
    pub fn project(&self, local: State) -> State {
        let tree = self.tree();
        let mut tabs: HashMap<TabId, TabState> = local
            .windows
            .iter()
            .flat_map(|w| w.tabs.iter().cloned())
            .map(|t| (t.id, t))
            .collect();
        let mut windows: HashMap<_, _> = local.windows.into_iter().map(|w| (w.id, w)).collect();
        let mut state = State {
            activation_counter: local.activation_counter,
            last_save_dir: local.last_save_dir,
            ..State::default()
        };
        let mut window_indices: HashMap<u64, usize> = HashMap::new();
        let mut seen_live_tabs: HashSet<TabId> = HashSet::new();
        let mut archived: HashMap<TabId, u64> = HashMap::new();
        let mut archived_order: Vec<TabId> = Vec::new();
        for root in tree.roots() {
            let Some(id) = meta_i64(&tree, root, ID)
                .map(|id| id as u64)
                .filter(|&id| id != 0)
            else {
                continue;
            };
            match node_kind(&tree, root) {
                Some(NodeKind::Window) => {
                    let mut root_tabs: Vec<TabState> = tree
                        .children(root)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|&node| node_kind(&tree, node) == Some(NodeKind::Tab))
                        .filter_map(|node| meta_i64(&tree, node, ID))
                        .map(|id| id as u64)
                        .filter(|&tab_id| tab_id != 0 && seen_live_tabs.insert(tab_id))
                        .map(|tab_id| {
                            tabs.remove(&tab_id).unwrap_or(TabState {
                                id: tab_id,
                                ..TabState::default()
                            })
                        })
                        .collect();
                    if let Some(&idx) = window_indices.get(&id) {
                        state.windows[idx].tabs.append(&mut root_tabs);
                        continue;
                    }
                    if root_tabs.is_empty() {
                        continue;
                    }
                    let idx = state.windows.len();
                    window_indices.insert(id, idx);
                    state.windows.push(match windows.remove(&id) {
                        Some(window) => WindowState {
                            tabs: root_tabs,
                            ..window
                        },
                        None => WindowState {
                            id,
                            tabs: root_tabs,
                            active_tab: 0,
                            open: false,
                            bounds: None,
                            last_activated: 0,
                        },
                    });
                }
                Some(NodeKind::Tab) => {
                    let ts = meta_i64(&tree, root, ARCHIVED_AT).unwrap_or(0) as u64;
                    archived
                        .entry(id)
                        .and_modify(|existing| *existing = (*existing).max(ts))
                        .or_insert_with(|| {
                            archived_order.push(id);
                            ts
                        });
                }
                None => {}
            }
        }
        for id in archived_order {
            if !seen_live_tabs.contains(&id) {
                state.archived.push(ArchivedTab {
                    id,
                    archived_at: archived[&id],
                });
            }
        }
        state
    }

    /// Brings the tree in line with `state`.
    pub fn update(&mut self, state: &State) -> Result<()> {
        let tree = self.tree();
        let mut kept: HashSet<TreeID> = HashSet::new();
        let mut windows = Vec::with_capacity(state.windows.len());
        let mut window_positions: HashMap<TreeID, usize> = HashMap::new();
        for window in &state.windows {
            if window.id == 0 {
                continue;
            }
            let parent = self.node(&tree, window.id, WINDOW, None)?;
            kept.insert(parent);
            let idx = *window_positions.entry(parent).or_insert_with(|| {
                let idx = windows.len();
                windows.push((parent, Vec::with_capacity(window.tabs.len())));
                idx
            });
            for tab in &window.tabs {
                if tab.id == 0 {
                    continue;
                }
                if self
                    .nodes
                    .get(&(false, tab.id))
                    .is_some_and(|node| kept.contains(node))
                {
                    continue;
                }
                let node = self.node(&tree, tab.id, TAB, Some(parent))?;
                if kept.insert(node) {
                    windows[idx].1.push(node);
                }
            }
        }
        for tab in &state.archived {
            if tab.id == 0 {
                continue;
            }
            if self
                .nodes
                .get(&(false, tab.id))
                .is_some_and(|node| kept.contains(node))
            {
                continue;
            }
            let node = self.node(&tree, tab.id, TAB, None)?;
            kept.insert(node);
            if meta_i64(&tree, node, ARCHIVED_AT) != Some(tab.archived_at as i64) {
                tree.get_meta(node)?
                    .insert(ARCHIVED_AT, tab.archived_at as i64)?;
            }
        }
        // Delete removed and non-canonical duplicate nodes before aligning child order so
        // deleting/archiving a tab doesn't shift subsequent siblings and emit spurious
        // `mov_to` ops. Tabs before windows, so no node is deleted with its parent first.
        let mut gone_non_windows = Vec::new();
        let mut gone_windows = Vec::new();
        for node in tree.get_nodes(false) {
            if !kept.contains(&node.id) {
                if node_kind(&tree, node.id) == Some(NodeKind::Window) {
                    gone_windows.push(node.id);
                } else {
                    gone_non_windows.push(node.id);
                }
            }
        }
        for node in gone_non_windows.into_iter().chain(gone_windows) {
            if tree.is_node_deleted(&node).unwrap_or(true) {
                continue;
            }
            tree.delete(node)?;
        }
        self.nodes.retain(|_, node| kept.contains(node));
        for (parent, wanted) in windows {
            let mut current = tree.children(parent).unwrap_or_default();
            if current != wanted {
                for (index, &node) in wanted.iter().enumerate() {
                    if current.get(index) != Some(&node) {
                        tree.mov_to(node, parent, index)?;
                        if let Some(old_pos) = current.iter().position(|&n| n == node) {
                            current.remove(old_pos);
                        }
                        let pos = index.min(current.len());
                        current.insert(pos, node);
                    }
                }
            }
        }
        self.doc.commit();
        Ok(())
    }

    /// The node for a window or tab, created or moved under `parent` (at the end) if
    /// it isn't there.
    fn node(
        &mut self,
        tree: &LoroTree,
        id: u64,
        kind: &str,
        parent: Option<TreeID>,
    ) -> Result<TreeID> {
        let key = (kind == WINDOW, id);
        if let Some(&node) = self.nodes.get(&key) {
            if tree.parent(node) != Some(TreeParentId::from(parent)) {
                tree.mov(node, parent)?;
            }
            return Ok(node);
        }
        let node = tree.create(parent)?;
        let meta = tree.get_meta(node)?;
        meta.insert(KIND, kind)?;
        meta.insert(ID, id as i64)?;
        self.nodes.insert(key, node);
        Ok(node)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Window,
    Tab,
}

fn meta_value(tree: &LoroTree, node: TreeID, key: &str) -> Option<LoroValue> {
    match tree.get_meta(node).ok()?.get(key)? {
        ValueOrContainer::Value(value) => Some(value),
        ValueOrContainer::Container(_) => None,
    }
}

fn meta_i64(tree: &LoroTree, node: TreeID, key: &str) -> Option<i64> {
    match meta_value(tree, node, key)? {
        LoroValue::I64(value) => Some(value),
        _ => None,
    }
}

fn node_kind(tree: &LoroTree, node: TreeID) -> Option<NodeKind> {
    match meta_value(tree, node, KIND)? {
        LoroValue::String(value) if value.as_str() == WINDOW => Some(NodeKind::Window),
        LoroValue::String(value) if value.as_str() == TAB => Some(NodeKind::Tab),
        _ => None,
    }
}
