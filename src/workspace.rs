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
    /// Live nodes by window or tab id.
    nodes: HashMap<u64, TreeID>,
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
        self.nodes = tree
            .get_nodes(false)
            .into_iter()
            .filter_map(|node| Some((meta_i64(&tree, node.id, ID)? as u64, node.id)))
            .collect();
    }

    fn tree(&self) -> LoroTree {
        self.doc.get_tree(TREE)
    }

    pub fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    /// Merges another device's changes; `project` shows the result.
    pub fn import(&mut self, updates: &[Vec<u8>]) -> Result<VersionRange> {
        let status = self.doc.import_batch(updates)?;
        self.index();
        Ok(status.success)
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
        for root in tree.roots() {
            let Some(id) = meta_i64(&tree, root, ID).map(|id| id as u64) else {
                continue;
            };
            if meta_str(&tree, root, KIND).as_deref() == Some(WINDOW) {
                let tabs: Vec<TabState> = tree
                    .children(root)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|node| meta_i64(&tree, node, ID))
                    .map(|id| {
                        let id = id as u64;
                        tabs.remove(&id).unwrap_or(TabState {
                            id,
                            ..TabState::default()
                        })
                    })
                    .collect();
                if tabs.is_empty() {
                    continue;
                }
                state.windows.push(match windows.remove(&id) {
                    Some(window) => WindowState { tabs, ..window },
                    None => WindowState {
                        id,
                        tabs,
                        active_tab: 0,
                        open: false,
                        bounds: None,
                        last_activated: 0,
                    },
                });
            } else {
                state.archived.push(ArchivedTab {
                    id,
                    archived_at: meta_i64(&tree, root, ARCHIVED_AT).unwrap_or(0) as u64,
                });
            }
        }
        state
    }

    /// Brings the tree in line with `state`.
    pub fn update(&mut self, state: &State) -> Result<()> {
        let tree = self.tree();
        let mut live = HashSet::new();
        let mut windows = Vec::with_capacity(state.windows.len());
        for window in &state.windows {
            live.insert(window.id);
            let parent = self.node(&tree, window.id, WINDOW, None)?;
            let mut wanted = Vec::with_capacity(window.tabs.len());
            for tab in &window.tabs {
                live.insert(tab.id);
                wanted.push(self.node(&tree, tab.id, TAB, Some(parent))?);
            }
            windows.push((parent, wanted));
        }
        for tab in &state.archived {
            live.insert(tab.id);
            let node = self.node(&tree, tab.id, TAB, None)?;
            if meta_i64(&tree, node, ARCHIVED_AT) != Some(tab.archived_at as i64) {
                tree.get_meta(node)?
                    .insert(ARCHIVED_AT, tab.archived_at as i64)?;
            }
        }
        // Delete removed nodes before aligning child order so deleting/archiving a tab
        // doesn't shift subsequent siblings and emit spurious `mov_to` ops.
        // Tabs before windows, so no node is deleted along with its parent first.
        let mut gone: Vec<(u64, TreeID)> = self
            .nodes
            .iter()
            .filter(|(id, _)| !live.contains(id))
            .map(|(&id, &node)| (id, node))
            .collect();
        gone.sort_by_key(|&(_, node)| meta_str(&tree, node, KIND).as_deref() == Some(WINDOW));
        for (id, node) in gone {
            tree.delete(node)?;
            self.nodes.remove(&id);
        }
        for (parent, wanted) in windows {
            if tree.children(parent).unwrap_or_default() != wanted {
                for (index, &node) in wanted.iter().enumerate() {
                    if tree.children(parent).unwrap_or_default().get(index) != Some(&node) {
                        tree.mov_to(node, parent, index)?;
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
        if let Some(&node) = self.nodes.get(&id) {
            if tree.parent(node) != Some(TreeParentId::from(parent)) {
                tree.mov(node, parent)?;
            }
            return Ok(node);
        }
        let node = tree.create(parent)?;
        let meta = tree.get_meta(node)?;
        meta.insert(KIND, kind)?;
        meta.insert(ID, id as i64)?;
        self.nodes.insert(id, node);
        Ok(node)
    }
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

fn meta_str(tree: &LoroTree, node: TreeID, key: &str) -> Option<String> {
    match meta_value(tree, node, key)? {
        LoroValue::String(value) => Some(value.to_string()),
        _ => None,
    }
}
