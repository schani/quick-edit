use gpui::{Action, actions};

pub use crate::state::MoveTarget;

actions!(
    quick_edit,
    [
        NewTab,
        CloseTab,
        NextTab,
        PreviousTab,
        NewWindow,
        CloseWindow,
        Minimize,
        Zoom,
        Quit,
        Hide,
        HideOthers,
        ShowAll,
        PasteSyncCode,
        CopySyncCode,
    ]
);

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ActivateTab(pub usize);

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ActivateLastTab;

/// Moves a tab (the active one if `tab` is `None`) to another window.
#[derive(Clone, PartialEq, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct MoveTab {
    pub tab: Option<u64>,
    pub target: MoveTarget,
}

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ShowWindow {
    pub id: u64,
}
