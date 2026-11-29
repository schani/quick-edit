use gpui::{Action, actions};

actions!(
    quick_edit,
    [
        NewTab,
        CloseTab,
        NextTab,
        PreviousTab,
        NewWindow,
        CloseWindow,
        ShowSecrets,
        Minimize,
        Zoom,
        Quit,
        Hide,
        HideOthers,
        ShowAll,
    ]
);

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ActivateTab(pub usize);

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ActivateLastTab;

#[derive(Clone, PartialEq, Default, Action)]
#[action(namespace = quick_edit, no_json)]
pub struct ShowWindow {
    pub id: u64,
}
