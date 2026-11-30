//! View layer: dragging tabs within a window, between windows, and out into a new one.
//!
//! GPUI's drag and drop only sees the window the drag started in (AppKit routes the
//! pointer there for the whole gesture), so the source window hit-tests the other
//! windows itself and publishes where the tab would land for the target to draw.

use std::collections::HashMap;

use gpui::{
    AnyWindowHandle, App, Bounds, Context, Global, Pixels, Point, SharedString, Window, div,
    prelude::*, px,
};

use crate::{
    chrome::{Palette, UI_FONT},
    model::Model,
    state::{TabId, WindowId},
    window_view::{NEW_TAB_BUTTON_WIDTH, TAB_BAR_HEIGHT, TITLE_BAR_HEIGHT},
};

/// The value carried by a tab drag.
#[derive(Clone)]
pub struct DraggedTab {
    pub tab: TabId,
    pub title: SharedString,
    pub palette: Palette,
}

/// Where a dragged tab would land: before `index` in the tab bar, or anywhere in the
/// window (`None`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct DropSpot {
    pub window: WindowId,
    pub index: Option<usize>,
}

/// Every open editor window, so a drag can find the one under the pointer.
#[derive(Default)]
pub struct OpenWindows(pub HashMap<WindowId, AnyWindowHandle>);

impl Global for OpenWindows {}

/// The tab being dragged and where it would currently land.
#[derive(Default)]
pub struct TabDrag {
    pub tab: Option<DraggedTab>,
    pub spot: Option<DropSpot>,
}

impl Global for TabDrag {}

impl TabDrag {
    pub fn dragging(cx: &App) -> Option<TabId> {
        cx.try_global::<Self>()?.tab.as_ref().map(|t| t.tab)
    }

    pub fn spot(cx: &App) -> Option<DropSpot> {
        cx.try_global::<Self>()?.spot
    }

    pub fn start(tab: DraggedTab, cx: &mut App) {
        cx.set_global(TabDrag {
            tab: Some(tab),
            spot: None,
        });
    }

    pub fn set_spot(spot: Option<DropSpot>, cx: &mut App) {
        if Self::spot(cx) != spot {
            cx.update_default_global::<Self, _>(|drag, _| drag.spot = spot);
        }
    }

    /// Ends the drag, returning the tab if one was being dragged.
    pub fn take(cx: &mut App) -> Option<DraggedTab> {
        let tab = cx.try_global::<Self>()?.tab.clone()?;
        cx.set_global(TabDrag::default());
        Some(tab)
    }

    /// Aborts a tab drag in progress. Returns whether there was one.
    pub fn cancel(window: &mut Window, cx: &mut App) -> bool {
        if Self::take(cx).is_none() {
            return false;
        }
        cx.stop_active_drag(window);
        true
    }
}

/// Finds the front-most editor window under `screen` and the spot in it where a tab
/// would drop. `source` is the window doing the hit-testing, which can't be updated
/// re-entrantly to ask for its own bounds.
pub fn drop_spot(
    screen: Point<Pixels>,
    source: (WindowId, Bounds<Pixels>),
    cx: &mut App,
) -> Option<DropSpot> {
    let windows = cx.try_global::<OpenWindows>()?.0.clone();
    // Platforms with global window stacking (macOS, X11) can hit-test every open
    // window. Wayland hides global window positions, so only hit-test the source
    // window (reordering within it, or tearing off outside it).
    let targets: Vec<(WindowId, Bounds<Pixels>)> = match cx.window_stack() {
        Some(stack) => stack
            .into_iter()
            .filter_map(|handle| {
                let (&id, _) = windows.iter().find(|(_, h)| **h == handle)?;
                let bounds = if id == source.0 {
                    source.1
                } else {
                    handle.update(cx, |_, window, _| window.bounds()).ok()?
                };
                Some((id, bounds))
            })
            .collect(),
        None => vec![source],
    };
    for (id, bounds) in targets {
        if !bounds.contains(&screen) {
            continue;
        }
        let local = screen - bounds.origin;
        let tabs = Model::global(cx)
            .state
            .window(id)
            .map_or(0, |w| w.tabs.len());
        let index = (tabs > 1 && local.y < px(TITLE_BAR_HEIGHT + TAB_BAR_HEIGHT)).then(|| {
            let width = (bounds.size.width - px(NEW_TAB_BUTTON_WIDTH)) / tabs as f32;
            ((local.x / width).round().max(0.) as usize).min(tabs)
        });
        return Some(DropSpot { window: id, index });
    }
    None
}

/// The tab that follows the pointer while it's inside the source window.
pub struct TabGhost(pub DraggedTab);

impl Render for TabGhost {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let p = self.0.palette;
        div()
            .font_family(UI_FONT)
            .h(px(TAB_BAR_HEIGHT))
            .max_w(px(220.))
            .px(px(14.))
            .flex()
            .items_center()
            .bg(p.title_bar)
            .border_1()
            .border_color(p.separator)
            .rounded(px(5.))
            .shadow_md()
            .text_size(px(12.5))
            .text_color(p.text)
            .child(div().truncate().child(self.0.title.clone()))
    }
}
