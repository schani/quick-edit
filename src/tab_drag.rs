//! View layer: dragging tabs within a window, between windows, and out into a new one.
//!
//! GPUI's drag and drop only sees the window the drag started in (AppKit routes the
//! pointer there for the whole gesture), so the source window hit-tests the other
//! windows itself and publishes where the tab would land for the target to draw.

use std::collections::HashMap;

use gpui::{
    AnyWindowHandle, App, Bounds, Context, Global, Pixels, Point, ScrollHandle, SharedString,
    Window, div, prelude::*, px,
};

use crate::{
    chrome::{Palette, UI_FONT},
    model::Model,
    state::{TabId, WindowId},
    window_view::TITLE_BAR_HEIGHT,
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

/// Handle and tab-strip scroll state for an open editor window.
#[derive(Clone)]
pub struct OpenWindow {
    pub handle: AnyWindowHandle,
    pub tab_scroll: ScrollHandle,
}

/// Every open editor window, so a drag can find the one under the pointer.
#[derive(Default)]
pub struct OpenWindows(pub HashMap<WindowId, OpenWindow>);

impl Global for OpenWindows {}

/// The tab being dragged and where it would currently land.
#[derive(Default)]
pub struct TabDrag {
    pub tab: Option<DraggedTab>,
    pub spot: Option<DropSpot>,
    /// The pointer in screen coordinates.
    pub pointer: Option<Point<Pixels>>,
}

impl Global for TabDrag {}

impl TabDrag {
    pub fn dragging(cx: &App) -> Option<TabId> {
        cx.try_global::<Self>()?.tab.as_ref().map(|t| t.tab)
    }

    pub fn spot(cx: &App) -> Option<DropSpot> {
        cx.try_global::<Self>()?.spot
    }

    pub fn pointer(cx: &App) -> Option<Point<Pixels>> {
        cx.try_global::<Self>()?.pointer
    }

    pub fn start(tab: DraggedTab, pointer: Point<Pixels>, cx: &mut App) {
        cx.set_global(TabDrag {
            tab: Some(tab),
            spot: None,
            pointer: Some(pointer),
        });
    }

    pub fn set_pointer(pointer: Point<Pixels>, cx: &mut App) {
        cx.update_default_global::<Self, _>(|drag, _| drag.pointer = Some(pointer));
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
                let (&id, _) = windows.iter().find(|(_, w)| w.handle == handle)?;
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
        let index = (tabs > 1)
            .then(|| windows.get(&id))
            .flatten()
            .and_then(|win| {
                let strip = win.tab_scroll.bounds();
                if strip.size.width <= px(0.)
                    || local.y > strip.bottom() + px(8.)
                    || local.x < strip.left() - px(8.)
                    || local.x > strip.right() + px(8.)
                {
                    return None;
                }
                let scroll_x = win.tab_scroll.offset().x;
                let mut target = tabs;
                for ix in 0..tabs {
                    if let Some(tab_bounds) = win.tab_scroll.bounds_for_item(ix)
                        && local.x < tab_bounds.center().x + scroll_x
                    {
                        target = ix;
                        break;
                    }
                }
                Some(target)
            });
        return Some(DropSpot { window: id, index });
    }
    None
}

/// The tab that follows the pointer, in whichever window is under it.
pub struct TabGhost(pub DraggedTab);

impl Render for TabGhost {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.0.palette;
        // GPUI paints the drag in every window, at that window's last-known pointer
        // position, which only the source window keeps current. Shift it to the real one.
        let shift = TabDrag::pointer(cx).map_or_else(Point::default, |pointer| {
            pointer - window.bounds().origin - window.mouse_position()
        });
        div().child(
            div()
                .absolute()
                .left(shift.x)
                .top(shift.y)
                .font_family(UI_FONT)
                .h(px(TITLE_BAR_HEIGHT))
                .max_w(px(220.))
                .px(px(10.))
                .flex()
                .items_center()
                .bg(p.title_bar)
                .border_1()
                .border_color(p.separator)
                .rounded(px(5.))
                .shadow_md()
                .text_size(px(12.5))
                .text_color(p.text)
                .child(div().truncate().child(self.0.title.clone())),
        )
    }
}
