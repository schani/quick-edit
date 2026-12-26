//! View layer: one native window with a tab strip and a Zed editor per tab.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use editor::{Editor, EditorEvent, SelectionEffects, scroll::ScrollAnchor};
use gpui::{
    AnyElement, App, AsyncWindowContext, Bounds, BoxShadow, ClickEvent, Context, Corners,
    CursorStyle, Decorations, DismissEvent, DispatchPhase, DragMoveEvent, Entity, FocusHandle,
    Focusable, FontWeight, HitboxBehavior, Hsla, KeyDownEvent, MAX_BUTTONS_PER_SIDE, MouseButton,
    MouseDownEvent, MouseUpEvent, Pixels, PromptLevel, ResizeEdge, ScrollHandle, SharedString,
    Size, Subscription, Tiling, Window, WindowBounds, WindowButton, WindowControlArea, anchored,
    canvas, deferred, div, point, prelude::*, px, size, transparent_black,
};
use multi_buffer::MultiBufferOffset;
use text::{Bias, Point};
use ui::{Color, ContextMenu, Icon, IconName, IconSize, Label, LabelCommon, h_flex, v_flex};

use crate::{
    actions::*,
    chrome::{Palette, UI_FONT, is_dark},
    model::{Doc, DocEvent, Model, SyncStatus},
    state::{BoundsMode, SavedBounds, TabId, WindowId},
    tab_drag::{DraggedTab, DropSpot, OpenWindow, OpenWindows, TabDrag, TabGhost, drop_spot},
};

/// Lets a window ask the app to open or raise another one.
pub struct OpenWindowHook(pub fn(WindowId, &mut App));

impl gpui::Global for OpenWindowHook {}

pub const TITLE_BAR_HEIGHT: f32 = 30.;
const TAB_MIN_WIDTH: f32 = 96.;
const TAB_MAX_WIDTH: f32 = 220.;
const NEW_TAB_BUTTON_WIDTH: f32 = 28.;
const STATUS_BAR_HEIGHT: f32 = 24.;
const CSD_SHADOW: Pixels = px(10.);
const CSD_ROUNDING: Pixels = px(8.);
const CSD_BORDER: Pixels = px(1.);

pub struct EditorWindow {
    id: WindowId,
    editors: HashMap<TabId, Entity<Editor>>,
    doc_subscriptions: HashMap<TabId, Subscription>,
    focus_handle: FocusHandle,
    tab_scroll: ScrollHandle,
    title: String,
    should_move: bool,
    popup_menu: Option<(Entity<ContextMenu>, gpui::Point<Pixels>, Subscription)>,
    _subscriptions: Vec<Subscription>,
}

impl EditorWindow {
    pub fn new(id: WindowId, window: &mut Window, cx: &mut Context<Self>) -> Self {
        #[cfg(not(target_os = "macos"))]
        let mut sync_error = sync_failed(cx);
        let mut subscriptions = vec![
            cx.observe_window_bounds(window, move |_, window, cx| {
                let bounds = saved_bounds(window.window_bounds());
                Model::update(cx, |model, cx| model.set_bounds(id, bounds, cx));
            }),
            cx.observe_window_activation(window, move |this, window, cx| {
                if window.is_window_active() {
                    Model::update(cx, |model, cx| model.window_activated(id, cx));
                } else {
                    this.should_move = false;
                    TabDrag::cancel(window, cx);
                    Model::update(cx, |model, cx| model.flush_window(id, cx));
                }
            }),
            cx.observe_window_appearance(window, |_, window, cx| {
                *theme::SystemAppearance::global_mut(cx) =
                    theme::SystemAppearance(window.appearance().into());
                theme_settings::reload_theme(cx);
                Model::global(cx).theme_changed(cx);
            }),
            cx.observe_global::<TabDrag>(|_, cx| cx.notify()),
        ];
        #[cfg(not(target_os = "macos"))]
        subscriptions.push(cx.observe_global::<Model>(move |_, cx| {
            let now = sync_failed(cx);
            if now != sync_error {
                sync_error = now;
                cx.notify();
            }
        }));
        let handle = window.window_handle();
        let tab_scroll = ScrollHandle::new();
        cx.update_default_global::<OpenWindows, _>(|windows, _| {
            windows.0.insert(
                id,
                OpenWindow {
                    handle,
                    tab_scroll: tab_scroll.clone(),
                },
            );
        });
        subscriptions.push(cx.on_release(move |_, cx| {
            cx.update_default_global::<OpenWindows, _>(|windows, _| {
                if windows.0.get(&id).is_some_and(|w| w.handle == handle) {
                    windows.0.remove(&id);
                }
            });
        }));
        let mut this = Self {
            id,
            editors: HashMap::new(),
            doc_subscriptions: HashMap::new(),
            focus_handle: cx.focus_handle(),
            tab_scroll,
            title: String::new(),
            should_move: false,
            popup_menu: None,
            _subscriptions: subscriptions,
        };
        if let Some(tab_id) = this.active_tab(cx) {
            let doc = this.doc(tab_id, window, cx);
            this.ensure_editor(tab_id, doc, window, cx);
        }
        // `open_window` draws once before the editor's focus listener is live;
        // focusing before that draw would never start the cursor blinking.
        cx.defer_in(window, |this, window, cx| this.focus_active(window, cx));
        this
    }

    fn active_tab(&self, cx: &App) -> Option<TabId> {
        Model::global(cx)
            .state
            .window(self.id)
            .map(|w| w.active_tab)
    }

    fn doc(&mut self, tab_id: TabId, window: &mut Window, cx: &mut Context<Self>) -> Entity<Doc> {
        let doc = Model::update(cx, |model, cx| model.doc(tab_id, cx));
        self.doc_subscriptions.entry(tab_id).or_insert_with(|| {
            cx.subscribe_in(&doc, window, move |this, doc, event, window, cx| {
                if let DocEvent::Loaded = event
                    && this.active_tab(cx) == Some(tab_id)
                {
                    this.ensure_editor(tab_id, doc.clone(), window, cx);
                    this.focus_active(window, cx);
                }
                cx.notify();
            })
        });
        doc
    }

    /// Makes sure the active tab has a live editor, scrolls it into view, and focuses it.
    pub fn show_active_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab_id) = self.active_tab(cx) else {
            return;
        };
        if let Some(index) = Model::global(cx)
            .state
            .window(self.id)
            .and_then(|w| w.tab_index(tab_id))
        {
            self.tab_scroll.scroll_to_item(index);
        }
        let doc = self.doc(tab_id, window, cx);
        self.ensure_editor(tab_id, doc, window, cx);
        self.focus_active(window, cx);
        cx.notify();
    }

    /// Drops editors of tabs that left this window and shows the active one.
    pub fn tabs_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if TabDrag::dragging(cx).is_some_and(|tab| {
            Model::global(cx)
                .state
                .windows
                .iter()
                .all(|w| w.tab(tab).is_none())
        }) {
            TabDrag::cancel(window, cx);
        }
        let ids = self.tab_ids(cx);
        self.editors.retain(|id, _| ids.contains(id));
        self.doc_subscriptions.retain(|id, _| ids.contains(id));
        self.show_active_tab(window, cx);
    }

    fn focus_active(&self, window: &mut Window, cx: &mut App) {
        let editor = self.active_tab(cx).and_then(|id| self.editors.get(&id));
        match editor {
            Some(editor) => editor.focus_handle(cx).focus(window, cx),
            None => self.focus_handle.focus(window, cx),
        }
    }

    fn ensure_editor(
        &mut self,
        tab_id: TabId,
        doc: Entity<Doc>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.editors.contains_key(&tab_id) {
            return;
        }
        let Some(buffer) = doc.read(cx).buffer.clone() else {
            return;
        };
        let tab_state = Model::global(cx)
            .state
            .window(self.id)
            .and_then(|w| w.tab(tab_id))
            .cloned()
            .unwrap_or_default();
        let editor = cx.new(|cx| {
            let mut editor = Editor::for_buffer(buffer.clone(), None, window, cx);
            editor.set_show_code_actions(false, cx);
            editor.set_show_runnables(false, cx);
            editor.set_show_breakpoints(false, cx);
            editor.set_show_git_diff_gutter(false, cx);
            editor.set_soft_wrap();
            editor.set_show_wrap_guides(false, cx);
            editor.set_show_indent_guides(false, cx);

            let snapshot = editor.buffer().read(cx).snapshot(cx);
            let (tail, head) = tab_state.selection;
            let tail = snapshot.clip_offset(MultiBufferOffset(tail), Bias::Left);
            let head = snapshot.clip_offset(MultiBufferOffset(head), Bias::Left);
            editor.change_selections(SelectionEffects::no_scroll(), window, cx, |s| {
                s.select_ranges([tail..head]);
            });
            let top = snapshot.clip_point(Point::new(tab_state.scroll_row, 0), Bias::Left);
            editor.set_scroll_anchor(
                ScrollAnchor {
                    anchor: snapshot.anchor_before(top),
                    offset: point(tab_state.scroll_offset.0, tab_state.scroll_offset.1),
                },
                window,
                cx,
            );
            editor
        });
        let window_id = self.id;
        cx.subscribe(&editor, move |_, editor, event, cx| match event {
            EditorEvent::SelectionsChanged { .. } | EditorEvent::ScrollPositionChanged { .. } => {
                let (selection, row, offset) = editor.update(cx, |editor, cx| {
                    let snapshot = editor.display_snapshot(cx);
                    let selection = editor.selections.newest::<MultiBufferOffset>(&snapshot);
                    let anchor = editor.scroll_manager.native_anchor(&snapshot, cx);
                    (
                        (selection.tail().0, selection.head().0),
                        anchor.top_row(snapshot.buffer_snapshot()),
                        (anchor.offset.x, anchor.offset.y),
                    )
                });
                Model::update(cx, |model, cx| {
                    model.record_view(window_id, tab_id, selection, row, offset, cx)
                });
            }
            _ => {}
        })
        .detach();
        self.editors.insert(tab_id, editor);
    }

    fn activate(&mut self, tab_id: TabId, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.id;
        Model::update(cx, |model, cx| model.activate_tab(id, tab_id, cx));
        self.show_active_tab(window, cx);
    }

    fn close(&mut self, tab_id: TabId, window: &mut Window, cx: &mut Context<Self>) {
        if TabDrag::dragging(cx) == Some(tab_id) {
            TabDrag::cancel(window, cx);
        }
        let id = self.id;
        Model::update(cx, |model, cx| model.close_tab(id, tab_id, cx));
        self.editors.remove(&tab_id);
        self.doc_subscriptions.remove(&tab_id);
        self.show_active_tab(window, cx);
    }

    fn tab_ids(&self, cx: &App) -> Vec<TabId> {
        Model::global(cx)
            .state
            .window(self.id)
            .map(|w| w.tabs.iter().map(|t| t.id).collect())
            .unwrap_or_default()
    }

    fn cycle(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let ids = self.tab_ids(cx);
        let Some(active) = self.active_tab(cx) else {
            return;
        };
        let Some(index) = ids.iter().position(|id| *id == active) else {
            return;
        };
        let next = (index as isize + delta).rem_euclid(ids.len() as isize) as usize;
        self.activate(ids[next], window, cx);
    }

    fn new_tab(&mut self, _: &NewTab, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.id;
        Model::update(cx, |model, cx| model.new_tab(id, cx));
        self.show_active_tab(window, cx);
    }

    fn close_tab(&mut self, _: &CloseTab, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab_id) = self.active_tab(cx) {
            self.close(tab_id, window, cx);
        }
    }

    fn save_as(&mut self, action: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab_id) = action.tab.or_else(|| self.active_tab(cx)) else {
            return;
        };
        let doc = self.doc(tab_id, window, cx);
        let Some(text) = doc.read(cx).text(cx) else {
            return;
        };
        let suggested = suggested_filename(&doc.read(cx).title);
        let directory = Model::global(cx)
            .state
            .last_save_dir
            .clone()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"));
        let receiver = cx.prompt_for_new_path(&directory, Some(&suggested));
        cx.spawn_in(window, async move |_, cx| {
            let path = match receiver.await {
                Ok(Ok(Some(path))) => path,
                Ok(Ok(None)) | Err(_) => return,
                Ok(Err(err)) => {
                    show_save_error("Couldn't open save dialog", &format!("{err:#}"), cx);
                    return;
                }
            };
            let write_path = path.clone();
            let result = cx
                .background_spawn(async move { std::fs::write(&write_path, text.as_bytes()) })
                .await;
            match result {
                Ok(()) => {
                    if let Some(dir) = path.parent().map(Path::to_path_buf) {
                        let _ = cx.update_global::<Model, _>(|model, _, cx| {
                            model.set_last_save_dir(dir, cx);
                        });
                    }
                }
                Err(err) => show_save_error("Couldn't save file", &err.to_string(), cx),
            }
        })
        .detach();
    }

    fn next_tab(&mut self, _: &NextTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle(1, window, cx);
    }

    fn previous_tab(&mut self, _: &PreviousTab, window: &mut Window, cx: &mut Context<Self>) {
        self.cycle(-1, window, cx);
    }

    fn activate_tab(&mut self, action: &ActivateTab, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.tab_ids(cx).get(action.0) {
            self.activate(*id, window, cx);
        }
    }

    fn activate_last_tab(
        &mut self,
        _: &ActivateLastTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self.tab_ids(cx).last() {
            self.activate(*id, window, cx);
        }
    }

    fn deploy_popup_menu(
        &mut self,
        menu: Entity<ContextMenu>,
        position: gpui::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let focus = menu.focus_handle(cx);
        window.defer(cx, move |window, cx| focus.focus(window, cx));
        let subscription =
            cx.subscribe_in(&menu, window, |this, _, _: &DismissEvent, window, cx| {
                this.popup_menu = None;
                this.focus_active(window, cx);
                cx.notify();
            });
        self.popup_menu = Some((menu, position, subscription));
        cx.notify();
    }

    fn deploy_tab_menu(
        &mut self,
        window_id: WindowId,
        tab_id: TabId,
        position: gpui::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let menu = tab_menu(window_id, tab_id, window, cx);
        self.deploy_popup_menu(menu, position, window, cx);
    }

    #[cfg(not(target_os = "macos"))]
    fn deploy_app_menu(
        &mut self,
        position: gpui::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let menu = app_menu(self.focus_handle.clone(), window, cx);
        self.deploy_popup_menu(menu, position, window, cx);
    }

    fn move_tab(&mut self, action: &MoveTab, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab_id) = action.tab.or_else(|| self.active_tab(cx)) else {
            return;
        };
        self.move_tab_to(tab_id, action.target, None, None, window, cx);
    }

    /// Moves a tab (see [`Model::move_tab_to`]), giving a newly created target window
    /// `bounds` if set.
    fn move_tab_to(
        &mut self,
        tab_id: TabId,
        target: MoveTarget,
        index: Option<usize>,
        bounds: Option<SavedBounds>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let moved = Model::update(cx, |model, cx| {
            let moved = model.move_tab_to(tab_id, target, index, cx);
            if let (Ok((target, _)), Some(bounds)) = (&moved, bounds) {
                model.set_bounds(*target, bounds, cx);
            }
            moved
        });
        match moved {
            Ok((target, source_gone)) => {
                if target == self.id {
                    cx.notify();
                    return;
                }
                self.editors.remove(&tab_id);
                self.doc_subscriptions.remove(&tab_id);
                // Queue opening the target before removing the source so platforms
                // that quit when the last window closes see the replacement first.
                let open_window = cx.global::<OpenWindowHook>().0;
                cx.defer(move |cx| open_window(target, cx));
                if source_gone {
                    window.remove_window();
                } else {
                    self.show_active_tab(window, cx);
                }
            }
            Err(err) => log::error!("moving tab: {err:#}"),
        }
    }

    fn tab_drag_moved(
        &mut self,
        event: &DragMoveEvent<DraggedTab>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let screen = window.bounds().origin + event.event.position;
        TabDrag::set_pointer(screen, cx);
        let spot = drop_spot(screen, (self.id, window.bounds()), cx);
        TabDrag::set_spot(spot, cx);
    }

    fn tab_drag_released(
        &mut self,
        event: &MouseUpEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if event.button != MouseButton::Left {
            return;
        }
        if !cx.has_active_drag() {
            if TabDrag::dragging(cx).is_some() {
                TabDrag::take(cx);
            }
            return;
        }
        let Some(drag) = TabDrag::take(cx) else {
            return;
        };
        let bounds = window.bounds();
        let screen = bounds.origin + event.position;
        let spot = drop_spot(screen, (self.id, bounds), cx);
        // Moving now would rebuild the tab bar under GPUI's own mouse-up handling.
        let view = cx.entity().downgrade();
        window.defer(cx, move |window, cx| {
            view.update(cx, |this, cx| {
                let (target, index, bounds) = match spot {
                    Some(DropSpot { window, index }) if window == this.id => match index {
                        Some(index) => (MoveTarget::Window(window), Some(index), None),
                        None => return,
                    },
                    Some(DropSpot { window, index }) => (MoveTarget::Window(window), index, None),
                    None => {
                        let new_bounds = SavedBounds {
                            mode: BoundsMode::Windowed,
                            x: f32::from(screen.x) - 80.,
                            y: f32::from(screen.y) - TITLE_BAR_HEIGHT / 2.,
                            width: bounds.size.width.into(),
                            height: bounds.size.height.into(),
                        };
                        (MoveTarget::NewWindow, None, Some(new_bounds))
                    }
                };
                this.move_tab_to(drag.tab, target, index, bounds, window, cx);
            })
            .ok();
        });
    }

    fn close_window(&mut self, _: &CloseWindow, window: &mut Window, cx: &mut Context<Self>) {
        if TabDrag::dragging(cx).is_some_and(|tab| self.tab_ids(cx).contains(&tab)) {
            TabDrag::cancel(window, cx);
        }
        let id = self.id;
        Model::update(cx, |model, cx| model.close_window(id, cx));
        window.remove_window();
    }

    fn minimize(&mut self, _: &Minimize, window: &mut Window, _: &mut Context<Self>) {
        window.minimize_window();
    }

    fn zoom(&mut self, _: &Zoom, window: &mut Window, _: &mut Context<Self>) {
        window.zoom_window();
    }

    fn tabs(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Vec<TabInfo> {
        let ids: Vec<(TabId, bool)> = Model::global(cx)
            .state
            .window(self.id)
            .map(|w| {
                w.tabs
                    .iter()
                    .map(|t| (t.id, t.id == w.active_tab))
                    .collect()
            })
            .unwrap_or_default();
        ids.into_iter()
            .map(|(id, active)| {
                let doc = self.doc(id, window, cx);
                TabInfo {
                    id,
                    active,
                    title: tab_label(&doc, cx).into(),
                    doc,
                }
            })
            .collect()
    }

    fn render_header(
        &self,
        title: SharedString,
        tabs: &[TabInfo],
        p: Palette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let multi_tab = tabs.len() > 1;
        let decorations = window.window_decorations();
        let controls = window.window_controls();
        let fullscreen = window.is_fullscreen() || window.is_simple_fullscreen();
        let client_controls = matches!(decorations, Decorations::Client { .. }) && !fullscreen;
        let layout = client_controls.then(|| cx.button_layout()).flatten();
        let left_buttons = layout
            .filter(|l| l.left[0].is_some())
            .map(|l| render_window_controls("left-window-controls", l.left, p, window));
        let right_buttons = layout
            .filter(|l| l.right[0].is_some())
            .map(|l| render_window_controls("right-window-controls", l.right, p, window));

        #[cfg(not(target_os = "macos"))]
        let menu_button = {
            let sync_error = sync_failed(cx);
            Some(
                div()
                    .id("app-menu-button")
                    .relative()
                    .size(px(22.))
                    .mx(px(4.))
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .hover(|style| style.bg(p.separator))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(|this, event: &ClickEvent, window, cx| {
                        cx.stop_propagation();
                        let pos = point(event.position().x, event.position().y + px(8.));
                        this.deploy_app_menu(pos, window, cx);
                    }))
                    .child(
                        Icon::new(IconName::Menu)
                            .size(IconSize::Small)
                            .color(Color::Custom(p.text_secondary)),
                    )
                    .when(sync_error, |this| {
                        this.child(
                            div()
                                .absolute()
                                .top(px(3.))
                                .right(px(3.))
                                .size(px(5.))
                                .rounded_full()
                                .bg(p.accent),
                        )
                    }),
            )
        };
        #[cfg(target_os = "macos")]
        let menu_button: Option<gpui::Div> = None;

        #[cfg(target_os = "macos")]
        let traffic_light_gutter = (!fullscreen).then(|| div().w(px(76.)).h_full().flex_none());
        #[cfg(not(target_os = "macos"))]
        let traffic_light_gutter: Option<gpui::Div> = None;

        let bar = h_flex()
            .id("title-bar")
            .window_control_area(WindowControlArea::Drag)
            .w_full()
            .h(px(TITLE_BAR_HEIGHT))
            .flex_none()
            .items_center()
            .bg(if multi_tab { p.tab_bar } else { p.title_bar })
            .border_b_1()
            .border_color(p.separator)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.should_move = true),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.should_move = false),
            )
            .on_mouse_down_out(cx.listener(|this, _, _, _| this.should_move = false))
            .on_mouse_move(cx.listener(|this, _, window, _| {
                if this.should_move {
                    this.should_move = false;
                    window.start_window_move();
                }
            }))
            .on_click(|event, window, _| {
                if event.click_count() == 2 {
                    #[cfg(target_os = "macos")]
                    window.titlebar_double_click();
                    #[cfg(not(target_os = "macos"))]
                    if window.window_controls().maximize && window.is_resizable() {
                        window.zoom_window();
                    }
                }
            })
            .when(
                matches!(decorations, Decorations::Client { .. }) && controls.window_menu,
                |this| {
                    this.on_mouse_down(MouseButton::Right, |event, window, _| {
                        window.show_window_menu(event.position);
                    })
                },
            );

        if !multi_tab {
            return bar
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .children(traffic_light_gutter)
                        .children(left_buttons)
                        .children(menu_button),
                )
                .child(
                    div()
                        .min_w_0()
                        .px(px(8.))
                        .text_size(px(13.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(p.text_secondary)
                        .truncate()
                        .child(title),
                )
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .justify_end()
                        .children(right_buttons),
                );
        }

        let has_left =
            traffic_light_gutter.is_some() || left_buttons.is_some() || menu_button.is_some();
        let dragging = TabDrag::dragging(cx);
        let drop_index = TabDrag::spot(cx)
            .filter(|spot| spot.window == self.id)
            .and_then(|spot| spot.index);
        let marker = move |right: bool| {
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .w(px(2.))
                .map(|this| {
                    if right {
                        this.right(px(-1.))
                    } else {
                        this.left(px(-1.))
                    }
                })
                .bg(p.accent)
        };
        let last = tabs.len().saturating_sub(1);

        bar.when(has_left, |this| {
            this.child(
                h_flex()
                    .h_full()
                    .flex_none()
                    .items_center()
                    .border_r_1()
                    .border_color(p.separator)
                    .children(traffic_light_gutter)
                    .children(left_buttons)
                    .children(menu_button),
            )
        })
        .child(
            h_flex()
                .id("tab-strip")
                .flex_1()
                .min_w_0()
                .h_full()
                .overflow_x_scroll()
                .track_scroll(&self.tab_scroll)
                .children(tabs.iter().enumerate().map(|(ix, tab)| {
                    let tab_id = tab.id;
                    let window_id = self.id;
                    let tab_bg = if tab.active { p.title_bar } else { p.tab_bar };
                    let dragged = DraggedTab {
                        tab: tab_id,
                        title: tab.title.clone(),
                        palette: p,
                    };
                    let group = SharedString::from(format!("tab-{tab_id}"));
                    div()
                        .id(("tab", tab_id))
                        .group(group.clone())
                        .relative()
                        .flex_1()
                        .min_w(px(TAB_MIN_WIDTH))
                        .max_w(px(TAB_MAX_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_start()
                        .px(px(8.))
                        .bg(tab_bg)
                        .border_r_1()
                        .border_color(p.separator)
                        .when(dragging == Some(tab_id), |this| this.opacity(0.4))
                        .when(drop_index == Some(ix), |this| this.child(marker(false)))
                        .when(ix == last && drop_index == Some(ix + 1), |this| {
                            this.child(marker(true))
                        })
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .on_drag(dragged, |dragged, _, window, cx| {
                            let pointer = window.bounds().origin + window.mouse_position();
                            TabDrag::start(dragged.clone(), pointer, cx);
                            cx.new(|_| TabGhost(dragged.clone()))
                        })
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            this.activate(tab_id, window, cx)
                        }))
                        .on_mouse_up(
                            MouseButton::Middle,
                            cx.listener(move |this, _, window, cx| {
                                if TabDrag::dragging(cx).is_none() {
                                    this.close(tab_id, window, cx);
                                }
                            }),
                        )
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                                cx.stop_propagation();
                                window.prevent_default();
                                this.deploy_tab_menu(window_id, tab_id, event.position, window, cx)
                            }),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.5))
                                .when(tab.active, |this| this.font_weight(FontWeight::BOLD))
                                .text_color(if tab.active { p.text } else { p.text_secondary })
                                .child(tab.title.clone()),
                        )
                        .child(
                            div()
                                .id(("close", tab_id))
                                .absolute()
                                .right(px(4.))
                                .top(px(5.))
                                .size(px(19.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(px(4.))
                                .bg(tab_bg)
                                .opacity(0.)
                                .group_hover(group, |style| style.opacity(1.))
                                .hover(|style| style.bg(p.separator))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                    cx.stop_propagation();
                                    this.close(tab_id, window, cx)
                                }))
                                .child(
                                    Icon::new(IconName::Close)
                                        .size(IconSize::XSmall)
                                        .color(Color::Custom(p.muted)),
                                ),
                        )
                })),
        )
        .child(
            div()
                .id("new-tab")
                .w(px(NEW_TAB_BUTTON_WIDTH))
                .h_full()
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .border_l_1()
                .border_color(p.separator)
                .hover(|style| style.bg(p.separator))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.dispatch_action(Box::new(NewTab), cx)
                })
                .child(
                    Icon::new(IconName::Plus)
                        .size(IconSize::Small)
                        .color(Color::Custom(p.text_secondary)),
                ),
        )
        .children(right_buttons)
    }

    fn render_status_bar(
        &self,
        doc: Option<&Entity<Doc>>,
        p: Palette,
        cx: &App,
    ) -> impl IntoElement {
        let (words, saving) = doc
            .map(|doc| {
                let doc = doc.read(cx);
                (doc.word_count, doc.is_saving())
            })
            .unwrap_or_default();
        let segment = |label: String| {
            div()
                .h_full()
                .flex()
                .items_center()
                .px(px(14.))
                .border_r_1()
                .border_color(p.separator)
                .child(
                    div()
                        .text_size(px(10.5))
                        .font_weight(FontWeight::BOLD)
                        .text_color(p.muted)
                        .child(label),
                )
        };
        let words = if words == 1 {
            "1 WORD".to_string()
        } else {
            format!("{words} WORDS")
        };
        h_flex()
            .h(px(STATUS_BAR_HEIGHT))
            .flex_none()
            .bg(p.status_bar)
            .border_t_1()
            .border_color(p.separator)
            .child(segment("MARKDOWN".into()))
            .child(segment(words))
            .child(div().flex_1())
            .child(
                h_flex()
                    .gap(px(6.))
                    .px(px(14.))
                    .child(div().size(px(6.)).rounded_full().bg(if saving {
                        p.accent
                    } else {
                        p.saved
                    }))
                    .child(
                        div()
                            .text_size(px(12.))
                            .italic()
                            .text_color(p.muted)
                            .child(if saving { "saving" } else { "saved" }),
                    ),
            )
    }
}

/// Context menu for a tab: Save As and "Move to" entries.
fn tab_menu(
    window_id: WindowId,
    tab_id: TabId,
    window: &mut Window,
    cx: &mut App,
) -> Entity<ContextMenu> {
    let state = &Model::global(cx).state;
    let others: Vec<(WindowId, String)> = state
        .windows
        .iter()
        .filter(|w| w.open && w.id != window_id)
        .map(|w| {
            let title = w
                .tab(w.active_tab)
                .map(|t| t.title.as_str())
                .filter(|t| !t.is_empty())
                .unwrap_or("Untitled");
            (w.id, title.to_string())
        })
        .collect();
    ContextMenu::build(window, cx, move |mut menu, _, _| {
        menu = menu
            .entry("Save As…", None, move |window, cx| {
                window.dispatch_action(Box::new(SaveAs { tab: Some(tab_id) }), cx)
            })
            .separator();
        let entry = |menu: ContextMenu, label: String, target: MoveTarget| {
            menu.entry(label, None, move |window, cx| {
                window.dispatch_action(
                    Box::new(MoveTab {
                        tab: Some(tab_id),
                        target,
                    }),
                    cx,
                )
            })
        };
        menu = entry(menu, "Move to New Window".into(), MoveTarget::NewWindow);
        if !others.is_empty() {
            menu = menu.separator();
        }
        for (id, title) in &others {
            menu = entry(menu, format!("Move to “{title}”"), MoveTarget::Window(*id));
        }
        menu
    })
}

struct TabInfo {
    id: TabId,
    active: bool,
    title: SharedString,
    doc: Entity<Doc>,
}

fn tab_label(doc: &Entity<Doc>, cx: &App) -> String {
    let doc = doc.read(cx);
    if !doc.is_loaded() {
        return "…".into();
    }
    if doc.title.is_empty() {
        "Untitled".into()
    } else {
        doc.title.to_string()
    }
}

pub fn saved_bounds(bounds: WindowBounds) -> SavedBounds {
    let (mode, b) = match bounds {
        WindowBounds::Windowed(b) => (BoundsMode::Windowed, b),
        WindowBounds::Maximized(b) => (BoundsMode::Maximized, b),
        WindowBounds::Fullscreen(b) => (BoundsMode::Fullscreen, b),
    };
    SavedBounds {
        mode,
        x: b.origin.x.into(),
        y: b.origin.y.into(),
        width: b.size.width.into(),
        height: b.size.height.into(),
    }
}

impl Focusable for EditorWindow {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for EditorWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        static REPORTED: std::sync::Once = std::sync::Once::new();
        REPORTED.call_once(|| {
            if let Some(started) = crate::STARTED.get() {
                log::info!("first frame after {:?}", started.elapsed());
            }
        });

        let p = Palette::new(is_dark(window.appearance()));

        let tabs = self.tabs(window, cx);
        let active = tabs.iter().find(|t| t.active);
        let title: SharedString = match active {
            Some(tab) => tab.title.clone(),
            None => "QuickEdit".into(),
        };
        let window_title = title.to_string();
        if window_title != self.title {
            window.set_window_title(&window_title);
            self.title = window_title;
        }

        let active_doc = active.map(|t| t.doc.clone());
        let editor = active.and_then(|t| self.editors.get(&t.id).cloned());
        let error = match (&active_doc, &editor) {
            (Some(doc), None) => doc.read(cx).load_error.clone(),
            _ => None,
        };

        let content = v_flex()
            .key_context("QuickEditWindow")
            .track_focus(&self.focus_handle)
            .relative()
            .size_full()
            .font_family(UI_FONT)
            .bg(p.editor)
            .text_color(p.text)
            .on_action(cx.listener(Self::new_tab))
            .on_action(cx.listener(Self::close_tab))
            .on_action(cx.listener(Self::save_as))
            .on_action(cx.listener(Self::next_tab))
            .on_action(cx.listener(Self::previous_tab))
            .on_action(cx.listener(Self::activate_tab))
            .on_action(cx.listener(Self::activate_last_tab))
            .on_action(cx.listener(Self::close_window))
            .on_action(cx.listener(Self::move_tab))
            .on_action(cx.listener(Self::minimize))
            .on_action(cx.listener(Self::zoom))
            .on_drag_move(cx.listener(Self::tab_drag_moved))
            .capture_key_down(cx.listener(|_, event: &KeyDownEvent, window, cx| {
                if event.keystroke.key == "escape" && TabDrag::cancel(window, cx) {
                    cx.stop_propagation();
                }
            }))
            .child(self.render_header(title, &tabs, p, window, cx))
            .child(div().flex_1().min_h_0().pt(px(12.)).map(|this| {
                match (editor, error, active_doc.clone()) {
                    (Some(editor), _, _) => this.child(editor),
                    (None, Some(error), Some(_)) => this.p_4().child(
                        Label::new(format!("Couldn't read this note: {error}")).color(Color::Error),
                    ),
                    _ => this,
                }
            }))
            .child(self.render_status_bar(active_doc.as_ref(), p, cx))
            .when(
                TabDrag::spot(cx).is_some_and(|spot| {
                    spot.window == self.id && (spot.index.is_none() || tabs.len() < 2)
                }),
                |this| this.child(div().absolute().inset_0().border_2().border_color(p.accent)),
            )
            .child({
                // A drag's mouse-up can land outside every element (or window), so
                // listen for it directly.
                let view = cx.entity().downgrade();
                canvas(
                    |_, _, _| (),
                    move |_, _, window, _| {
                        let view = view.clone();
                        window.on_mouse_event(move |event: &MouseUpEvent, phase, window, cx| {
                            if phase == DispatchPhase::Capture {
                                view.update(cx, |this, cx| {
                                    this.tab_drag_released(event, window, cx)
                                })
                                .ok();
                            }
                        });
                    },
                )
                .absolute()
                .size_0()
            })
            .children(self.popup_menu.as_ref().map(|(menu, position, _)| {
                deferred(anchored().position(*position).child(menu.clone())).with_priority(1)
            }));

        wrap_window_frame(content, p, window)
    }
}

fn render_window_controls(
    id: &'static str,
    buttons: [Option<WindowButton>; MAX_BUTTONS_PER_SIDE],
    p: Palette,
    window: &Window,
) -> AnyElement {
    let supported = window.window_controls();
    let is_maximized = window.is_maximized();
    let elements: Vec<AnyElement> = buttons
        .iter()
        .filter_map(|b| *b)
        .filter(|button| match button {
            WindowButton::Minimize => supported.minimize,
            WindowButton::Maximize => supported.maximize,
            WindowButton::Close => true,
        })
        .map(|button| {
            let (icon, area) = match button {
                WindowButton::Minimize => (IconName::GenericMinimize, WindowControlArea::Min),
                WindowButton::Maximize => (
                    if is_maximized {
                        IconName::GenericRestore
                    } else {
                        IconName::GenericMaximize
                    },
                    WindowControlArea::Max,
                ),
                WindowButton::Close => (IconName::GenericClose, WindowControlArea::Close),
            };
            div()
                .id(button.id())
                .window_control_area(area)
                .size(px(22.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(4.))
                .hover(|style| style.bg(p.separator))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(move |_, window, cx| {
                    cx.stop_propagation();
                    match button {
                        WindowButton::Minimize => window.minimize_window(),
                        WindowButton::Maximize => window.zoom_window(),
                        WindowButton::Close => window.dispatch_action(Box::new(CloseWindow), cx),
                    }
                })
                .child(
                    Icon::new(icon)
                        .size(IconSize::XSmall)
                        .color(Color::Custom(p.text_secondary)),
                )
                .into_any_element()
        })
        .collect();
    h_flex()
        .id(id)
        .when(!elements.is_empty(), |el| {
            el.gap(px(2.))
                .px(px(6.))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .children(elements)
        })
        .into_any_element()
}

/// App menu for platforms without a native global menu bar.
#[cfg(not(target_os = "macos"))]
fn app_menu(focus: FocusHandle, window: &mut Window, cx: &mut App) -> Entity<ContextMenu> {
    let model = Model::global(cx);
    let closed_windows: Vec<(WindowId, String)> = model
        .state
        .windows
        .iter()
        .filter(|w| !w.open)
        .map(|w| {
            let title = w
                .tab(w.active_tab)
                .map(|t| t.title.as_str())
                .filter(|t| !t.is_empty())
                .unwrap_or("Untitled");
            let name = if w.tabs.len() > 1 {
                format!("{title} (+{})", w.tabs.len() - 1)
            } else {
                title.to_string()
            };
            (w.id, name)
        })
        .collect();
    let sync_status = model
        .sync_session()
        .map(|session| sync_status_label(&session.status()));
    ContextMenu::build(window, cx, move |mut menu, _, _| {
        menu = menu
            .context(focus.clone())
            .entry("New Tab", Some(Box::new(NewTab)), |window, cx| {
                window.dispatch_action(Box::new(NewTab), cx)
            })
            .entry("New Window", Some(Box::new(NewWindow)), |window, cx| {
                window.dispatch_action(Box::new(NewWindow), cx)
            })
            .separator()
            .entry(
                "Save As…",
                Some(Box::new(SaveAs::default())),
                |window, cx| window.dispatch_action(Box::new(SaveAs::default()), cx),
            );
        if !closed_windows.is_empty() {
            menu = menu.separator().header("Closed Windows");
            for (id, name) in &closed_windows {
                let id = *id;
                menu = menu.entry(name.clone(), None, move |window, cx| {
                    window.dispatch_action(Box::new(ShowWindow { id }), cx)
                });
            }
        }
        menu = menu.separator();
        match &sync_status {
            Some(status) => {
                menu = menu
                    .item(ui::ContextMenuEntry::new(status.clone()).disabled(true))
                    .entry(
                        "Copy Sync Code",
                        Some(Box::new(CopySyncCode)),
                        |window, cx| window.dispatch_action(Box::new(CopySyncCode), cx),
                    )
                    .entry(
                        "Show Sync QR Code…",
                        Some(Box::new(ShowSyncQrCode)),
                        |window, cx| window.dispatch_action(Box::new(ShowSyncQrCode), cx),
                    );
            }
            None => {
                menu = menu.entry(
                    "Paste Sync Code",
                    Some(Box::new(PasteSyncCode)),
                    |window, cx| window.dispatch_action(Box::new(PasteSyncCode), cx),
                );
            }
        }
        menu.separator()
            .entry("Quit QuickEdit", Some(Box::new(Quit)), |window, cx| {
                window.dispatch_action(Box::new(Quit), cx)
            })
    })
}

/// Wraps the window contents in client-side decorations (border, shadow, resize
/// edges) when the platform asks the app to draw them; a pass-through otherwise.
fn wrap_window_frame(
    content: impl IntoElement,
    p: Palette,
    window: &mut Window,
) -> AnyElement {
    let decorations = window.window_decorations();
    let Decorations::Client { tiling } = decorations else {
        window.set_client_inset(px(0.));
        window.set_client_corner_radii(Corners::default());
        return content.into_any_element();
    };
    let is_resizable = window.is_resizable();
    let (shadow_inset, corner_radii) = csd_frame_layout(tiling);
    window.set_client_inset(shadow_inset);
    window.set_client_corner_radii(corner_radii);

    struct GlobalResizeEdge(Option<ResizeEdge>);
    impl gpui::Global for GlobalResizeEdge {}

    div()
        .id("window-backdrop")
        .bg(transparent_black())
        .size_full()
        .rounded_tl(corner_radii.top_left)
        .rounded_tr(corner_radii.top_right)
        .rounded_bl(corner_radii.bottom_left)
        .rounded_br(corner_radii.bottom_right)
        .p(shadow_inset)
        .when(is_resizable && !tiling.is_tiled(), |d| {
            d.on_mouse_move(move |event, window, cx| {
                let size = window.window_bounds().get_bounds().size;
                let new_edge = resize_edge(event.position, CSD_SHADOW, size, tiling);
                if new_edge != cx.try_global::<GlobalResizeEdge>().and_then(|e| e.0) {
                    window.refresh();
                }
            })
            .on_mouse_down(MouseButton::Left, move |event, window, _| {
                let size = window.window_bounds().get_bounds().size;
                if let Some(edge) = resize_edge(event.position, CSD_SHADOW, size, tiling) {
                    window.start_window_resize(edge);
                }
            })
        })
        .child(
            div()
                .cursor(CursorStyle::Arrow)
                .size_full()
                .overflow_hidden()
                .rounded_tl(corner_radii.top_left)
                .rounded_tr(corner_radii.top_right)
                .rounded_bl(corner_radii.bottom_left)
                .rounded_br(corner_radii.bottom_right)
                .border_color(p.separator)
                .when(!tiling.top, |d| d.border_t(CSD_BORDER))
                .when(!tiling.bottom, |d| d.border_b(CSD_BORDER))
                .when(!tiling.left, |d| d.border_l(CSD_BORDER))
                .when(!tiling.right, |d| d.border_r(CSD_BORDER))
                .when(!tiling.is_tiled(), |d| {
                    d.shadow(vec![
                        BoxShadow::new(
                            px(0.),
                            px(0.),
                            Hsla {
                                h: 0.,
                                s: 0.,
                                l: 0.,
                                a: 0.35,
                            },
                        )
                        .blur_radius(CSD_SHADOW / 2.),
                    ])
                })
                .on_mouse_move(|_, _, cx| cx.stop_propagation())
                .child(content),
        )
        .when(is_resizable && !tiling.is_tiled(), |d| {
            d.child(
                canvas(
                    |_, window, _| {
                        window.insert_hitbox(
                            Bounds::new(
                                point(px(0.), px(0.)),
                                window.window_bounds().get_bounds().size,
                            ),
                            HitboxBehavior::Normal,
                        )
                    },
                    move |_, hitbox, window, cx| {
                        let mouse = window.mouse_position();
                        let size = window.window_bounds().get_bounds().size;
                        let edge = resize_edge(mouse, CSD_SHADOW, size, tiling);
                        cx.set_global(GlobalResizeEdge(edge));
                        let Some(edge) = edge else {
                            return;
                        };
                        window.set_cursor_style(
                            match edge {
                                ResizeEdge::Top | ResizeEdge::Bottom => CursorStyle::ResizeUpDown,
                                ResizeEdge::Left | ResizeEdge::Right => {
                                    CursorStyle::ResizeLeftRight
                                }
                                ResizeEdge::TopLeft | ResizeEdge::BottomRight => {
                                    CursorStyle::ResizeUpLeftDownRight
                                }
                                ResizeEdge::TopRight | ResizeEdge::BottomLeft => {
                                    CursorStyle::ResizeUpRightDownLeft
                                }
                            },
                            &hitbox,
                        );
                    },
                )
                .size_full()
                .absolute(),
            )
        })
        .into_any_element()
}

pub(crate) fn csd_frame_layout(tiling: Tiling) -> (Pixels, Corners<Pixels>) {
    let radius = |rounded| if rounded { CSD_ROUNDING } else { px(0.) };
    let corner_radii = Corners {
        top_left: radius(!tiling.top && !tiling.left),
        top_right: radius(!tiling.top && !tiling.right),
        bottom_left: radius(!tiling.bottom && !tiling.left),
        bottom_right: radius(!tiling.bottom && !tiling.right),
    };
    let shadow_inset = if tiling.is_tiled() {
        px(0.)
    } else {
        CSD_SHADOW
    };
    (shadow_inset, corner_radii)
}

pub(crate) fn resize_edge(
    pos: gpui::Point<Pixels>,
    shadow: Pixels,
    window_size: Size<Pixels>,
    tiling: Tiling,
) -> Option<ResizeEdge> {
    let outer = Bounds::new(point(px(0.), px(0.)), window_size);
    if !outer.contains(&pos) {
        return None;
    }
    let inner = outer.inset(shadow * 1.5);
    if inner.contains(&pos) {
        return None;
    }
    let corner = size(shadow * 1.5, shadow * 1.5);
    if !tiling.top && !tiling.left && Bounds::new(point(px(0.), px(0.)), corner).contains(&pos) {
        return Some(ResizeEdge::TopLeft);
    }
    if !tiling.top
        && !tiling.right
        && Bounds::new(point(window_size.width - corner.width, px(0.)), corner).contains(&pos)
    {
        return Some(ResizeEdge::TopRight);
    }
    if !tiling.bottom
        && !tiling.left
        && Bounds::new(point(px(0.), window_size.height - corner.height), corner).contains(&pos)
    {
        return Some(ResizeEdge::BottomLeft);
    }
    if !tiling.bottom
        && !tiling.right
        && Bounds::new(
            point(
                window_size.width - corner.width,
                window_size.height - corner.height,
            ),
            corner,
        )
        .contains(&pos)
    {
        return Some(ResizeEdge::BottomRight);
    }
    if !tiling.top && pos.y < shadow {
        Some(ResizeEdge::Top)
    } else if !tiling.bottom && pos.y > window_size.height - shadow {
        Some(ResizeEdge::Bottom)
    } else if !tiling.left && pos.x < shadow {
        Some(ResizeEdge::Left)
    } else if !tiling.right && pos.x > window_size.width - shadow {
        Some(ResizeEdge::Right)
    } else {
        None
    }
}

pub fn sync_status_label(status: &SyncStatus) -> String {
    let changes = |n: &usize| match n {
        1 => "1 change".to_string(),
        n => format!("{n} changes"),
    };
    match status {
        SyncStatus::Connecting => "Connecting…".into(),
        SyncStatus::UpToDate => "Up to Date".into(),
        SyncStatus::Uploading(n) => format!("Uploading {}…", changes(n)),
        SyncStatus::Offline(0) => "Offline".into(),
        SyncStatus::Offline(n) => format!("Offline · {} not uploaded", changes(n)),
        SyncStatus::Failed(err) => {
            let clean: String = err
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
            match clean.char_indices().nth(60) {
                Some((i, _)) => format!("Can't sync: {}…", &clean[..i]),
                None => format!("Can't sync: {clean}"),
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn sync_failed(cx: &App) -> bool {
    Model::global(cx)
        .sync_session()
        .is_some_and(|s| matches!(s.status(), SyncStatus::Failed(_)))
}

/// Turns a note's title into a safe `.md` filename for the Save As dialog.
pub(crate) fn suggested_filename(title: &str) -> String {
    let stem: String = title
        .trim_end_matches('…')
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '\0' => '-',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let stem = stem.trim_matches(|c: char| c.is_whitespace() || c == '.');
    if stem.is_empty() {
        return "Untitled.md".into();
    }
    if let Some((base, ext)) = stem.rsplit_once('.')
        && ext.eq_ignore_ascii_case("md")
    {
        let base = base.trim_matches(|c: char| c.is_whitespace() || c == '.');
        if base.is_empty() {
            return "Untitled.md".into();
        }
        format!("{base}.{ext}")
    } else {
        format!("{stem}.md")
    }
}

fn show_save_error(message: &str, detail: &str, cx: &mut AsyncWindowContext) {
    if cx
        .update(|window, cx| {
            let _ = window.prompt(PromptLevel::Critical, message, Some(detail), &["OK"], cx);
        })
        .is_err()
    {
        log::error!("{message}: {detail}");
    }
}

#[cfg(test)]
mod tests {
    use super::suggested_filename;

    #[test]
    fn suggested_filename_sanitizes_titles() {
        assert_eq!(suggested_filename(""), "Untitled.md");
        assert_eq!(suggested_filename("   "), "Untitled.md");
        assert_eq!(suggested_filename("..."), "Untitled.md");
        assert_eq!(suggested_filename("…"), "Untitled.md");
        assert_eq!(suggested_filename("Meeting notes"), "Meeting notes.md");
        assert_eq!(suggested_filename("Meeting notes…"), "Meeting notes.md");
        assert_eq!(
            suggested_filename("2026/12/04: Standup"),
            "2026-12-04- Standup.md"
        );
        assert_eq!(suggested_filename("README.md"), "README.md");
        assert_eq!(suggested_filename("README.MD"), "README.MD");
        assert_eq!(suggested_filename(".hidden"), "hidden.md");
        assert_eq!(suggested_filename("v1.0 release"), "v1.0 release.md");
    }
}
