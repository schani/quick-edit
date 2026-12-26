mod actions;
mod auth;
mod bucket;
mod chrome;
#[cfg(target_os = "macos")]
mod mac_menu;
mod markdown;
mod model;
mod state;
mod store;
mod sync_qr;
mod tab_drag;
#[cfg(test)]
mod tests;
mod window_view;
mod workspace;

use std::{collections::HashMap, sync::OnceLock, time::Instant};

use assets::Assets;
use gpui::{
    Action, App, AppContext as _, Application, BorrowAppContext, Bounds, ClipboardItem, KeyBinding,
    KeyBindingContextPredicate, Menu, MenuItem, OsAction, PromptLevel, SharedString,
    TitlebarOptions, WindowBounds, WindowDecorations, WindowHandle, WindowOptions, point, px, size,
};
use settings::{KeymapFile, KeymapFileLoadResult, SettingsStore};

use crate::{
    actions::*,
    bucket::SyncCode,
    model::Model,
    state::{BoundsMode, SavedBounds, WindowId},
    store::Store,
    window_view::{EditorWindow, OpenWindowHook, sync_status_label},
};

const USER_SETTINGS: &str = r##"{
    "buffer_font_family": "JetBrains Mono",
    "buffer_font_size": 13,
    "buffer_line_height": { "custom": 1.54 },
    "ui_font_family": "Iosevka Etoile",
    "ui_font_size": 13,
    "theme": { "mode": "system", "light": "One Light", "dark": "One Dark" },
    "soft_wrap": "editor_width",
    "show_edit_predictions": false,
    "current_line_highlight": "all",
    "selection_highlight": false,
    "hover_popover_enabled": false,
    "use_autoclose": false,
    "minimap": { "show": "never" },
    "scrollbar": { "show": "auto" },
    "vertical_scroll_margin": 3,
    "gutter": { "line_numbers": true, "runnables": false, "breakpoints": false, "folds": false },
    "theme_overrides": {
        "One Light": {
            "editor.background": "#FFFFFF",
            "editor.gutter.background": "#FFFFFF",
            "editor.foreground": "#1D1D1F",
            "editor.line_number": "#B0B0B5",
            "editor.active_line_number": "#1B3A8C",
            "editor.active_line.background": "#1B3A8C0D",
            "players": [{ "cursor": "#1B3A8C", "selection": "#1B3A8C2E", "background": "#1B3A8C" }],
            "syntax": {
                "title": { "color": "#1D1D1F", "font_weight": 700 },
                "emphasis": { "color": "#1D1D1F", "font_style": "italic" },
                "emphasis.strong": { "color": "#1D1D1F", "font_weight": 700 },
                "link_text": { "color": "#1B3A8C" },
                "link_uri": { "color": "#6E6E73", "font_style": "italic" },
                "punctuation": { "color": "#1B3A8C" },
                "punctuation.list_marker": { "color": "#1B3A8C" },
                "punctuation.markup": { "color": "#1B3A8C" },
                "punctuation.special": { "color": "#1B3A8C" },
                "text.literal": { "color": "#3A3A3C", "background_color": "#1B3A8C14" },
                "strikethrough": { "color": "#8E8E93" }
            }
        },
        "One Dark": {
            "editor.background": "#1E1E1E",
            "editor.gutter.background": "#1E1E1E",
            "editor.foreground": "#F2F2F2",
            "editor.line_number": "#5A5A5E",
            "editor.active_line_number": "#8AA4F0",
            "editor.active_line.background": "#8AA4F014",
            "players": [{ "cursor": "#8AA4F0", "selection": "#8AA4F040", "background": "#8AA4F0" }],
            "syntax": {
                "title": { "color": "#F2F2F2", "font_weight": 700 },
                "emphasis": { "color": "#F2F2F2", "font_style": "italic" },
                "emphasis.strong": { "color": "#F2F2F2", "font_weight": 700 },
                "link_text": { "color": "#8AA4F0" },
                "link_uri": { "color": "#98989D", "font_style": "italic" },
                "punctuation": { "color": "#8AA4F0" },
                "punctuation.list_marker": { "color": "#8AA4F0" },
                "punctuation.markup": { "color": "#8AA4F0" },
                "punctuation.special": { "color": "#8AA4F0" },
                "text.literal": { "color": "#D1D1D6", "background_color": "#8AA4F01F" },
                "strikethrough": { "color": "#8E8E93" }
            }
        }
    }
}"##;

const APP_ID: &str = "app.quickedit.QuickEdit";

/// Editor keymap sections from Zed's defaults that make sense for a plain text editor.
const EDITOR_CONTEXTS: &[&str] = &["Editor", "Editor && mode == full"];

/// Process start, for reporting time to first frame.
pub static STARTED: OnceLock<Instant> = OnceLock::new();

/// Logs time since process start; enable with `RUST_LOG=startup=debug`.
macro_rules! mark {
    ($phase:literal) => {
        if let Some(started) = STARTED.get() {
            log::debug!(target: "startup", "{:>8.1?} {}", started.elapsed(), $phase);
        }
    };
}

/// The app's open windows, keyed by our persistent window id.
#[derive(Default)]
struct Windows(HashMap<WindowId, WindowHandle<EditorWindow>>);

impl gpui::Global for Windows {}

fn main() {
    STARTED.get_or_init(Instant::now);
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let (store, _lock) = match Store::open() {
        Ok(store) => store,
        Err(err) => {
            eprintln!("quick-edit: {err:#}");
            std::process::exit(1);
        }
    };

    mark!("store opened");
    let platform = gpui_platform::current_platform(false);
    let app = Application::new_inaccessible(platform).with_assets(Assets);
    mark!("platform created");
    app.on_reopen(|cx| {
        if cx.global::<Windows>().0.is_empty() {
            open_most_recent_window(cx);
        }
    });
    app.run(move |cx| {
        mark!("app running");
        init(store, cx);
        restore_windows(cx);
        mark!("windows opened");
        cx.activate(true);
    });
}

const FONTS: [&[u8]; 6] = [
    include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Italic.ttf"),
    include_bytes!("../assets/fonts/IosevkaEtoile-Regular.ttf"),
    include_bytes!("../assets/fonts/IosevkaEtoile-Bold.ttf"),
    include_bytes!("../assets/fonts/IosevkaEtoile-Italic.ttf"),
];

fn init(store: Store, cx: &mut App) {
    cx.set_app_identity(APP_ID, "QuickEdit");
    if let Err(err) = cx
        .text_system()
        .add_fonts(FONTS.iter().map(|font| (*font).into()).collect())
    {
        log::error!("loading fonts: {err:#}");
    }
    mark!("fonts");
    release_channel::init(semver::Version::new(0, 1, 0), cx);
    settings::init(cx);
    mark!("default settings");
    cx.update_global::<SettingsStore, _>(|store, cx| {
        if let Err(err) = store.set_user_settings(USER_SETTINGS, cx).result() {
            log::error!("settings: {err:#}");
        }
    });
    mark!("user settings");
    theme_settings::init(theme::LoadThemes::JustBase, cx);
    if let Some(one) = Assets.load_bytes("themes/one/one.json") {
        let registry = theme::ThemeRegistry::global(cx);
        if let Err(err) = theme_settings::load_user_theme(&registry, &one) {
            log::error!("loading theme: {err:#}");
        }
        theme_settings::reload_theme(cx);
    }
    mark!("themes");
    editor::init(cx);
    mark!("editor init");
    // Without the key, starting up would only show nothing and then save over it.
    if let Err(err) = Model::init(store, cx) {
        log::error!("{err:#}");
        eprintln!("quick-edit: {err:#}");
        std::process::exit(1);
    }
    mark!("state loaded");
    cx.set_global(Windows::default());
    cx.set_global(OpenWindowHook(open_window));

    load_keymap(cx);
    mark!("keymap");
    register_actions(cx);
    // Building the menu bar and loading the Markdown grammar can wait until
    // the first frame is up.
    cx.spawn(async |cx| {
        cx.update(set_menus);
        mark!("menus");
        match cx.update(|cx| markdown::Markdown::load(cx)) {
            Ok(markdown) => {
                // Load the inline grammar up front so the first parse already
                // highlights emphasis, code and links.
                let inline = markdown.registry.language_for_name("Markdown-Inline");
                if let Err(err) = inline.await {
                    log::error!("loading inline Markdown: {err:#}");
                }
                cx.update(|cx| Model::update(cx, |model, cx| model.enable_markdown(markdown, cx)));
            }
            Err(err) => log::error!("loading Markdown: {err:#}"),
        }
        mark!("markdown");
        cx.update(Model::resume_sync);
    })
    .detach();

    let mut menu_generation = Model::global(cx).menu_generation;
    let mut sync_status_generation = Model::global(cx).sync_status_generation;
    let mut structure_generation = Model::global(cx).structure_generation;
    cx.observe_global::<Model>(move |cx| {
        let model = Model::global(cx);
        if model.structure_generation != structure_generation {
            structure_generation = model.structure_generation;
            cx.defer(show_structure_changes);
        }
        let generation = Model::global(cx).menu_generation;
        let status_generation = Model::global(cx).sync_status_generation;
        if generation != menu_generation {
            menu_generation = generation;
            set_menus(cx);
        } else if status_generation != sync_status_generation {
            show_sync_status(cx);
        }
        sync_status_generation = status_generation;
    })
    .detach();

    cx.on_window_closed(|cx, closed| {
        cx.update_global::<Windows, _>(|windows, _| {
            windows.0.retain(|_, handle| handle.window_id() != closed);
        });
        #[cfg(not(target_os = "macos"))]
        cx.defer(|cx| {
            if cx.global::<Windows>().0.is_empty() {
                cx.quit();
            }
        });
    })
    .detach();

    cx.on_app_quit(|cx| {
        Model::update(cx, |model, cx| {
            model.quitting = true;
            model.flush_all(cx)
        });
        async {}
    })
    .detach();
}

trait AssetsExt {
    fn load_bytes(&self, path: &str) -> Option<Vec<u8>>;
}

impl AssetsExt for Assets {
    fn load_bytes(&self, path: &str) -> Option<Vec<u8>> {
        use gpui::AssetSource as _;
        self.load(path)
            .ok()
            .flatten()
            .map(|bytes| bytes.into_owned())
    }
}

fn load_keymap(cx: &mut App) {
    let default = settings::default_keymap();
    let sections: Vec<serde_json::Value> = match settings::parse_json_with_comments(&default) {
        Ok(sections) => sections,
        Err(err) => {
            log::error!("parsing default keymap: {err:#}");
            Vec::new()
        }
    };
    let sections: Vec<_> = sections
        .into_iter()
        .filter(|section| {
            section
                .get("context")
                .and_then(|c| c.as_str())
                .is_some_and(|c| EDITOR_CONTEXTS.contains(&c))
        })
        .collect();
    let json = serde_json::to_string(&sections).unwrap_or_default();
    match KeymapFile::load(&json, cx) {
        KeymapFileLoadResult::Success { key_bindings } => cx.bind_keys(key_bindings),
        KeymapFileLoadResult::SomeFailedToLoad {
            key_bindings,
            error_message,
        } => {
            log::debug!("skipped keybindings: {}", error_message.0);
            cx.bind_keys(key_bindings)
        }
        KeymapFileLoadResult::JsonParseFailure { error } => log::error!("keymap: {error}"),
    }

    let bind = |keystrokes: &str, action: Box<dyn Action>, context: Option<&str>| {
        let predicate =
            context.map(|c| std::rc::Rc::new(KeyBindingContextPredicate::parse(c).unwrap()));
        KeyBinding::load(keystrokes, action, predicate, false, None, cx).expect("valid keybinding")
    };
    let mut bindings = vec![
        bind("secondary-t", Box::new(NewTab), None),
        bind("secondary-w", Box::new(CloseTab), None),
        bind("secondary-shift-s", Box::new(SaveAs::default()), None),
        bind("secondary-n", Box::new(NewWindow), None),
        bind("secondary-shift-w", Box::new(CloseWindow), None),
        bind("secondary-shift-]", Box::new(NextTab), None),
        bind("secondary-shift-[", Box::new(PreviousTab), None),
        bind("secondary-}", Box::new(NextTab), Some("Editor")),
        bind("secondary-{", Box::new(PreviousTab), Some("Editor")),
        bind("ctrl-tab", Box::new(NextTab), None),
        bind("ctrl-shift-tab", Box::new(PreviousTab), None),
        bind("secondary-1", Box::new(ActivateTab(0)), None),
        bind("secondary-2", Box::new(ActivateTab(1)), None),
        bind("secondary-3", Box::new(ActivateTab(2)), None),
        bind("secondary-4", Box::new(ActivateTab(3)), None),
        bind("secondary-5", Box::new(ActivateTab(4)), None),
        bind("secondary-6", Box::new(ActivateTab(5)), None),
        bind("secondary-7", Box::new(ActivateTab(6)), None),
        bind("secondary-8", Box::new(ActivateTab(7)), None),
        bind("secondary-9", Box::new(ActivateLastTab), None),
        bind("secondary-q", Box::new(Quit), None),
    ];
    #[cfg(target_os = "macos")]
    bindings.extend([
        bind("cmd-alt-right", Box::new(NextTab), None),
        bind("cmd-alt-left", Box::new(PreviousTab), None),
        bind("cmd-m", Box::new(Minimize), None),
        bind("cmd-h", Box::new(Hide), None),
        bind("cmd-alt-h", Box::new(HideOthers), None),
    ]);
    #[cfg(not(target_os = "macos"))]
    bindings.extend([
        bind("ctrl-pagedown", Box::new(NextTab), None),
        bind("ctrl-pageup", Box::new(PreviousTab), None),
    ]);
    cx.bind_keys(bindings);
}

fn register_actions(cx: &mut App) {
    cx.on_action(|_: &NewWindow, cx| {
        let bounds = Model::global(cx).cascaded_bounds();
        let id = Model::update(cx, |model, cx| model.new_window(bounds, cx));
        open_window(id, cx);
    });
    cx.on_action(|action: &ShowWindow, cx| open_window(action.id, cx));
    // Window-level actions arriving with no window focused.
    cx.on_action(|_: &NewTab, cx| open_most_recent_window(cx));
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(|_: &ShowAll, cx| cx.unhide_other_apps());
    cx.on_action(|_: &PasteSyncCode, cx| {
        let text = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default();
        let joined = SyncCode::parse(&text)
            .and_then(|code| Model::update(cx, |model, cx| model.join_sync(code, cx)));
        if let Err(err) = joined {
            alert("Couldn't start syncing", &format!("{err:#}"), cx);
        }
    });
    cx.on_action(|_: &CopySyncCode, cx| {
        authenticate_for_sync_secret(
            "copy the QuickEdit sync code",
            |code, cx| cx.write_to_clipboard(ClipboardItem::new_string(code)),
            cx,
        );
    });
    cx.on_action(|_: &ShowSyncQrCode, cx| {
        authenticate_for_sync_secret(
            "show the QuickEdit sync QR code",
            |code, cx| {
                if let Err(err) = sync_qr::SyncQrWindow::open(&code, cx) {
                    alert("Couldn't show QR code", &format!("{err:#}"), cx);
                }
            },
            cx,
        );
    });
}

/// Prevents stacking multiple OS biometric/password prompts if clicked repeatedly.
#[derive(Default)]
struct SyncAuthInProgress(bool);

impl gpui::Global for SyncAuthInProgress {}

fn authenticate_for_sync_secret(
    reason: &'static str,
    on_authenticated: impl FnOnce(String, &mut App) + 'static,
    cx: &mut App,
) {
    if Model::global(cx).sync_session().is_none() {
        return;
    }
    if !cx.has_global::<SyncAuthInProgress>() {
        cx.set_global(SyncAuthInProgress(false));
    }
    if cx.global::<SyncAuthInProgress>().0 {
        return;
    }
    cx.global_mut::<SyncAuthInProgress>().0 = true;
    cx.spawn(async move |cx| {
        let outcome = cx
            .background_spawn(async move { auth::authenticate(reason) })
            .await;
        cx.update(|cx| {
            cx.global_mut::<SyncAuthInProgress>().0 = false;
            match outcome {
                auth::AuthOutcome::Authenticated => {
                    if let Some(code) = Model::global(cx)
                        .sync_session()
                        .map(|session| session.code())
                    {
                        on_authenticated(code, cx);
                    }
                }
                auth::AuthOutcome::Cancelled => {}
                auth::AuthOutcome::Unavailable(detail) => {
                    alert("Authentication failed", &detail, cx);
                }
            }
        });
    })
    .detach();
}

fn alert(message: &str, detail: &str, cx: &mut App) {
    let Some(window) = cx.active_window().or_else(|| cx.windows().first().copied()) else {
        log::error!("{message}: {detail}");
        return;
    };
    let _ = window.update(cx, |_, window, cx| {
        let _ = window.prompt(PromptLevel::Critical, message, Some(detail), &["OK"], cx);
    });
}

/// Closes windows another device removed and refreshes the tabs of the rest.
fn show_structure_changes(cx: &mut App) {
    let windows: Vec<_> = cx.global::<Windows>().0.clone().into_iter().collect();
    for (id, handle) in windows {
        let exists = Model::global(cx).state.window(id).is_some();
        let _ = handle.update(cx, |view, window, cx| {
            if exists {
                view.tabs_changed(window, cx);
            } else {
                if tab_drag::TabDrag::dragging(cx).is_some_and(|tab| {
                    Model::global(cx)
                        .state
                        .windows
                        .iter()
                        .all(|w| w.tab(tab).is_none())
                }) {
                    tab_drag::TabDrag::cancel(window, cx);
                }
                window.remove_window();
            }
        });
    }
}

/// Updates the sync status in the menu bar in place: rebuilding it would close an open menu.
fn show_sync_status(cx: &App) {
    #[cfg(target_os = "macos")]
    if let Some(session) = Model::global(cx).sync_session() {
        mac_menu::retitle_app_menu_item_before(
            COPY_SYNC_CODE,
            &sync_status_label(&session.status()),
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = cx;
}

const COPY_SYNC_CODE: &str = "Copy Sync Code";

fn set_menus(cx: &mut App) {
    let model = Model::global(cx);
    let mut windows: Vec<MenuItem> = model
        .state
        .windows
        .iter()
        // Open windows are already listed by macOS at the bottom of this menu.
        .filter(|w| !w.open)
        .map(|w| {
            let title = w
                .tab(w.active_tab)
                .map(|t| t.title.as_str())
                .filter(|t| !t.is_empty())
                .unwrap_or("Untitled");
            let name: SharedString = if w.tabs.len() > 1 {
                format!("{title} (+{})", w.tabs.len() - 1).into()
            } else {
                title.to_string().into()
            };
            MenuItem::action(name, ShowWindow { id: w.id })
        })
        .collect();
    if !windows.is_empty() {
        windows.insert(0, MenuItem::separator());
        windows.insert(
            1,
            MenuItem::Action {
                name: "Closed Windows".into(),
                action: Box::new(ShowAll),
                os_action: None,
                checked: false,
                disabled: true,
            },
        );
    }

    let move_to = |target| MoveTab { tab: None, target };
    let mut move_menu = vec![MenuItem::action(
        "New Window",
        move_to(MoveTarget::NewWindow),
    )];
    let open: Vec<_> = model.state.windows.iter().filter(|w| w.open).collect();
    if !open.is_empty() {
        move_menu.push(MenuItem::separator());
    }
    for w in open {
        let title = w
            .tab(w.active_tab)
            .map(|t| t.title.as_str())
            .filter(|t| !t.is_empty())
            .unwrap_or("Untitled");
        move_menu.push(MenuItem::action(
            title.to_string(),
            move_to(MoveTarget::Window(w.id)),
        ));
    }

    let mut window_menu = vec![
        MenuItem::action("Minimize", Minimize),
        MenuItem::action("Zoom", Zoom),
        MenuItem::separator(),
        MenuItem::action("Show Next Tab", NextTab),
        MenuItem::action("Show Previous Tab", PreviousTab),
        MenuItem::submenu(Menu::new("Move Tab To").items(move_menu)),
    ];
    window_menu.extend(windows);

    let sync_menu = match model.sync_session() {
        Some(session) => {
            vec![
                MenuItem::Action {
                    name: sync_status_label(&session.status()).into(),
                    action: Box::new(ShowAll),
                    os_action: None,
                    checked: false,
                    disabled: true,
                },
                MenuItem::action(COPY_SYNC_CODE, CopySyncCode),
                MenuItem::action("Show Sync QR Code…", ShowSyncQrCode),
            ]
        }
        None => vec![MenuItem::action("Paste Sync Code", PasteSyncCode)],
    };
    let mut app_menu = Vec::new();
    #[cfg(target_os = "macos")]
    app_menu.extend([
        MenuItem::action("Hide QuickEdit", Hide),
        MenuItem::action("Hide Others", HideOthers),
        MenuItem::action("Show All", ShowAll),
        MenuItem::separator(),
    ]);
    app_menu.extend(sync_menu);
    app_menu.extend([
        MenuItem::separator(),
        MenuItem::action("Quit QuickEdit", Quit),
    ]);

    cx.set_menus([
        Menu::new("QuickEdit").items(app_menu),
        Menu::new("File").items([
            MenuItem::action("New Tab", NewTab),
            MenuItem::action("New Window", NewWindow),
            MenuItem::separator(),
            MenuItem::action("Save As…", SaveAs::default()),
            MenuItem::separator(),
            MenuItem::action("Close Tab", CloseTab),
            MenuItem::action("Close Window", CloseWindow),
        ]),
        Menu::new("Edit").items([
            MenuItem::os_action("Undo", editor::actions::Undo, OsAction::Undo),
            MenuItem::os_action("Redo", editor::actions::Redo, OsAction::Redo),
            MenuItem::separator(),
            MenuItem::os_action("Cut", editor::actions::Cut, OsAction::Cut),
            MenuItem::os_action("Copy", editor::actions::Copy, OsAction::Copy),
            MenuItem::os_action("Paste", editor::actions::Paste, OsAction::Paste),
            MenuItem::os_action(
                "Select All",
                editor::actions::SelectAll,
                OsAction::SelectAll,
            ),
        ]),
        Menu::new("Window").items(window_menu),
    ]);
}

/// Opens the windows that were open at last exit, most recently used last so it ends up on top.
fn restore_windows(cx: &mut App) {
    let mut open: Vec<(u64, WindowId)> = Model::global(cx)
        .state
        .windows
        .iter()
        .filter(|w| w.open)
        .map(|w| (w.last_activated, w.id))
        .collect();
    if open.is_empty() {
        open_most_recent_window(cx);
        return;
    }
    open.sort();
    for (_, id) in open {
        open_window(id, cx);
    }
}

fn open_most_recent_window(cx: &mut App) {
    let recent = Model::global(cx)
        .state
        .windows
        .iter()
        .max_by_key(|w| w.last_activated)
        .map(|w| w.id);
    let id = match recent {
        Some(id) => id,
        None => Model::update(cx, |model, cx| model.new_window(None, cx)),
    };
    open_window(id, cx);
}

fn open_window(id: WindowId, cx: &mut App) {
    if let Some(handle) = cx.global::<Windows>().0.get(&id).copied() {
        let activated = handle.update(cx, |view, window, cx| {
            window.activate_window();
            view.tabs_changed(window, cx);
        });
        if activated.is_ok() {
            return;
        }
    }
    let Some(saved) = Model::global(cx).state.window(id).map(|w| w.bounds) else {
        return;
    };
    let window_bounds = saved
        .and_then(|b| restorable_bounds(b, cx))
        .unwrap_or_else(|| {
            WindowBounds::Windowed(Bounds::centered(None, size(px(760.), px(560.)), cx))
        });
    let options = WindowOptions {
        window_bounds: Some(window_bounds),
        titlebar: Some(TitlebarOptions {
            title: None,
            appears_transparent: true,
            traffic_light_position: Some(point(px(12.), px(9.))),
        }),
        app_id: Some(APP_ID.into()),
        window_decorations: Some(WindowDecorations::Client),
        app_owns_titlebar_drag: true,
        window_min_size: Some(size(px(240.), px(120.))),
        focus: true,
        show: true,
        ..Default::default()
    };
    let handle = cx.open_window(options, |window, cx| {
        window.on_window_should_close(cx, move |window, cx| {
            if tab_drag::TabDrag::dragging(cx).is_some_and(|tab| {
                Model::global(cx)
                    .state
                    .window(id)
                    .is_some_and(|w| w.tab(tab).is_some())
            }) {
                tab_drag::TabDrag::cancel(window, cx);
            }
            Model::update(cx, |model, cx| model.close_window(id, cx));
            true
        });
        cx.new(|cx| EditorWindow::new(id, window, cx))
    });
    match handle {
        Ok(handle) => {
            cx.update_global::<Windows, _>(|windows, _| {
                windows.0.insert(id, handle);
            });
            Model::update(cx, |model, cx| {
                model.set_open(id, true, cx);
                model.window_activated(id, cx);
            });
        }
        Err(err) => log::error!("opening window: {err:#}"),
    }
}

fn restorable_bounds(saved: SavedBounds, cx: &App) -> Option<WindowBounds> {
    if !saved.is_valid() {
        return None;
    }
    let saved_size = size(px(saved.width), px(saved.height));
    let mut bounds = Bounds {
        origin: point(px(saved.x), px(saved.y)),
        size: saved_size,
    };
    let visible = cx
        .displays()
        .iter()
        .any(|display| display.bounds().intersects(&bounds));
    if !visible {
        bounds = Bounds::centered(None, saved_size, cx);
    }
    Some(match saved.mode {
        BoundsMode::Windowed => WindowBounds::Windowed(bounds),
        BoundsMode::Maximized => WindowBounds::Maximized(bounds),
        BoundsMode::Fullscreen => WindowBounds::Fullscreen(bounds),
    })
}
