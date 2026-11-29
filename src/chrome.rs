//! Window chrome styling: the palette for each appearance, and a scope that
//! renders part of the element tree with a different editor theme.

use std::sync::Arc;

use gpui::{
    AnyElement, App, Bounds, Element, ElementId, GlobalElementId, Hsla, InspectorElementId,
    IntoElement, LayoutId, Pixels, Window, WindowAppearance, rgb, rgba,
};
use theme::{GlobalTheme, Theme, ThemeRegistry};
use settings::Settings as _;
use theme_settings::ThemeSettings;

pub const UI_FONT: &str = "Iosevka Etoile";

#[derive(Clone, Copy)]
pub struct Palette {
    pub title_bar: Hsla,
    pub tab_bar: Hsla,
    pub separator: Hsla,
    pub text: Hsla,
    pub text_secondary: Hsla,
    pub muted: Hsla,
    pub editor: Hsla,
    pub status_bar: Hsla,
    pub accent: Hsla,
    pub saved: Hsla,
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        if dark {
            Self {
                title_bar: rgb(0x2C2C2E).into(),
                tab_bar: rgb(0x1C1C1E).into(),
                separator: rgba(0xFFFFFF1F).into(),
                text: rgb(0xF2F2F2).into(),
                text_secondary: rgb(0xD1D1D6).into(),
                muted: rgb(0x98989D).into(),
                editor: rgb(0x1E1E1E).into(),
                status_bar: rgb(0x252527).into(),
                accent: rgb(0x8AA4F0).into(),
                saved: rgb(0x32D74B).into(),
            }
        } else {
            Self {
                title_bar: rgb(0xF2F2F4).into(),
                tab_bar: rgb(0xDCDCE0).into(),
                separator: rgba(0x00000024).into(),
                text: rgb(0x1D1D1F).into(),
                text_secondary: rgb(0x3A3A3C).into(),
                muted: rgb(0x6E6E73).into(),
                editor: rgb(0xFFFFFF).into(),
                status_bar: rgb(0xF7F7F8).into(),
                accent: rgb(0x1B3A8C).into(),
                saved: rgb(0x28C840).into(),
            }
        }
    }
}

pub fn is_dark(appearance: WindowAppearance) -> bool {
    matches!(
        appearance,
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    )
}

/// The editor theme for an appearance, with the user's overrides applied.
pub fn editor_theme(dark: bool, cx: &App) -> Option<Arc<Theme>> {
    let name = if dark { "One Dark" } else { "One Light" };
    let theme = ThemeRegistry::global(cx).get(name).ok()?;
    Some(ThemeSettings::get_global(cx).apply_theme_overrides(theme))
}

/// Lays out and paints its child as if `theme` were the global theme.
/// The theme is global in Zed; this is how one window gets a different one.
pub struct ThemeScope {
    theme: Arc<Theme>,
    child: AnyElement,
}

impl ThemeScope {
    pub fn new(theme: Arc<Theme>, child: impl IntoElement) -> Self {
        Self {
            theme,
            child: child.into_any_element(),
        }
    }

    fn with_theme<R>(&mut self, cx: &mut App, f: impl FnOnce(&mut AnyElement, &mut App) -> R) -> R {
        let previous = GlobalTheme::theme(cx).clone();
        GlobalTheme::update_theme(cx, self.theme.clone());
        let result = f(&mut self.child, cx);
        GlobalTheme::update_theme(cx, previous);
        result
    }
}

impl Element for ThemeScope {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let layout_id = self.with_theme(cx, |child, cx| child.request_layout(window, cx));
        (layout_id, ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        self.with_theme(cx, |child, cx| {
            child.prepaint(window, cx);
        });
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        self.with_theme(cx, |child, cx| child.paint(window, cx));
    }
}
