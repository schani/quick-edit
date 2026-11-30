//! Window chrome styling: the palette for each appearance.

use gpui::{Hsla, WindowAppearance, rgb, rgba};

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
