//! Modal window displaying the sync code as a crisp QR code for iOS PWA pairing.

use std::time::Duration;

use anyhow::{Result, anyhow};
use gpui::{
    App, AppContext as _, Bounds, Context, FocusHandle, Focusable, FontWeight, KeyDownEvent,
    TitlebarOptions, Window, WindowBounds, WindowDecorations, WindowHandle, WindowOptions, canvas,
    div, fill, point, prelude::*, px, rgb, size,
};
use qrcode::{Color as QrColor, EcLevel, QrCode};

use crate::chrome::{Palette, UI_FONT, is_dark};

const AUTO_CLOSE_DELAY: Duration = Duration::from_secs(60);
const QUIET_ZONE_MODULES: usize = 4;
const QR_CANVAS_SIZE: f32 = 272.;

/// Pure-data square QR matrix, decoupled from GPUI so it can be unit- and property-tested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrMatrix {
    pub width: usize,
    pub dark: Vec<bool>,
}

impl QrMatrix {
    pub fn encode(data: &str) -> Result<Self> {
        if data.is_empty() {
            return Err(anyhow!("cannot encode an empty sync code"));
        }
        // Prefer Medium error correction (15% recovery) for fast camera lock on iOS,
        // falling back to Low if an unusually long prefix/endpoint exceeds M capacity.
        let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
            .or_else(|_| QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L))
            .map_err(|err| anyhow!("encoding QR code: {err}"))?;
        let width = code.width();
        let dark = code
            .to_colors()
            .into_iter()
            .map(|c| c == QrColor::Dark)
            .collect();
        Ok(Self { width, dark })
    }

    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.width + x]
    }
}

/// Tracks the currently open QR window so at most one is shown at a time.
#[derive(Default)]
struct OpenQrWindow(Option<WindowHandle<SyncQrWindow>>);

impl gpui::Global for OpenQrWindow {}

pub struct SyncQrWindow {
    matrix: QrMatrix,
    focus_handle: FocusHandle,
    _auto_close: gpui::Task<()>,
}

impl Focusable for SyncQrWindow {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SyncQrWindow {
    fn new(matrix: QrMatrix, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let auto_close = cx.spawn_in(window, async move |_, cx| {
            cx.background_executor().timer(AUTO_CLOSE_DELAY).await;
            let _ = cx.update(|window, _| window.remove_window());
        });
        Self {
            matrix,
            focus_handle,
            _auto_close: auto_close,
        }
    }

    /// Opens (or replaces) the Sync QR window for `sync_code`.
    pub fn open(sync_code: &str, cx: &mut App) -> Result<()> {
        let matrix = QrMatrix::encode(sync_code)?;
        if !cx.has_global::<OpenQrWindow>() {
            cx.set_global(OpenQrWindow::default());
        }
        if let Some(existing) = cx.global_mut::<OpenQrWindow>().0.take() {
            let _ = existing.update(cx, |_, window, _| window.remove_window());
        }

        let bounds = WindowBounds::Windowed(Bounds::centered(None, size(px(360.), px(428.)), cx));
        let options = WindowOptions {
            window_bounds: Some(bounds),
            titlebar: Some(TitlebarOptions {
                title: Some("Sync QR Code".into()),
                appears_transparent: true,
                traffic_light_position: Some(point(px(12.), px(9.))),
            }),
            window_decorations: Some(WindowDecorations::Client),
            is_resizable: false,
            is_minimizable: false,
            focus: true,
            show: true,
            ..Default::default()
        };

        let handle = cx.open_window(options, |window, cx| {
            window.on_window_should_close(cx, |_, cx| {
                if cx.has_global::<OpenQrWindow>() {
                    cx.global_mut::<OpenQrWindow>().0 = None;
                }
                true
            });
            cx.new(|cx| Self::new(matrix, window, cx))
        })?;
        cx.global_mut::<OpenQrWindow>().0 = Some(handle);
        Ok(())
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if event.keystroke.key == "escape" {
            if cx.has_global::<OpenQrWindow>() {
                cx.global_mut::<OpenQrWindow>().0 = None;
            }
            window.remove_window();
        }
    }
}

impl Render for SyncQrWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::new(is_dark(window.appearance()));
        let matrix = self.matrix.clone();

        div()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key_down))
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_between()
            .bg(p.title_bar)
            .font_family(UI_FONT)
            .text_color(p.text)
            .pt(px(36.))
            .pb(px(18.))
            .px(px(24.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::BOLD)
                            .child("Pair iOS Device"),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(p.muted)
                            .child("Scan in QuickEdit on iPad or iPhone"),
                    ),
            )
            .child(
                // Always paint on a pure white card with generous quiet zone so iOS camera
                // scanning works reliably in both Light and Dark Mode.
                div()
                    .p(px(10.))
                    .rounded(px(10.))
                    .bg(rgb(0xFFFFFF))
                    .border_1()
                    .border_color(p.separator)
                    .child(
                        canvas(
                            move |_, _, _| (),
                            move |bounds, (), window, _| {
                                let total = matrix.width + QUIET_ZONE_MODULES * 2;
                                let side = f32::from(bounds.size.width)
                                    .min(f32::from(bounds.size.height));
                                let cell = (side / total as f32).floor().max(1.);
                                let rendered = cell * total as f32;
                                let origin_x =
                                    f32::from(bounds.origin.x) + ((side - rendered) / 2.).floor();
                                let origin_y =
                                    f32::from(bounds.origin.y) + ((side - rendered) / 2.).floor();

                                window.paint_quad(fill(bounds, rgb(0xFFFFFF)));
                                for y in 0..matrix.width {
                                    for x in 0..matrix.width {
                                        if matrix.is_dark(x, y) {
                                            let px_x =
                                                origin_x + (x + QUIET_ZONE_MODULES) as f32 * cell;
                                            let px_y =
                                                origin_y + (y + QUIET_ZONE_MODULES) as f32 * cell;
                                            window.paint_quad(fill(
                                                Bounds {
                                                    origin: point(px(px_x), px(px_y)),
                                                    size: size(px(cell), px(cell)),
                                                },
                                                rgb(0x000000),
                                            ));
                                        }
                                    }
                                }
                            },
                        )
                        .w(px(QR_CANVAS_SIZE))
                        .h(px(QR_CANVAS_SIZE)),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(p.muted)
                            .child("Closes automatically in 60s"),
                    )
                    .child(
                        div()
                            .id("close-sync-qr")
                            .px(px(12.))
                            .py(px(5.))
                            .rounded(px(6.))
                            .bg(p.accent)
                            .text_color(rgb(0xFFFFFF))
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .cursor_pointer()
                            .on_click(|_, window, cx| {
                                if cx.has_global::<OpenQrWindow>() {
                                    cx.global_mut::<OpenQrWindow>().0 = None;
                                }
                                window.remove_window();
                            })
                            .child("Done"),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::SyncCode;

    #[test]
    fn encodes_realistic_sync_code_into_valid_square_matrix() {
        let code = SyncCode::for_test(
            "https://1234567890abcdef1234567890abcdef.r2.cloudflarestorage.com".into(),
            "quick-edit-sync".into(),
            "personal/".into(),
            [0xAB; 32],
        );
        let encoded = code.encode();
        let matrix = QrMatrix::encode(&encoded).expect("sync code should fit in QR");
        assert!(matrix.width >= 21);
        assert_eq!(matrix.dark.len(), matrix.width * matrix.width);
        // Top-left finder pattern (7x7) always has dark border at (0,0) and dark center (3,3).
        assert!(matrix.is_dark(0, 0));
        assert!(matrix.is_dark(3, 3));
        assert!(!matrix.is_dark(1, 1));
    }

    #[test]
    fn rejects_empty_payload() {
        assert!(QrMatrix::encode("").is_err());
    }

    #[hegel::test]
    fn encodes_arbitrary_sync_codes_into_scannable_qr(tc: hegel::TestCase) {
        use hegel::generators as gs;

        let host = tc.draw(
            gs::text()
                .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
                .min_size(1)
                .max_size(32),
        );
        let bucket = tc.draw(
            gs::text()
                .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
                .min_size(1)
                .max_size(32),
        );
        let prefix = tc.draw(
            gs::text()
                .alphabet("abcdefghijklmnopqrstuvwxyz0123456789/_-")
                .max_size(40),
        );
        let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
        let code = SyncCode::for_test(format!("https://{host}.r2.cloudflarestorage.com"), bucket, prefix, key);
        let matrix = QrMatrix::encode(&code.encode()).expect("valid sync code encodes to QR");
        assert!(matrix.width >= 21);
        assert_eq!(matrix.dark.len(), matrix.width * matrix.width);
        // All three 7x7 finder patterns must have dark centers.
        let w = matrix.width;
        assert!(matrix.is_dark(3, 3));
        assert!(matrix.is_dark(w - 4, 3));
        assert!(matrix.is_dark(3, w - 4));
    }
}
