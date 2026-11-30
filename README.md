# QuickEdit

A minimal native macOS text editor built on [Zed](https://github.com/zed-industries/zed)'s
editor engine (GPUI + the `editor` crate).

There are no files to open or save. You have windows, each window has tabs, and every
tab is a document that saves itself as you type. A tab's title is the first non-empty
line of its document. Documents are highlighted as Markdown.

The chrome is a native macOS window (centered title, tab bar when there's more than one
tab, status bar) set in samaltak's fonts: Iosevka Etoile for the UI, JetBrains Mono for
text, ultramarine as the accent.

- **Closing a tab** archives its document (empty documents are deleted). The archive
  isn't accessible from the UI yet.
- **Closing a window** keeps it; reopen it from the **Window** menu. Windows with
  nothing in them are discarded.
- **Dragging a tab** reorders it, moves it into the window it's dropped on, or, dropped
  outside every window, gives it a window of its own. `Esc` cancels the drag.
- **Everything is encrypted** on disk: notes, the archive, and the window/tab state.
- On launch, every window that was open comes back with its position, tabs, active
  tab, cursor and scroll position.

## Shortcuts

| Action | Keys |
| --- | --- |
| New tab / close tab | `⌘T` / `⌘W` |
| New window / close window | `⌘N` / `⌘⇧W` |
| Next / previous tab | `⌘⇧]` / `⌘⇧[`, `⌃⇥` / `⌃⇧⇥` |
| Go to tab 1–8 / last tab | `⌘1`–`⌘8` / `⌘9` |

Editing keys are Zed's defaults.

## Building

Requires Xcode with the Metal toolchain (`xcodebuild -downloadComponent MetalToolchain`).
The Rust toolchain is pinned in `rust-toolchain.toml` to match the Zed revision in
`Cargo.toml`.

```sh
script/bundle            # builds and signs target/release/QuickEdit.app
open target/release/QuickEdit.app
```

`script/bundle` signs with your first "Apple Development" identity (override with
`QUICK_EDIT_SIGN_IDENTITY`). A stable signature matters: Keychain access grants are tied
to it, so an ad-hoc signed build asks for Keychain access again after every rebuild.

The app icon's source is `assets/icon/AppIcon.svg`; `script/icon` regenerates
`AppIcon.icns` from it.

## Storage

Everything lives in `~/Library/Application Support/QuickEdit` (`QUICK_EDIT_DATA_DIR`
overrides it). Only one instance can run per data directory.

- `docs/<id>.qe`, `archive/<id>.qe`: each note is a [Loro](https://loro.dev) document
  holding its text and edit history.
- `workspace.qe`: windows, their tabs in order, and the archive, as a Loro tree.
- `state.qe`: what stays on this device: window positions, which windows are open,
  active tabs, cursors and scroll positions.

Each file is sealed with XChaCha20-Poly1305 under a 256-bit key that's generated on first
launch and kept in the login keychain (generic password `app.quickedit.QuickEdit` /
`encryption-key`). Without that key the files can't be read, so losing it loses the notes.

## License

GPL-3.0-or-later, because Zed's `editor` crate is GPL. The bundled fonts in
`assets/fonts` (Iosevka Etoile, subset to Latin, and JetBrains Mono, whose Regular and Italic are
instanced from the variable font at weight 350) are under the SIL
Open Font License.
