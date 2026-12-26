# QuickEdit

A minimal native macOS and Linux text editor built on [Zed](https://github.com/zed-industries/zed)'s
editor engine (GPUI + the `editor` crate).

There are no files to open or save. You have windows, each window has tabs, and every
tab is a document that saves itself as you type. A tab's title is the first non-empty
line of its document. Documents are highlighted as Markdown.

The chrome is a minimal native window (centered title, tab bar when there's more than one
tab, status bar, plus window controls and an app menu on Linux) set in samaltak's fonts:
Iosevka Etoile for the UI, JetBrains Mono for text, ultramarine as the accent.

- **Closing a tab** archives its document (empty documents are deleted). The archive
  isn't accessible from the UI yet.
- **Closing a window** keeps it; reopen it from the **Window** menu (or the title-bar
  menu on Linux). Windows with nothing in them are discarded.
- **Save As…** exports a copy of the current tab to a file without linking the tab to it.
- **Dragging a tab** reorders it, moves it into the window it's dropped on (macOS and
  X11; on Wayland use the tab's right-click menu to move between windows), or, dropped
  outside every window, gives it a window of its own. `Esc` cancels the drag.
- **Everything is encrypted** on disk: notes, the archive, and the window/tab state.
- On launch, every window that was open comes back with its position, tabs, active
  tab, cursor and scroll position.

## Shortcuts

| Action | macOS | Linux |
| --- | --- | --- |
| New tab / close tab | `⌘T` / `⌘W` | `Ctrl+T` / `Ctrl+W` |
| New window / close window | `⌘N` / `⌘⇧W` | `Ctrl+N` / `Ctrl+Shift+W` |
| Save as (export a copy) | `⌘⇧S` | `Ctrl+Shift+S` |
| Next / previous tab | `⌘⇧]` / `⌘⇧[`, `⌃⇥` / `⌃⇧⇥` | `Ctrl+Shift+]` / `Ctrl+Shift+[`, `Ctrl+Tab` / `Ctrl+Shift+Tab`, `Ctrl+PgDn` / `Ctrl+PgUp` |
| Go to tab 1–8 / last tab | `⌘1`–`⌘8` / `⌘9` | `Ctrl+1`–`Ctrl+8` / `Ctrl+9` |
| Quit | `⌘Q` | `Ctrl+Q` |

Editing keys are Zed's defaults.

## Building

The Rust toolchain is pinned in `rust-toolchain.toml` to match the Zed revision in
`Cargo.toml`.

### macOS

Requires Xcode with the Metal toolchain (`xcodebuild -downloadComponent MetalToolchain`).

```sh
script/bundle            # builds and signs target/release/QuickEdit.app
open target/release/QuickEdit.app
```

`make run` rebuilds and relaunches; `make install` installs `QuickEdit.app` into
`~/Applications` (override with `APP_DIR`).

`script/bundle` signs with your first "Apple Development" identity (override with
`QUICK_EDIT_SIGN_IDENTITY`). A stable signature matters: Keychain access grants are tied
to it, so an ad-hoc signed build asks for Keychain access again after every rebuild.

The app icon's source is `assets/icon/AppIcon.svg`; `script/icon` regenerates
`AppIcon.icns` from it.

### Linux

Requires `cmake`, a Vulkan driver, Wayland and/or X11 development libraries
(`libxkbcommon`, `libxcb`, `fontconfig`, `freetype2`), and a Secret Service keyring
daemon (such as `gnome-keyring` or KWallet).

```sh
cargo build --release
./target/release/quick-edit
```

`make run` rebuilds and relaunches; `make install` installs the binary, icon, and
`.desktop` entry under `~/.local` (override with `PREFIX`).

## Storage

Everything lives in `~/Library/Application Support/QuickEdit` on macOS and
`$XDG_DATA_HOME/quick-edit` (default `~/.local/share/quick-edit`) on Linux
(`QUICK_EDIT_DATA_DIR` overrides it). Only one instance can run per data directory.

- `docs/<id>.qe`, `archive/<id>.qe`: each note is a [Loro](https://loro.dev) document
  holding its text and edit history.
- `workspace.qe`: windows, their tabs in order, and the archive, as a Loro tree.
- `state.qe`: what stays on this device: window positions, which windows are open,
  active tabs, cursors and scroll positions.
- `sync.qe`: how far syncing has got.

Each file is sealed with XChaCha20-Poly1305 under a 256-bit key that's generated on first
launch and kept in the platform keyring (macOS login Keychain / Linux Secret Service,
service `app.quickedit.QuickEdit`, account `encryption-key`; a `QUICK_EDIT_DATA_DIR` gets
its own). Without that key the files can't be read, so losing it loses the notes, unless
they sync.

## Sync

Notes, which windows there are, their tabs and the archive sync between devices
through an S3-compatible bucket (Cloudflare R2, for example), end-to-end encrypted.
Window positions and which windows are open don't sync. There is no server: devices
append encrypted Loro updates to the bucket and poll it every 2 seconds while
QuickEdit is in front, every 30 seconds otherwise.

To set it up, put the bucket's details in `.env`:

```sh
S3_API_URL=https://<account>.r2.cloudflarestorage.com/<bucket>
S3_ACCESS_KEY_ID=...
S3_SECRET_ACCESS_KEY=...
```

`script/sync-code` prints a sync code: those details plus a new encryption key. Copy
it and choose **QuickEdit › Paste Sync Code** (or **Paste Sync Code** in the app menu on
Linux) on each device; **Copy Sync Code** copies it from a device that already syncs,
and **Show Sync QR Code…** shows it as a QR code for pairing iOS/iPadOS (both require
Touch ID/fingerprint or password authentication). The code is kept in the platform
keyring. It's the only way to read what's in the bucket, so keep a copy: with every
device gone, only the code gets the notes back.

## iPad / iOS PWA

`pwa/` is a static offline-first PWA built on `quick-edit-core` + `quick-edit-wasm`
(Loro CRDT, XChaCha20-Poly1305 encryption, and S3 sync compiled to WebAssembly) with a
CodeMirror 6 editor in the **4 - Frame** layout (windows on the left rail, tabs at the
top). Secrets (`encryption-key` + `sync-code`) are stored in IndexedDB wrapped by a
32-byte key derived via iOS 18+ WebAuthn Passkey PRF (Face ID / Touch ID).

```sh
cd pwa && pnpm install && pnpm run build:all   # builds WASM + Vite bundle into pwa/dist
cd pwa && pnpm run test && pnpm run test:e2e   # Vitest + Playwright (Chromium & WebKit)
```

To host on a second (public) R2 bucket while keeping your sync bucket private:
1. Apply `script/r2-cors.json` (with your public PWA origin and `ExposeHeaders: ["ETag"]`) to your private sync bucket.
2. Deploy the static app: `PWA_R2_BUCKET=<public-bucket> script/deploy-pwa`.
3. Open `https://<your-pwa-origin>/index.html` on iPad → **Share › Add to Home Screen** → launch → **Scan Sync QR Code** → **Protect with Face ID**.

## License

GPL-3.0-or-later, because Zed's `editor` crate is GPL. The bundled fonts in
`assets/fonts` (Iosevka Etoile, subset to Latin, and JetBrains Mono, whose Regular and Italic are
instanced from the variable font at weight 350) are under the SIL
Open Font License.
