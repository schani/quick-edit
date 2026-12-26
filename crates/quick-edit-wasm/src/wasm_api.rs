//! `#[wasm_bindgen]` bridge exposing [`PwaEngine`] to the CodeMirror 6 PWA shell.

#![cfg(target_arch = "wasm32")]

use quick_edit_core::{bucket::SyncCode, note::Utf16Edit, state::MoveTarget};
use wasm_bindgen::prelude::*;

use crate::{
    engine::{PwaEngine, TransportFactory},
    fetch::FetchTransport,
    storage::idb::IndexedDbStore,
};

struct WebTransportFactory;

impl TransportFactory for WebTransportFactory {
    type Transport = FetchTransport;
    fn create(&self) -> Self::Transport {
        FetchTransport::new(Some(30_000))
    }
}

#[wasm_bindgen]
pub struct WasmApp {
    engine: PwaEngine<IndexedDbStore, WebTransportFactory>,
}

#[wasm_bindgen]
impl WasmApp {
    /// Opens IndexedDB and prepares the QuickEdit WASM engine (still locked).
    pub async fn open() -> Result<WasmApp, JsValue> {
        console_error_panic_hook::set_once();
        let store = IndexedDbStore::open().await.map_err(js_err)?;
        Ok(WasmApp {
            engine: PwaEngine::new(store, WebTransportFactory),
        })
    }

    pub async fn has_vault(&self) -> Result<bool, JsValue> {
        self.engine.has_vault().await.map_err(js_err)
    }

    pub fn is_unlocked(&self) -> bool {
        self.engine.is_unlocked()
    }

    /// Validates a scanned or pasted `qesync1...` code without mutating state.
    pub fn validate_sync_code(code: &str) -> Result<(), JsValue> {
        SyncCode::parse(code).map(|_| ()).map_err(js_err)
    }

    pub async fn setup_vault(
        &mut self,
        prf_key: &[u8],
        sync_code: Option<String>,
    ) -> Result<(), JsValue> {
        let key = parse_key(prf_key)?;
        self.engine
            .setup_vault(&key, sync_code)
            .await
            .map_err(js_err)
    }

    pub async fn unlock(&mut self, prf_key: &[u8]) -> Result<(), JsValue> {
        let key = parse_key(prf_key)?;
        self.engine.unlock(&key).await.map_err(js_err)
    }

    pub async fn lock(&mut self) {
        self.engine.lock().await;
    }

    pub async fn join_sync(&mut self, prf_key: &[u8], sync_code: &str) -> Result<(), JsValue> {
        let key = parse_key(prf_key)?;
        self.engine
            .join_sync(&key, sync_code)
            .await
            .map_err(js_err)
    }

    pub fn set_active(&mut self, active: bool) {
        self.engine.set_active(active);
    }

    pub fn workspace_snapshot(&self) -> Result<JsValue, JsValue> {
        let snap = self.engine.workspace_snapshot().map_err(js_err)?;
        serde_wasm_bindgen::to_value(&snap).map_err(js_err)
    }

    pub async fn open_tab(&mut self, tab_id: &str) -> Result<JsValue, JsValue> {
        let id = parse_id(tab_id)?;
        let opened = self.engine.open_tab(id).await.map_err(js_err)?;
        serde_wasm_bindgen::to_value(&opened).map_err(js_err)
    }

    pub fn apply_edits(&mut self, tab_id: &str, edits: JsValue) -> Result<JsValue, JsValue> {
        let id = parse_id(tab_id)?;
        let edits: Vec<Utf16Edit> = serde_wasm_bindgen::from_value(edits).map_err(js_err)?;
        let ack = self.engine.apply_edits(id, &edits).map_err(js_err)?;
        serde_wasm_bindgen::to_value(&ack).map_err(js_err)
    }

    pub async fn flush_dirty(&mut self) -> Result<(), JsValue> {
        self.engine.flush_dirty().await.map_err(js_err)
    }

    pub async fn sync_step(&mut self) -> Result<JsValue, JsValue> {
        let report = self.engine.sync_step().await.map_err(js_err)?;
        serde_wasm_bindgen::to_value(&report).map_err(js_err)
    }

    pub fn new_window(&mut self) -> Result<String, JsValue> {
        Ok(self.engine.new_window().map_err(js_err)?.to_string())
    }

    pub fn select_window(&mut self, window_id: &str) -> Result<(), JsValue> {
        self.engine
            .select_window(parse_id(window_id)?)
            .map_err(js_err)
    }

    pub async fn close_window(&mut self, window_id: &str) -> Result<(), JsValue> {
        self.engine
            .close_window(parse_id(window_id)?)
            .await
            .map_err(js_err)
    }

    pub fn new_tab(&mut self, window_id: &str) -> Result<String, JsValue> {
        Ok(self
            .engine
            .new_tab(parse_id(window_id)?)
            .map_err(js_err)?
            .to_string())
    }

    pub fn select_tab(&mut self, window_id: &str, tab_id: &str) -> Result<(), JsValue> {
        self.engine
            .select_tab(parse_id(window_id)?, parse_id(tab_id)?)
            .map_err(js_err)
    }

    pub async fn close_tab(&mut self, window_id: &str, tab_id: &str) -> Result<(), JsValue> {
        self.engine
            .close_tab(parse_id(window_id)?, parse_id(tab_id)?)
            .await
            .map_err(js_err)
    }

    pub fn reorder_tab(
        &mut self,
        window_id: &str,
        tab_id: &str,
        insert_at: usize,
    ) -> Result<(), JsValue> {
        self.engine
            .reorder_tab(parse_id(window_id)?, parse_id(tab_id)?, insert_at)
            .map_err(js_err)
    }

    pub fn move_tab_to_window(
        &mut self,
        tab_id: &str,
        target_window_id: Option<String>,
        insert_at: Option<usize>,
    ) -> Result<String, JsValue> {
        let target = match target_window_id {
            Some(id) => MoveTarget::Window(parse_id(&id)?),
            None => MoveTarget::NewWindow,
        };
        Ok(self
            .engine
            .move_tab_to(parse_id(tab_id)?, target, insert_at)
            .map_err(js_err)?
            .to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_view(
        &mut self,
        window_id: &str,
        tab_id: &str,
        sel_start: usize,
        sel_end: usize,
        scroll_row: u32,
        scroll_x: f64,
        scroll_y: f64,
    ) -> Result<(), JsValue> {
        self.engine.record_view(
            parse_id(window_id)?,
            parse_id(tab_id)?,
            (sel_start, sel_end),
            scroll_row,
            (scroll_x, scroll_y),
        );
        Ok(())
    }
}

fn parse_key(bytes: &[u8]) -> Result<[u8; 32], JsValue> {
    bytes
        .try_into()
        .map_err(|_| JsValue::from_str("PRF wrapping key must be exactly 32 bytes"))
}

fn parse_id(id: &str) -> Result<u64, JsValue> {
    id.parse::<u64>()
        .map_err(|_| JsValue::from_str("invalid 64-bit identifier"))
}

fn js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}
