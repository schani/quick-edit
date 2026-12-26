//! Async encrypted key-value storage abstraction for the PWA:
//! - In `wasm32`: backed by browser IndexedDB (`IndexedDbStore`).
//! - In native tests: backed by `MemoryStore` (with optional fault injection).

use anyhow::Result;
use quick_edit_core::state::TabId;

pub const META_VAULT: &str = "vault";
pub const META_STATE: &str = "state";
pub const META_WORKSPACE: &str = "workspace";
pub const META_SYNC: &str = "sync";

/// Async blob persistence matching QuickEdit's desktop directory layout (`meta`, `docs`, `archive`).
#[allow(async_fn_in_trait)]
pub trait AsyncStore {
    async fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>>;
    async fn put_meta(&self, key: &str, value: &[u8]) -> Result<()>;
    async fn delete_meta(&self, key: &str) -> Result<()>;

    /// Reads a document from `docs` (or `archive` if absent from `docs`).
    async fn get_doc(&self, id: TabId) -> Result<Option<Vec<u8>>>;
    /// Writes a document to whichever store (`archive` or `docs`) currently holds it,
    /// defaulting to `docs` if neither exists.
    async fn put_doc(&self, id: TabId, value: &[u8]) -> Result<()>;
    /// Moves a document from `docs` to `archive` (if present in `docs`).
    async fn archive_doc(&self, id: TabId) -> Result<()>;
    /// Moves a document from `archive` to `docs` (or deletes the duplicate archived copy).
    async fn unarchive_doc(&self, id: TabId) -> Result<()>;
    /// Deletes a document from both `docs` and `archive`.
    async fn delete_doc(&self, id: TabId) -> Result<()>;
    /// Returns every stored document id across `docs` and `archive` (deduplicated).
    async fn list_doc_ids(&self) -> Result<Vec<TabId>>;
}

/// In-memory [`AsyncStore`] with fault-injection hooks for exhaustive native testing.
#[derive(Default, Clone)]
pub struct MemoryStore {
    inner: std::rc::Rc<std::cell::RefCell<MemoryStoreInner>>,
}

#[derive(Default)]
struct MemoryStoreInner {
    meta: std::collections::HashMap<String, Vec<u8>>,
    docs: std::collections::HashMap<TabId, Vec<u8>>,
    archive: std::collections::HashMap<TabId, Vec<u8>>,
    fail_writes: bool,
    fail_reads: bool,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fail_writes(&self, fail: bool) {
        self.inner.borrow_mut().fail_writes = fail;
    }

    pub fn set_fail_reads(&self, fail: bool) {
        self.inner.borrow_mut().fail_reads = fail;
    }

    pub fn is_in_docs(&self, id: TabId) -> bool {
        self.inner.borrow().docs.contains_key(&id)
    }

    pub fn is_in_archive(&self, id: TabId) -> bool {
        self.inner.borrow().archive.contains_key(&id)
    }

    pub fn raw_meta(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.borrow().meta.get(key).cloned()
    }

    pub fn corrupt_meta(&self, key: &str, bytes: Vec<u8>) {
        self.inner.borrow_mut().meta.insert(key.to_string(), bytes);
    }

    pub fn corrupt_doc(&self, id: TabId, bytes: Vec<u8>) {
        self.inner.borrow_mut().docs.insert(id, bytes);
    }
}

impl AsyncStore for MemoryStore {
    async fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let inner = self.inner.borrow();
        if inner.fail_reads {
            anyhow::bail!("injected read failure");
        }
        Ok(inner.meta.get(key).cloned())
    }

    async fn put_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected write failure");
        }
        inner.meta.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete_meta(&self, key: &str) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected delete failure");
        }
        inner.meta.remove(key);
        Ok(())
    }

    async fn get_doc(&self, id: TabId) -> Result<Option<Vec<u8>>> {
        let inner = self.inner.borrow();
        if inner.fail_reads {
            anyhow::bail!("injected read failure");
        }
        Ok(inner
            .docs
            .get(&id)
            .or_else(|| inner.archive.get(&id))
            .cloned())
    }

    async fn put_doc(&self, id: TabId, value: &[u8]) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected write failure");
        }
        if !inner.docs.contains_key(&id) && inner.archive.contains_key(&id) {
            inner.archive.insert(id, value.to_vec());
        } else {
            inner.docs.insert(id, value.to_vec());
        }
        Ok(())
    }

    async fn archive_doc(&self, id: TabId) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected archive failure");
        }
        if let Some(bytes) = inner.docs.remove(&id) {
            inner.archive.insert(id, bytes);
        }
        Ok(())
    }

    async fn unarchive_doc(&self, id: TabId) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected unarchive failure");
        }
        if let Some(bytes) = inner.archive.remove(&id) {
            inner.docs.entry(id).or_insert(bytes);
        }
        Ok(())
    }

    async fn delete_doc(&self, id: TabId) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.fail_writes {
            anyhow::bail!("injected delete failure");
        }
        inner.docs.remove(&id);
        inner.archive.remove(&id);
        Ok(())
    }

    async fn list_doc_ids(&self) -> Result<Vec<TabId>> {
        let inner = self.inner.borrow();
        if inner.fail_reads {
            anyhow::bail!("injected list failure");
        }
        let mut seen = std::collections::HashSet::new();
        let mut ids = Vec::new();
        for &id in inner.docs.keys().chain(inner.archive.keys()) {
            if id != 0 && seen.insert(id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

#[cfg(target_arch = "wasm32")]
pub mod idb {
    use anyhow::{Result, anyhow};
    use futures::channel::oneshot;
    use js_sys::{Array, Uint8Array};
    use quick_edit_core::state::TabId;
    use wasm_bindgen::{JsCast, JsValue, closure::Closure};
    use web_sys::{
        IdbDatabase, IdbFactory, IdbObjectStore, IdbOpenDbRequest, IdbRequest, IdbTransactionMode,
    };

    use super::AsyncStore;

    const DB_NAME: &str = "quick-edit-v1";
    const DB_VERSION: u32 = 1;
    const STORE_META: &str = "meta";
    const STORE_DOCS: &str = "docs";
    const STORE_ARCHIVE: &str = "archive";

    #[derive(Clone)]
    pub struct IndexedDbStore {
        db: IdbDatabase,
    }

    impl IndexedDbStore {
        pub async fn open() -> Result<Self> {
            let factory = idb_factory()?;
            let request: IdbOpenDbRequest = factory
                .open_with_u32(DB_NAME, DB_VERSION)
                .map_err(js_err)?;

            let on_upgrade = Closure::once(move |event: web_sys::Event| {
                let target: IdbOpenDbRequest = event
                    .target()
                    .expect("upgrade target")
                    .unchecked_into();
                let db: IdbDatabase = target.result().expect("upgrade db").unchecked_into();
                let names = db.object_store_names();
                for name in [STORE_META, STORE_DOCS, STORE_ARCHIVE] {
                    if !names.contains(name) {
                        let _ = db.create_object_store(name);
                    }
                }
            });
            request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

            let db_val = await_request(request.unchecked_ref()).await?;
            drop(on_upgrade);
            let db: IdbDatabase = db_val.unchecked_into();
            Ok(Self { db })
        }

        fn store(&self, name: &str, mode: IdbTransactionMode) -> Result<IdbObjectStore> {
            let tx = self
                .db
                .transaction_with_str_and_mode(name, mode)
                .map_err(js_err)?;
            tx.object_store(name).map_err(js_err)
        }

        async fn get_bytes(&self, store_name: &str, key: &str) -> Result<Option<Vec<u8>>> {
            let store = self.store(store_name, IdbTransactionMode::Readonly)?;
            let req = store.get(&JsValue::from_str(key)).map_err(js_err)?;
            let val = await_request(&req).await?;
            if val.is_undefined() || val.is_null() {
                return Ok(None);
            }
            let arr = Uint8Array::new(&val);
            Ok(Some(arr.to_vec()))
        }

        async fn put_bytes(&self, store_name: &str, key: &str, bytes: &[u8]) -> Result<()> {
            let store = self.store(store_name, IdbTransactionMode::Readwrite)?;
            let arr = Uint8Array::from(bytes);
            let req = store
                .put_with_key(arr.as_ref(), &JsValue::from_str(key))
                .map_err(js_err)?;
            let _ = await_request(&req).await?;
            Ok(())
        }

        async fn delete_key(&self, store_name: &str, key: &str) -> Result<()> {
            let store = self.store(store_name, IdbTransactionMode::Readwrite)?;
            let req = store.delete(&JsValue::from_str(key)).map_err(js_err)?;
            let _ = await_request(&req).await?;
            Ok(())
        }

        async fn has_key(&self, store_name: &str, key: &str) -> Result<bool> {
            let store = self.store(store_name, IdbTransactionMode::Readonly)?;
            let req = store.get_key(&JsValue::from_str(key)).map_err(js_err)?;
            let val = await_request(&req).await?;
            Ok(!val.is_undefined() && !val.is_null())
        }

        async fn list_keys(&self, store_name: &str) -> Result<Vec<String>> {
            let store = self.store(store_name, IdbTransactionMode::Readonly)?;
            let req = store.get_all_keys().map_err(js_err)?;
            let val = await_request(&req).await?;
            let arr: Array = val.unchecked_into();
            let mut out = Vec::with_capacity(arr.length() as usize);
            for i in 0..arr.length() {
                if let Some(s) = arr.get(i).as_string() {
                    out.push(s);
                }
            }
            Ok(out)
        }
    }

    impl AsyncStore for IndexedDbStore {
        async fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
            self.get_bytes(STORE_META, key).await
        }

        async fn put_meta(&self, key: &str, value: &[u8]) -> Result<()> {
            self.put_bytes(STORE_META, key, value).await
        }

        async fn delete_meta(&self, key: &str) -> Result<()> {
            self.delete_key(STORE_META, key).await
        }

        async fn get_doc(&self, id: TabId) -> Result<Option<Vec<u8>>> {
            let key = id.to_string();
            if let Some(bytes) = self.get_bytes(STORE_DOCS, &key).await? {
                return Ok(Some(bytes));
            }
            self.get_bytes(STORE_ARCHIVE, &key).await
        }

        async fn put_doc(&self, id: TabId, value: &[u8]) -> Result<()> {
            let key = id.to_string();
            let in_docs = self.has_key(STORE_DOCS, &key).await?;
            if !in_docs && self.has_key(STORE_ARCHIVE, &key).await? {
                self.put_bytes(STORE_ARCHIVE, &key, value).await
            } else {
                self.put_bytes(STORE_DOCS, &key, value).await
            }
        }

        async fn archive_doc(&self, id: TabId) -> Result<()> {
            let key = id.to_string();
            if let Some(bytes) = self.get_bytes(STORE_DOCS, &key).await? {
                self.put_bytes(STORE_ARCHIVE, &key, &bytes).await?;
                self.delete_key(STORE_DOCS, &key).await?;
            }
            Ok(())
        }

        async fn unarchive_doc(&self, id: TabId) -> Result<()> {
            let key = id.to_string();
            if let Some(bytes) = self.get_bytes(STORE_ARCHIVE, &key).await? {
                if !self.has_key(STORE_DOCS, &key).await? {
                    self.put_bytes(STORE_DOCS, &key, &bytes).await?;
                }
                self.delete_key(STORE_ARCHIVE, &key).await?;
            }
            Ok(())
        }

        async fn delete_doc(&self, id: TabId) -> Result<()> {
            let key = id.to_string();
            self.delete_key(STORE_DOCS, &key).await?;
            self.delete_key(STORE_ARCHIVE, &key).await?;
            Ok(())
        }

        async fn list_doc_ids(&self) -> Result<Vec<TabId>> {
            let mut seen = std::collections::HashSet::new();
            let mut ids = Vec::new();
            for store in [STORE_DOCS, STORE_ARCHIVE] {
                for key in self.list_keys(store).await? {
                    if let Ok(id) = key.parse::<TabId>()
                        && id != 0
                        && seen.insert(id)
                    {
                        ids.push(id);
                    }
                }
            }
            Ok(ids)
        }
    }

    fn idb_factory() -> Result<IdbFactory> {
        let global = js_sys::global();
        if let Ok(win) = global.clone().dyn_into::<web_sys::Window>() {
            return win
                .indexed_db()
                .map_err(js_err)?
                .ok_or_else(|| anyhow!("window.indexedDB unavailable"));
        }
        if let Ok(worker) = global.dyn_into::<web_sys::WorkerGlobalScope>() {
            return worker
                .indexed_db()
                .map_err(js_err)?
                .ok_or_else(|| anyhow!("worker.indexedDB unavailable"));
        }
        Err(anyhow!("IndexedDB unavailable in this JS global"))
    }

    async fn await_request(req: &IdbRequest) -> Result<JsValue> {
        let (tx, rx) = oneshot::channel::<Result<JsValue>>();
        let tx = std::rc::Rc::new(std::cell::RefCell::new(Some(tx)));

        let tx_ok = tx.clone();
        let req_ok = req.clone();
        let on_success = Closure::once(move |_event: web_sys::Event| {
            if let Some(tx) = tx_ok.borrow_mut().take() {
                let _ = tx.send(req_ok.result().map_err(js_err));
            }
        });

        let tx_err = tx;
        let req_err = req.clone();
        let on_error = Closure::once(move |_event: web_sys::Event| {
            if let Some(tx) = tx_err.borrow_mut().take() {
                let err = req_err
                    .error()
                    .ok()
                    .flatten()
                    .map(|e| anyhow!("IndexedDB error: {}", e.message()))
                    .unwrap_or_else(|| anyhow!("IndexedDB request failed"));
                let _ = tx.send(Err(err));
            }
        });

        req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
        req.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let res = rx
            .await
            .map_err(|_| anyhow!("IndexedDB request cancelled"))?;
        req.set_onsuccess(None);
        req.set_onerror(None);
        drop(on_success);
        drop(on_error);
        res
    }

    fn js_err(val: JsValue) -> anyhow::Error {
        anyhow!(
            "{}",
            val.as_string()
                .or_else(|| js_sys::Reflect::get(&val, &JsValue::from_str("message"))
                    .ok()
                    .and_then(|m| m.as_string()))
                .unwrap_or_else(|| format!("{val:?}"))
        )
    }
}
