//! Storage layer: the app's private on-disk files, encrypted with a key kept in the
//! platform keychain.

use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use gpui::{App, AppContext as _, Task};

use crate::state::{State, TabId};

/// Marks an encrypted file; bumped if the format ever changes.
const MAGIC: &[u8; 4] = b"QE1\0";
const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    /// Distinguishes keychain items of a data directory other than the default.
    keychain_suffix: String,
    state_writes: Arc<StateWrites>,
    /// Coordinates doc reads/writes with `archive_doc`/`unarchive_doc` renames across threads.
    doc_moves: Arc<RwLock<()>>,
    key: Arc<KeyCell>,
}

/// Orders state writes that may finish out of order on background threads.
#[derive(Default)]
struct StateWrites {
    issued: AtomicU64,
    /// Sequence number of the newest state on disk.
    written: Mutex<u64>,
}

/// The encryption key, fetched from the keychain on a background thread so that
/// overlaps with the rest of startup.
struct KeyCell {
    fetch: Mutex<Option<JoinHandle<Result<[u8; 32]>>>>,
    cipher: OnceLock<Result<XChaCha20Poly1305, String>>,
}

/// Held for the lifetime of the process so a second instance can't clobber state.
pub struct InstanceLock(#[allow(dead_code)] File);

pub(crate) fn acquire_instance_lock(root: &Path) -> Result<InstanceLock> {
    fs::create_dir_all(root.join("docs"))?;
    fs::create_dir_all(root.join("archive"))?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join("lock"))?;
    lock.try_lock()
        .map_err(|_| anyhow!("QuickEdit is already running"))?;
    Ok(InstanceLock(lock))
}

impl Store {
    pub fn open() -> Result<(Self, InstanceLock)> {
        let (root, keychain_suffix) = match std::env::var_os("QUICK_EDIT_DATA_DIR")
            .filter(|dir| !dir.is_empty())
        {
            Some(dir) => {
                let suffix = format!(":{}", dir.to_string_lossy());
                (PathBuf::from(dir), suffix)
            }
            None => (default_data_dir()?, String::new()),
        };
        let lock = acquire_instance_lock(&root)?;
        let fetch = {
            let suffix = keychain_suffix.clone();
            std::thread::spawn(move || keychain::notes_key(&suffix))
        };
        let store = Self {
            root,
            keychain_suffix,
            state_writes: Arc::default(),
            doc_moves: Arc::default(),
            key: Arc::new(KeyCell {
                fetch: Mutex::new(Some(fetch)),
                cipher: OnceLock::new(),
            }),
        };
        Ok((store, lock))
    }

    #[cfg(test)]
    pub fn open_for_test(root: PathBuf, key: [u8; 32]) -> Result<Self> {
        fs::create_dir_all(root.join("docs"))?;
        fs::create_dir_all(root.join("archive"))?;
        let cipher = OnceLock::new();
        let _ = cipher.set(Ok(XChaCha20Poly1305::new(&key.into())));
        Ok(Self {
            root,
            keychain_suffix: String::new(),
            state_writes: Arc::default(),
            doc_moves: Arc::default(),
            key: Arc::new(KeyCell {
                fetch: Mutex::new(None),
                cipher,
            }),
        })
    }

    #[cfg(test)]
    pub fn open_locked_for_test(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(root.join("docs"))?;
        fs::create_dir_all(root.join("archive"))?;
        let cipher = OnceLock::new();
        let _ = cipher.set(Err("keychain locked".into()));
        Ok(Self {
            root,
            keychain_suffix: String::new(),
            state_writes: Arc::default(),
            doc_moves: Arc::default(),
            key: Arc::new(KeyCell {
                fetch: Mutex::new(None),
                cipher,
            }),
        })
    }

    fn cipher(&self) -> Result<&XChaCha20Poly1305> {
        self.key
            .cipher
            .get_or_init(|| {
                let fetch = self.key.fetch.lock().unwrap().take();
                match fetch.map(JoinHandle::join) {
                    Some(Ok(Ok(key))) => Ok(XChaCha20Poly1305::new(&key.into())),
                    Some(Ok(Err(err))) => Err(format!("{err:#}")),
                    _ => Err("fetching the key failed".into()),
                }
            })
            .as_ref()
            .map_err(|err| anyhow!("encryption key unavailable: {err}"))
    }

    /// Waits for the key, failing if the keychain wouldn't hand it over.
    pub fn unlock(&self) -> Result<()> {
        self.cipher().map(|_| ())
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("state.qe")
    }

    fn workspace_path(&self) -> PathBuf {
        self.root.join("workspace.qe")
    }

    fn sync_path(&self) -> PathBuf {
        self.root.join("sync.qe")
    }

    fn doc_path(&self, id: TabId) -> PathBuf {
        self.root.join("docs").join(format!("{id}.qe"))
    }

    /// Where a document is: live, archived, or (if neither) where a live one goes.
    fn existing_doc_path(&self, id: TabId) -> PathBuf {
        let path = self.doc_path(id);
        let archived = self.archive_path(id);
        if !path.is_file() && archived.is_file() {
            archived
        } else {
            path
        }
    }

    fn archive_path(&self, id: TabId) -> PathBuf {
        self.root.join("archive").join(format!("{id}.qe"))
    }

    /// Fails only if the key is unavailable, in which case starting up (and saving
    /// over things) would lose data.
    pub fn load_state(&self) -> Result<State> {
        self.unlock()?;
        let path = self.state_path();
        let sealed = match fs::read(&path) {
            Ok(sealed) => sealed,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
            Err(err) => return Err(err.into()),
        };
        let state = self
            .open_sealed(&sealed, b"state")
            .and_then(|bytes| Ok(serde_json::from_slice::<State>(&bytes)?));
        Ok(match state {
            Ok(mut state) => {
                state.normalize();
                state
            }
            Err(err) => {
                log::error!("unreadable state file, starting fresh: {err:#}");
                set_aside(&path);
                State::default()
            }
        })
    }

    /// The saved workspace; `Ok(None)` if it doesn't exist or was corrupt and set aside.
    /// Non-`NotFound` filesystem errors are returned so transient I/O errors don't trigger a rebuild.
    pub fn read_workspace(&self) -> Result<Option<Vec<u8>>> {
        self.unlock()?;
        let path = self.workspace_path();
        let sealed = match fs::read(&path) {
            Ok(sealed) => sealed,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        Ok(self
            .open_sealed(&sealed, b"workspace")
            .inspect_err(|err| {
                log::error!("unreadable workspace file: {err:#}");
                set_aside(&path);
            })
            .ok())
    }

    /// Moves `workspace.qe` aside after it decrypted cleanly but failed to parse.
    pub fn set_aside_workspace(&self) {
        set_aside(&self.workspace_path());
    }

    /// Saves the state and the workspace.
    pub fn save_state(&self, state: &[u8], workspace: &[u8]) -> Result<()> {
        let seq = self.state_writes.issued.fetch_add(1, Ordering::Relaxed) + 1;
        self.write_state(seq, state, workspace)
    }

    /// Like `save_state`, but keeps the fsync off the calling (main) thread.
    pub fn save_state_in_background(
        &self,
        state: Vec<u8>,
        workspace: Vec<u8>,
        cx: &App,
    ) -> Task<Result<()>> {
        let seq = self.state_writes.issued.fetch_add(1, Ordering::Relaxed) + 1;
        let store = self.clone();
        cx.background_spawn(async move { store.write_state(seq, &state, &workspace) })
    }

    fn write_state(&self, seq: u64, state: &[u8], workspace: &[u8]) -> Result<()> {
        let state = self.seal(state, b"state")?;
        let workspace = self.seal(workspace, b"workspace")?;
        let mut written = self.state_writes.written.lock().unwrap();
        if seq <= *written {
            return Ok(());
        }
        write_atomic(&self.workspace_path(), &workspace)?;
        write_atomic(&self.state_path(), &state)?;
        *written = seq;
        Ok(())
    }

    /// A document's contents; `None` if it doesn't exist.
    pub fn read_doc(&self, id: TabId) -> Result<Option<Vec<u8>>> {
        let sealed = {
            let _guard = self.doc_moves.read().unwrap();
            let path = self.existing_doc_path(id);
            if !path.is_file() {
                return Ok(None);
            }
            match fs::read(&path) {
                Ok(sealed) => sealed,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            }
        };
        Ok(Some(self.open_sealed(&sealed, &doc_aad(id))?))
    }

    #[cfg(test)]
    pub fn doc_is_empty(&self, id: TabId) -> bool {
        let _guard = self.doc_moves.read().unwrap();
        !self.doc_path(id).is_file() && !self.archive_path(id).is_file()
    }

    pub fn write_doc(&self, id: TabId, bytes: &[u8]) -> Result<()> {
        let sealed = self.seal(bytes, &doc_aad(id))?;
        let tmp = write_temp_synced(&self.root.join(format!("doc-{id}.qe")), &sealed)?;
        let result = {
            let _guard = self.doc_moves.write().unwrap();
            fs::rename(&tmp, self.existing_doc_path(id))
        };
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    /// Every stored document, live and archived (deduplicated if both exist).
    pub fn doc_ids(&self) -> Result<Vec<TabId>> {
        let mut seen = std::collections::HashSet::new();
        let mut ids = Vec::new();
        for (id, _) in self.doc_files()? {
            if seen.insert(id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn doc_files(&self) -> Result<Vec<(TabId, PathBuf)>> {
        let _guard = self.doc_moves.read().unwrap();
        let mut files = Vec::new();
        for dir in ["docs", "archive"] {
            for entry in fs::read_dir(self.root.join(dir))? {
                let path = entry?.path();
                if !path.is_file() {
                    continue;
                }
                if let Some(id) = path
                    .extension()
                    .filter(|ext| *ext == "qe")
                    .and(path.file_stem())
                    .and_then(|stem| {
                        let s = stem.to_str()?;
                        let id = s.parse::<TabId>().ok()?;
                        (id != 0 && s == id.to_string()).then_some(id)
                    })
                {
                    files.push((id, path));
                }
            }
        }
        Ok(files)
    }

    /// Rewrites every document, live and archived, through `convert`, which returns
    /// `None` to leave one as it is. Unreadable individual files are logged and skipped
    /// so a single corrupt note doesn't prevent startup.
    pub fn convert_docs(&self, convert: impl Fn(&[u8]) -> Result<Option<Vec<u8>>>) -> Result<()> {
        self.unlock()?;
        for (id, path) in self.doc_files()? {
            let aad = doc_aad(id);
            let result = fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|sealed| self.open_sealed(&sealed, &aad))
                .and_then(|bytes| convert(&bytes))
                .and_then(|converted| match converted {
                    Some(bytes) => write_atomic(&path, &self.seal(&bytes, &aad)?),
                    None => Ok(()),
                });
            if let Err(err) = result {
                log::error!("converting document {id}: {err:#}");
            }
        }
        Ok(())
    }

    /// What has been synced so far; `None` if nothing or unreadable.
    pub fn read_sync_state(&self) -> Option<Vec<u8>> {
        let sealed = fs::read(self.sync_path()).ok()?;
        self.open_sealed(&sealed, b"sync")
            .inspect_err(|err| log::error!("unreadable sync state: {err:#}"))
            .ok()
    }

    pub fn write_sync_state(&self, bytes: &[u8]) -> Result<()> {
        write_atomic(&self.sync_path(), &self.seal(bytes, b"sync")?)
    }

    pub fn delete_sync_state(&self) {
        let _ = fs::remove_file(self.sync_path());
    }

    pub fn sync_code(&self) -> Result<Option<String>> {
        keychain::sync_code(&self.keychain_suffix)
    }

    pub fn set_sync_code(&self, code: &str) -> Result<()> {
        keychain::set_sync_code(&self.keychain_suffix, code)
    }

    pub fn archive_doc(&self, id: TabId) -> Result<()> {
        let _guard = self.doc_moves.write().unwrap();
        let from = self.doc_path(id);
        if from.is_file()
            && let Err(err) = fs::rename(&from, self.archive_path(id))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
        Ok(())
    }

    pub fn unarchive_doc(&self, id: TabId) -> Result<()> {
        let _guard = self.doc_moves.write().unwrap();
        let from = self.archive_path(id);
        let to = self.doc_path(id);
        if from.is_file() {
            let result = if to.is_file() {
                fs::remove_file(&from)
            } else {
                fs::rename(&from, &to)
            };
            if let Err(err) = result
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(err.into());
            }
        }
        Ok(())
    }

    pub fn delete_doc(&self, id: TabId) {
        let _guard = self.doc_moves.write().unwrap();
        let _ = fs::remove_file(self.doc_path(id));
        let _ = fs::remove_file(self.archive_path(id));
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        seal_with(self.cipher()?, plaintext, aad)
    }

    fn open_sealed(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        open_with(self.cipher()?, sealed, aad)
    }
}

/// `MAGIC || nonce || ciphertext`, authenticated together with `aad` so a file
/// can't be passed off as another one.
pub fn seal_with(cipher: &XChaCha20Poly1305, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| anyhow!("no randomness: {err}"))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok([MAGIC.as_slice(), &nonce, &ciphertext].concat())
}

pub fn open_with(cipher: &XChaCha20Poly1305, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let rest = sealed
        .strip_prefix(MAGIC.as_slice())
        .filter(|rest| rest.len() >= NONCE_LEN)
        .ok_or_else(|| anyhow!("not encrypted by QuickEdit"))?;
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("decryption failed (wrong key or damaged data)"))
}

fn doc_aad(id: TabId) -> Vec<u8> {
    format!("doc:{id}").into_bytes()
}

/// Keeps an unreadable file around instead of overwriting it.
fn set_aside(path: &Path) {
    let ts = now();
    let mut target = path.with_extension(format!("unreadable-{ts}"));
    let mut suffix = 1u64;
    while target.exists() {
        target = path.with_extension(format!("unreadable-{ts}-{suffix}"));
        suffix += 1;
    }
    let _ = fs::rename(path, target);
}

fn write_temp_synced(base: &Path, bytes: &[u8]) -> Result<PathBuf> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = base.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = File::create(&tmp).with_context(|| format!("creating {tmp:?}"))?;
        file.write_all(bytes)?;
        file.sync_data()?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(tmp)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = write_temp_synced(path, bytes)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn default_data_dir() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME not set"))?;
        Ok(PathBuf::from(home).join("Library/Application Support/QuickEdit"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                return Ok(path.join("quick-edit"));
            }
        }
        let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME not set"))?;
        Ok(PathBuf::from(home).join(".local/share/quick-edit"))
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The platform secret store (macOS Keychain / Linux Secret Service).
mod keychain {
    use anyhow::{Result, anyhow};

    const SERVICE: &str = "app.quickedit.QuickEdit";
    const KEY_ACCOUNT: &str = "encryption-key";
    const SYNC_ACCOUNT: &str = "sync-code";

    pub fn sync_code(suffix: &str) -> Result<Option<String>> {
        backend::find(&format!("{SYNC_ACCOUNT}{suffix}"))?
            .map(|bytes| Ok(String::from_utf8(bytes)?))
            .transpose()
    }

    pub fn set_sync_code(suffix: &str, code: &str) -> Result<()> {
        backend::store(&format!("{SYNC_ACCOUNT}{suffix}"), code.as_bytes())
    }

    /// The key that encrypts every note, created on first use.
    pub fn notes_key(suffix: &str) -> Result<[u8; 32]> {
        let account = format!("{KEY_ACCOUNT}{suffix}");
        if let Some(bytes) = backend::find(&account)? {
            return bytes
                .try_into()
                .map_err(|_| anyhow!("the keychain item doesn't hold a 256-bit key"));
        }
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|err| anyhow!("no randomness: {err}"))?;
        backend::store(&account, &key)?;
        Ok(key)
    }

    #[cfg(target_os = "macos")]
    mod backend {
        use anyhow::{Result, anyhow};
        use core_foundation::{
            base::{CFType, TCFType},
            boolean::CFBoolean,
            data::CFData,
            dictionary::CFDictionary,
            string::CFString,
        };
        use security_framework_sys::{
            base::{errSecDuplicateItem, errSecItemNotFound},
            item::{
                kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword,
                kSecReturnData, kSecValueData,
            },
            keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemUpdate},
        };

        fn query(pairs: &[(CFString, CFType)]) -> CFDictionary<CFString, CFType> {
            CFDictionary::from_CFType_pairs(pairs)
        }

        fn item_query(account: &str) -> Vec<(CFString, CFType)> {
            unsafe {
                vec![
                    (
                        CFString::wrap_under_get_rule(kSecClass),
                        CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
                    ),
                    (
                        CFString::wrap_under_get_rule(kSecAttrService),
                        CFString::new(super::SERVICE).into_CFType(),
                    ),
                    (
                        CFString::wrap_under_get_rule(kSecAttrAccount),
                        CFString::new(account).into_CFType(),
                    ),
                ]
            }
        }

        pub fn find(account: &str) -> Result<Option<Vec<u8>>> {
            let mut pairs = item_query(account);
            pairs.push(unsafe {
                (
                    CFString::wrap_under_get_rule(kSecReturnData),
                    CFBoolean::true_value().into_CFType(),
                )
            });
            let mut result = std::ptr::null();
            let status =
                unsafe { SecItemCopyMatching(query(&pairs).as_concrete_TypeRef(), &mut result) };
            match status {
                0 if !result.is_null() => Ok(Some(
                    unsafe { CFData::wrap_under_create_rule(result.cast()) }.to_vec(),
                )),
                0 => Err(anyhow!("keychain returned empty data")),
                s if s == errSecItemNotFound => Ok(None),
                s => Err(anyhow!("keychain error {s}")),
            }
        }

        pub fn store(account: &str, data: &[u8]) -> Result<()> {
            let search = query(&item_query(account));
            let update = query(&[unsafe {
                (
                    CFString::wrap_under_get_rule(kSecValueData),
                    CFData::from_buffer(data).into_CFType(),
                )
            }]);
            match unsafe { SecItemUpdate(search.as_concrete_TypeRef(), update.as_concrete_TypeRef()) }
            {
                0 => return Ok(()),
                s if s == errSecItemNotFound => {}
                status => return Err(anyhow!("storing in the keychain failed ({status})")),
            }
            let mut pairs = item_query(account);
            pairs.push(unsafe {
                (
                    CFString::wrap_under_get_rule(kSecValueData),
                    CFData::from_buffer(data).into_CFType(),
                )
            });
            match unsafe { SecItemAdd(query(&pairs).as_concrete_TypeRef(), std::ptr::null_mut()) } {
                0 => Ok(()),
                s if s == errSecDuplicateItem => {
                    match unsafe {
                        SecItemUpdate(search.as_concrete_TypeRef(), update.as_concrete_TypeRef())
                    } {
                        0 => Ok(()),
                        status => Err(anyhow!("storing in the keychain failed ({status})")),
                    }
                }
                status => Err(anyhow!("storing in the keychain failed ({status})")),
            }
        }
    }

    #[cfg(target_os = "linux")]
    mod backend {
        use anyhow::{Context as _, Result};
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        pub fn find(account: &str) -> Result<Option<Vec<u8>>> {
            futures::executor::block_on(async {
                let keyring = oo7::Keyring::new()
                    .await
                    .context("connecting to Secret Service keyring")?;
                keyring.unlock().await.context("unlocking keyring")?;
                let items = keyring
                    .search_items(&[("service", super::SERVICE), ("account", account)])
                    .await
                    .context("searching keyring")?;
                let Some(item) = items.into_iter().next() else {
                    return Ok(None);
                };
                item.unlock().await.context("unlocking keyring item")?;
                let secret = item.secret().await.context("reading keyring item")?;
                let bytes = URL_SAFE_NO_PAD
                    .decode(secret.as_bytes())
                    .context("decoding keyring item")?;
                Ok(Some(bytes))
            })
        }

        pub fn store(account: &str, data: &[u8]) -> Result<()> {
            // Encode as ASCII text: some Secret Service backends (e.g. KeePassXC,
            // KWallet) treat secrets as UTF-8 strings and corrupt raw binary bytes.
            let encoded = oo7::Secret::text(URL_SAFE_NO_PAD.encode(data));
            futures::executor::block_on(async {
                let keyring = oo7::Keyring::new()
                    .await
                    .context("connecting to Secret Service keyring")?;
                keyring.unlock().await.context("unlocking keyring")?;
                let label = format!("QuickEdit ({account})");
                keyring
                    .create_item(
                        &label,
                        &[("service", super::SERVICE), ("account", account)],
                        encoded,
                        true,
                    )
                    .await
                    .context("storing item in keyring")?;
                Ok(())
            })
        }
    }
}
