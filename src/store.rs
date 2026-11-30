//! Storage layer: the app's private on-disk files, encrypted with a key kept in the
//! platform keychain.

use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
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
    state_writes: Arc<StateWrites>,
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

impl Store {
    pub fn open() -> Result<(Self, InstanceLock)> {
        let fetch = std::thread::spawn(keychain::notes_key);
        let root = match std::env::var_os("QUICK_EDIT_DATA_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => {
                let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME not set"))?;
                PathBuf::from(home).join("Library/Application Support/QuickEdit")
            }
        };
        fs::create_dir_all(root.join("docs"))?;
        fs::create_dir_all(root.join("archive"))?;
        let lock = File::create(root.join("lock"))?;
        lock.try_lock()
            .map_err(|_| anyhow!("QuickEdit is already running"))?;
        let store = Self {
            root,
            state_writes: Arc::default(),
            key: Arc::new(KeyCell {
                fetch: Mutex::new(Some(fetch)),
                cipher: OnceLock::new(),
            }),
        };
        Ok((store, InstanceLock(lock)))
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

    fn doc_path(&self, id: TabId) -> PathBuf {
        self.root.join("docs").join(format!("{id}.qe"))
    }

    fn archive_path(&self, id: TabId) -> PathBuf {
        self.root.join("archive").join(format!("{id}.qe"))
    }

    /// Fails only if the key or a pending migration of old data is unavailable,
    /// in which case starting up (and saving over things) would lose data.
    pub fn load_state(&self) -> Result<State> {
        self.unlock()?;
        legacy::migrate(self).context("migrating unencrypted data")?;
        let path = self.state_path();
        let Ok(sealed) = fs::read(&path) else {
            return Ok(fresh_state());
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
                let _ = fs::rename(&path, path.with_extension(format!("unreadable-{}", now())));
                fresh_state()
            }
        })
    }

    pub fn save_state(&self, bytes: &[u8]) -> Result<()> {
        let seq = self.state_writes.issued.fetch_add(1, Ordering::Relaxed) + 1;
        self.write_state(seq, bytes)
    }

    /// Like `save_state`, but keeps the fsync off the calling (main) thread.
    pub fn save_state_in_background(&self, bytes: Vec<u8>, cx: &App) -> Task<Result<()>> {
        let seq = self.state_writes.issued.fetch_add(1, Ordering::Relaxed) + 1;
        let store = self.clone();
        cx.background_spawn(async move { store.write_state(seq, &bytes) })
    }

    fn write_state(&self, seq: u64, bytes: &[u8]) -> Result<()> {
        let sealed = self.seal(bytes, b"state")?;
        let mut written = self.state_writes.written.lock().unwrap();
        if seq <= *written {
            return Ok(());
        }
        write_atomic(&self.state_path(), &sealed)?;
        *written = seq;
        Ok(())
    }

    /// A document's text; empty if it doesn't exist.
    pub fn read_doc(&self, id: TabId) -> Result<String> {
        match fs::read(self.doc_path(id)) {
            Ok(sealed) => Ok(String::from_utf8(self.open_sealed(&sealed, &doc_aad(id))?)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(err.into()),
        }
    }

    pub fn doc_is_empty(&self, id: TabId) -> bool {
        !self.doc_path(id).exists()
    }

    /// Writes a document; an empty one is just removed.
    pub fn write_doc(&self, id: TabId, text: &str) -> Result<()> {
        if text.is_empty() {
            self.delete_doc(id);
            return Ok(());
        }
        write_atomic(
            &self.doc_path(id),
            &self.seal(text.as_bytes(), &doc_aad(id))?,
        )
    }

    pub fn archive_doc(&self, id: TabId) -> Result<()> {
        let from = self.doc_path(id);
        if from.exists() {
            fs::rename(&from, self.archive_path(id))?;
        }
        Ok(())
    }

    pub fn delete_doc(&self, id: TabId) {
        let _ = fs::remove_file(self.doc_path(id));
    }

    /// `MAGIC || nonce || ciphertext`, authenticated together with `aad` so a file
    /// can't be passed off as another one.
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|err| anyhow!("no randomness: {err}"))?;
        let ciphertext = self
            .cipher()?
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

    fn open_sealed(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let rest = sealed
            .strip_prefix(MAGIC.as_slice())
            .filter(|rest| rest.len() >= NONCE_LEN)
            .ok_or_else(|| anyhow!("not an encrypted QuickEdit file"))?;
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        self.cipher()?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("decryption failed (wrong key or damaged file)"))
    }
}

fn doc_aad(id: TabId) -> Vec<u8> {
    format!("doc:{id}").into_bytes()
}

/// Fresh ids start from the clock rather than 0 so they don't collide with
/// documents left behind by an earlier state.
fn fresh_state() -> State {
    State {
        next_id: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64),
        ..State::default()
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp).with_context(|| format!("creating {tmp:?}"))?;
    file.write_all(bytes)?;
    file.sync_data()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The macOS Keychain, queried directly because older versions stored items with
/// only a class, server and account, which the convenience APIs can't match.
mod keychain {
    use anyhow::{Result, anyhow};
    use core_foundation::{
        base::{CFType, TCFType},
        boolean::CFBoolean,
        data::CFData,
        dictionary::CFDictionary,
        string::CFString,
    };
    use security_framework_sys::{
        base::errSecItemNotFound,
        item::{
            kSecAttrAccount, kSecAttrServer, kSecAttrService, kSecClass, kSecClassGenericPassword,
            kSecClassInternetPassword, kSecReturnData, kSecValueData,
        },
        keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
    };

    const SERVICE: &str = "app.quickedit.QuickEdit";
    const KEY_ACCOUNT: &str = "encryption-key";

    fn query(pairs: &[(CFString, CFType)]) -> CFDictionary<CFString, CFType> {
        CFDictionary::from_CFType_pairs(pairs)
    }

    fn key_query() -> Vec<(CFString, CFType)> {
        unsafe {
            vec![
                (
                    CFString::wrap_under_get_rule(kSecClass),
                    CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
                ),
                (
                    CFString::wrap_under_get_rule(kSecAttrService),
                    CFString::new(SERVICE).into_CFType(),
                ),
                (
                    CFString::wrap_under_get_rule(kSecAttrAccount),
                    CFString::new(KEY_ACCOUNT).into_CFType(),
                ),
            ]
        }
    }

    fn internet_query(server: &str) -> Vec<(CFString, CFType)> {
        unsafe {
            vec![
                (
                    CFString::wrap_under_get_rule(kSecClass),
                    CFString::wrap_under_get_rule(kSecClassInternetPassword).into_CFType(),
                ),
                (
                    CFString::wrap_under_get_rule(kSecAttrServer),
                    CFString::new(server).into_CFType(),
                ),
            ]
        }
    }

    /// The item's data, `None` if there is no such item.
    fn find(mut pairs: Vec<(CFString, CFType)>) -> Result<Option<Vec<u8>>> {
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
            0 => Ok(Some(
                unsafe { CFData::wrap_under_create_rule(result.cast()) }.to_vec(),
            )),
            s if s == errSecItemNotFound => Ok(None),
            s => Err(anyhow!("keychain error {s}")),
        }
    }

    fn delete(pairs: Vec<(CFString, CFType)>) -> Result<()> {
        match unsafe { SecItemDelete(query(&pairs).as_concrete_TypeRef()) } {
            0 => Ok(()),
            s if s == errSecItemNotFound => Ok(()),
            s => Err(anyhow!("keychain error {s}")),
        }
    }

    /// The key that encrypts every note, created on first use.
    pub fn notes_key() -> Result<[u8; 32]> {
        if let Some(bytes) = find(key_query())? {
            return bytes
                .try_into()
                .map_err(|_| anyhow!("the keychain item doesn't hold a 256-bit key"));
        }
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|err| anyhow!("no randomness: {err}"))?;
        let mut pairs = key_query();
        pairs.push(unsafe {
            (
                CFString::wrap_under_get_rule(kSecValueData),
                CFData::from_buffer(&key).into_CFType(),
            )
        });
        let status =
            unsafe { SecItemAdd(query(&pairs).as_concrete_TypeRef(), std::ptr::null_mut()) };
        if status != 0 {
            return Err(anyhow!(
                "storing a new key in the keychain failed ({status})"
            ));
        }
        Ok(key)
    }

    pub fn find_internet_password(server: &str) -> Result<Option<Vec<u8>>> {
        find(internet_query(server))
    }

    pub fn delete_internet_password(server: &str) -> Result<()> {
        delete(internet_query(server))
    }
}

/// One-time conversion of data from versions that stored notes as plain text files
/// and secrets as one keychain item each.
mod legacy {
    use serde_json::Value;

    use super::*;

    /// Ids of secrets, each with whether it's archived.
    fn secret_ids(value: &Value) -> Vec<(u64, bool)> {
        let list = |key: &str| value[key].as_array().cloned().unwrap_or_default();
        let live = list("windows")
            .into_iter()
            .filter(|w| w["kind"] == "Secrets")
            .flat_map(|w| w["tabs"].as_array().cloned().unwrap_or_default())
            .filter_map(|t| t["id"].as_u64())
            .map(|id| (id, false));
        let archived = list("archived")
            .into_iter()
            .filter(|t| t["kind"] == "Secrets")
            .filter_map(|t| t["id"].as_u64())
            .map(|id| (id, true));
        live.chain(archived).collect()
    }

    fn server(id: u64, archived: bool) -> String {
        if archived {
            format!("quick-edit://archive/{id}")
        } else {
            format!("quick-edit://secret/{id}")
        }
    }

    pub fn migrate(store: &Store) -> Result<()> {
        let old_state = store.root.join("state.json");
        let Ok(bytes) = fs::read(&old_state) else {
            return Ok(());
        };
        let value: Value = serde_json::from_slice(&bytes)?;

        // Encrypt everything first; only then remove the plaintext originals.
        if !store.state_path().exists() {
            for dir in ["docs", "archive"] {
                for entry in fs::read_dir(store.root.join(dir))? {
                    let path = entry?.path();
                    let Some(id) = txt_id(&path) else { continue };
                    let text = fs::read_to_string(&path)?;
                    store.write_sealed_doc(dir, id, &text)?;
                }
            }
            for (id, archived) in secret_ids(&value) {
                let Some(bytes) = keychain::find_internet_password(&server(id, archived))? else {
                    continue;
                };
                let dir = if archived { "archive" } else { "docs" };
                store.write_sealed_doc(dir, id, &String::from_utf8(bytes)?)?;
            }
            store.save_state(&bytes)?;
        }

        for (id, archived) in secret_ids(&value) {
            keychain::delete_internet_password(&server(id, archived))?;
        }
        for dir in ["docs", "archive"] {
            for entry in fs::read_dir(store.root.join(dir))? {
                let path = entry?.path();
                if txt_id(&path).is_some() {
                    fs::remove_file(&path)?;
                }
            }
        }
        fs::remove_file(&old_state)?;
        log::info!("migrated notes to encrypted storage");
        Ok(())
    }

    fn txt_id(path: &Path) -> Option<u64> {
        (path.extension()? == "txt").then_some(())?;
        path.file_stem()?.to_str()?.parse().ok()
    }

    impl Store {
        fn write_sealed_doc(&self, dir: &str, id: u64, text: &str) -> Result<()> {
            if text.is_empty() {
                return Ok(());
            }
            let path = self.root.join(dir).join(format!("{id}.qe"));
            write_atomic(&path, &self.seal(text.as_bytes(), &doc_aad(id))?)
        }
    }
}
