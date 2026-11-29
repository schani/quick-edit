//! Storage layer: the app's private on-disk files and the platform keychain.

use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, anyhow};
use gpui::{App, AppContext as _, Task};

use crate::state::{State, TabId};

const KEYCHAIN_USER: &str = "QuickEdit";

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    state_writes: Arc<StateWrites>,
}

/// Orders `state.json` writes that may finish out of order on background threads.
#[derive(Default)]
struct StateWrites {
    issued: AtomicU64,
    /// Sequence number of the newest state on disk.
    written: Mutex<u64>,
}

/// Held for the lifetime of the process so a second instance can't clobber state.
pub struct InstanceLock(#[allow(dead_code)] File);

impl Store {
    pub fn open() -> Result<(Self, InstanceLock)> {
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
        };
        Ok((store, InstanceLock(lock)))
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    fn doc_path(&self, id: TabId) -> PathBuf {
        self.root.join("docs").join(format!("{id}.txt"))
    }

    pub fn load_state(&self) -> State {
        let path = self.state_path();
        let Ok(bytes) = fs::read(&path) else {
            return fresh_state();
        };
        match serde_json::from_slice::<State>(&bytes) {
            Ok(mut state) => {
                state.normalize();
                state
            }
            Err(err) => {
                log::error!("corrupt state file, starting fresh: {err}");
                let _ = fs::rename(&path, path.with_extension(format!("corrupt-{}", now())));
                fresh_state()
            }
        }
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
        let mut written = self.state_writes.written.lock().unwrap();
        if seq <= *written {
            return Ok(());
        }
        write_atomic(&self.state_path(), bytes)?;
        *written = seq;
        Ok(())
    }

    pub fn read_doc(&self, id: TabId) -> String {
        fs::read_to_string(self.doc_path(id)).unwrap_or_default()
    }

    pub fn doc_is_empty(&self, id: TabId) -> bool {
        fs::metadata(self.doc_path(id)).map_or(true, |m| m.len() == 0)
    }

    pub fn write_doc(&self, id: TabId, text: &str) -> Result<()> {
        write_atomic(&self.doc_path(id), text.as_bytes())
    }

    pub fn archive_doc(&self, id: TabId) -> Result<()> {
        let from = self.doc_path(id);
        if from.exists() {
            fs::rename(&from, self.root.join("archive").join(format!("{id}.txt")))?;
        }
        Ok(())
    }

    pub fn delete_doc(&self, id: TabId) {
        let _ = fs::remove_file(self.doc_path(id));
    }
}

/// Ids double as keychain item names, so a fresh state starts from the clock
/// rather than 0 to avoid colliding with items left by earlier state.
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

/// Secret documents live in the platform keychain (macOS Keychain, Windows
/// Credential Manager, Secret Service on Linux), one item per tab.
pub mod secrets {
    use super::*;

    fn live_key(id: TabId) -> String {
        format!("quick-edit://secret/{id}")
    }

    fn archive_key(id: TabId) -> String {
        format!("quick-edit://archive/{id}")
    }

    pub fn read(id: TabId, cx: &App) -> Task<Result<String>> {
        let task = cx.read_credentials(&live_key(id));
        cx.background_spawn(async move {
            Ok(match task.await? {
                Some((_, bytes)) => String::from_utf8(bytes)?,
                None => String::new(),
            })
        })
    }

    pub fn write(id: TabId, text: &str, cx: &App) -> Task<Result<()>> {
        if text.is_empty() {
            cx.delete_credentials(&live_key(id))
        } else {
            cx.write_credentials(&live_key(id), KEYCHAIN_USER, text.as_bytes())
        }
    }

    pub fn delete(id: TabId, cx: &App) -> Task<Result<()>> {
        cx.delete_credentials(&live_key(id))
    }

    pub fn archive(id: TabId, text: &str, cx: &App) -> Task<Result<()>> {
        let write = if text.is_empty() {
            None
        } else {
            Some(cx.write_credentials(&archive_key(id), KEYCHAIN_USER, text.as_bytes()))
        };
        cx.spawn(async move |cx| {
            if let Some(write) = write {
                write.await?;
            }
            cx.update(|cx| cx.delete_credentials(&live_key(id))).await
        })
    }
}
