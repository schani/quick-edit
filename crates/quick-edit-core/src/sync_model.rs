//! Platform-agnostic sync state, status, version-range bookkeeping, and secret vault format.

use anyhow::Result;
use loro::{VersionRange, VersionVector};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    bucket::{DocKey, Seen},
    crypto::{open_vault, seal_vault},
};

/// What has been synced, kept across launches.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SyncState {
    /// The bucket this is about; another one starts over.
    pub bucket: String,
    pub device: u64,
    /// Bucket epoch last observed (`0` for buckets predating epochs or before first head).
    #[serde(default)]
    pub epoch: u64,
    /// The newest batch of each other device that has been merged.
    pub seen: Seen,
    /// This device's newest batch in the bucket.
    pub uploaded: u64,
    /// The version of each document the bucket is known to have.
    pub known: Vec<(DocKey, Vec<u8>)>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum SyncStatus {
    Connecting,
    UpToDate,
    /// How many documents have changes the bucket doesn't have yet.
    Uploading(usize),
    Offline(usize),
    Failed(String),
}

/// Advances `vv` by the ranges in `range` that connect contiguously to `vv`
/// (`start <= current < end`). Returns `true` if any non-empty range had a causal
/// gap (`start > current`), indicating the bucket is missing `[current..start)`
/// that this device already has locally and should upload to heal the bucket.
pub fn record_received_range(vv: &mut VersionVector, range: &VersionRange) -> bool {
    let mut has_gap = false;
    for (&peer, &(start, end)) in range.iter() {
        if start < 0 || end <= start {
            continue;
        }
        let current = vv.get(&peer).copied().unwrap_or(0);
        if start > current {
            has_gap = true;
        } else if current < end {
            vv.insert(peer, end);
        }
    }
    has_gap
}

/// Secret vault stored encrypted in IndexedDB on the iOS PWA, wrapped under the
/// 32-byte WebAuthn PRF key derived via Face ID / Touch ID.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    pub local_key: [u8; 32],
    pub sync_code: Option<String>,
}

impl VaultPayload {
    pub fn seal(&self, wrapping_key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut json = serde_json::to_vec(self)?;
        let result = seal_vault(wrapping_key, &json);
        json.zeroize();
        result
    }

    pub fn open(wrapping_key: &[u8; 32], sealed: &[u8]) -> Result<Self> {
        let mut json = open_vault(wrapping_key, sealed)?;
        let parsed = serde_json::from_slice(&json);
        json.zeroize();
        Ok(parsed?)
    }
}
