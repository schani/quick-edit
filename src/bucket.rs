//! Sync layer: exchanges encrypted batches of Loro updates with other devices through
//! an S3-compatible bucket, on a thread of its own. Knows nothing about what's in
//! the updates.
//!
//! Each device appends batches to `log/<device>/<n>`. `head` records every device's
//! newest batch and the latest snapshot, which covers the logs up to some batch per
//! device so they can be deleted. `head` is only replaced conditionally (If-Match),
//! so concurrent writers can't lose each other's entries. Everything is sealed with
//! the sync key, bound to its object name.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::mpsc,
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use futures::channel::mpsc::UnboundedSender;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle, actions};
use serde::{Deserialize, Serialize};

use crate::store::{open_with, seal_with};

const CODE_PREFIX: &str = "qesync1.";
const FOREGROUND_POLL: Duration = Duration::from_secs(2);
const BACKGROUND_POLL: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(5);
/// Batches since the last snapshot after which a new one is asked for.
const SNAPSHOT_AFTER: u64 = 50;
const SIGNATURE_LIFETIME: Duration = Duration::from_secs(600);

/// Everything a device needs to sync: where the bucket is, credentials for it, and
/// the key everything in it is encrypted with.
#[derive(Serialize, Deserialize, Clone)]
pub struct SyncCode {
    pub endpoint: String,
    pub bucket: String,
    /// Where in the bucket everything goes, so one bucket can hold several.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    key_id: String,
    secret: String,
    key: String,
}

impl SyncCode {
    pub fn parse(code: &str) -> Result<Self> {
        let json = code
            .trim()
            .strip_prefix(CODE_PREFIX)
            .ok_or_else(|| anyhow!("not a QuickEdit sync code"))?;
        let code: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(json)?)?;
        code.key()?;
        code.bucket()?;
        Ok(code)
    }

    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("serializable");
        format!("{CODE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    fn key(&self) -> Result<[u8; 32]> {
        URL_SAFE_NO_PAD
            .decode(&self.key)?
            .try_into()
            .map_err(|_| anyhow!("the sync key isn't 256 bits"))
    }

    fn bucket(&self) -> Result<Bucket> {
        if self.bucket.trim().is_empty()
            || matches!(self.bucket.as_str(), "." | "..")
            || self
                .bucket
                .chars()
                .any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
        {
            bail!("invalid sync bucket name");
        }
        if self.prefix.contains('\\')
            || self.prefix.chars().any(char::is_control)
            || self.prefix.split('/').any(|s| matches!(s, "." | ".."))
        {
            bail!("invalid sync prefix");
        }
        if self.key_id.chars().any(char::is_control) || self.secret.chars().any(char::is_control) {
            bail!("invalid sync credentials");
        }
        if self
            .endpoint
            .chars()
            .any(|c| matches!(c, '?' | '#' | '\\') || c.is_whitespace() || c.is_control())
        {
            bail!(
                "sync endpoint must not include a query, fragment, backslash, whitespace, or control characters"
            );
        }
        let uri: ureq::http::Uri = self.endpoint.parse().context("sync endpoint")?;
        if uri.authority().is_none_or(|a| a.as_str().contains('@')) {
            bail!("sync endpoint must be an http(s) URL without credentials");
        }
        let endpoint = self.endpoint.parse().context("sync endpoint")?;
        let bucket = Bucket::new(endpoint, UrlStyle::Path, self.bucket.clone(), "auto")?;
        if !matches!(bucket.base_url().scheme(), "http" | "https")
            || bucket.base_url().host().is_none()
        {
            bail!("sync endpoint must be an http(s) URL");
        }
        Ok(bucket)
    }

    pub fn bucket_id(&self) -> Result<String> {
        let cipher = XChaCha20Poly1305::new(&self.key()?.into());
        let mut aad = Vec::from(b"quickedit-bucket-id-v1".as_slice());
        for field in [&self.endpoint, &self.bucket, &self.prefix] {
            aad.extend((field.len() as u64).to_le_bytes());
            aad.extend(field.as_bytes());
        }
        let tag = cipher
            .encrypt(
                XNonce::from_slice(&[0u8; 24]),
                Payload {
                    msg: b"",
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("computing bucket id failed"))?;
        Ok(URL_SAFE_NO_PAD.encode(tag))
    }

    #[cfg(test)]
    pub fn for_test(endpoint: String, bucket: String, prefix: String, key: [u8; 32]) -> Self {
        Self {
            endpoint,
            bucket,
            prefix,
            key_id: "test-key".into(),
            secret: "test-secret".into(),
            key: URL_SAFE_NO_PAD.encode(key),
        }
    }
}

/// Which document an update belongs to.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DocKey {
    Workspace,
    Note(u64),
}

/// Updates (or snapshots) for any number of documents.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Batch(pub Vec<(DocKey, Vec<u8>)>);

impl Batch {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, bytes) in &self.0 {
            let (tag, id) = match key {
                DocKey::Workspace => (0u8, 0),
                DocKey::Note(id) => (1, *id),
            };
            out.push(tag);
            out.extend(id.to_le_bytes());
            out.extend((bytes.len() as u64).to_le_bytes());
            out.extend(bytes);
        }
        out
    }

    pub(crate) fn decode(mut bytes: &[u8]) -> Result<Self> {
        let mut entries = Vec::new();
        while let [tag, rest @ ..] = bytes {
            let (id, rest) = take_u64(rest)?;
            let (len, rest) = take_u64(rest)?;
            let len = usize::try_from(len)?;
            if rest.len() < len {
                bail!("truncated batch");
            }
            let key = match tag {
                0 => DocKey::Workspace,
                1 => DocKey::Note(id),
                _ => bail!("unknown document kind {tag}"),
            };
            entries.push((key, rest[..len].to_vec()));
            bytes = &rest[len..];
        }
        Ok(Self(entries))
    }
}

fn take_u64(bytes: &[u8]) -> Result<(u64, &[u8])> {
    let (n, rest) = bytes
        .split_first_chunk::<8>()
        .ok_or_else(|| anyhow!("truncated batch"))?;
    Ok((u64::from_le_bytes(*n), rest))
}

/// The newest batch seen from each device.
pub type Seen = BTreeMap<u64, u64>;

pub enum Command {
    Upload {
        batch: Batch,
        generation: u64,
    },
    /// A snapshot of everything, which includes every device's batches up to `covers`
    /// in bucket `epoch`.
    Snapshot {
        batch: Batch,
        covers: Seen,
        epoch: u64,
        generation: u64,
    },
    /// Building a requested snapshot failed locally; allow future uploads to ask again.
    CancelSnapshot,
    /// Whether the app is in front, which polls more often.
    Active(bool),
}

pub enum Event {
    /// Other devices' batches, in order; `seen` is where they leave off, `epoch` is the
    /// bucket epoch observed (`0` when the bucket has no `head` or predates epochs), and
    /// `generation` increments whenever the worker detects a bucket wipe or rollback.
    Remote {
        batches: Vec<Batch>,
        seen: Seen,
        epoch: u64,
        generation: u64,
    },
    /// The oldest upload not yet confirmed is in the bucket as batch `seq` in `epoch`.
    Uploaded {
        seq: u64,
        epoch: u64,
    },
    /// The oldest unconfirmed upload was dropped because it belonged to a pre-wipe
    /// generation; a `Remote` event with a newer `generation` will follow (or already did).
    UploadDropped,
    WantSnapshot,
    Status(Status),
}

/// How the last attempt to reach the bucket went.
#[derive(Clone, PartialEq, Debug)]
pub enum Status {
    Reached,
    /// No answer, or a failure on the bucket's side, which may pass by itself.
    Unreachable,
    /// Why it failed in a way that won't pass by itself.
    Failed(String),
}

pub struct Sync {
    commands: mpsc::Sender<Command>,
}

impl Sync {
    pub fn start(
        code: &SyncCode,
        device: u64,
        seen: Seen,
        epoch: u64,
        uploaded: u64,
        events: UnboundedSender<Event>,
    ) -> Result<Self> {
        Self::start_inner(
            code,
            device,
            seen,
            epoch,
            uploaded,
            events,
            SNAPSHOT_AFTER,
            FOREGROUND_POLL,
            BACKGROUND_POLL,
            RETRY,
            Duration::from_secs(30),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_for_test(
        code: &SyncCode,
        device: u64,
        seen: Seen,
        epoch: u64,
        uploaded: u64,
        events: UnboundedSender<Event>,
        snapshot_after: u64,
        poll: Duration,
        retry: Duration,
        timeout: Duration,
    ) -> Result<Self> {
        Self::start_inner(
            code,
            device,
            seen,
            epoch,
            uploaded,
            events,
            snapshot_after,
            poll,
            poll,
            retry,
            timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        code: &SyncCode,
        device: u64,
        seen: Seen,
        epoch: u64,
        uploaded: u64,
        events: UnboundedSender<Event>,
        snapshot_after: u64,
        foreground_poll: Duration,
        background_poll: Duration,
        retry: Duration,
        timeout: Duration,
    ) -> Result<Self> {
        let remote = Remote::new_with_timeout(code, timeout)?;
        let mut seen = seen;
        seen.remove(&device);
        seen.retain(|_, n| *n > 0);
        let (commands, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("sync".into())
            .spawn(move || {
                Worker {
                    remote,
                    device,
                    seen,
                    epoch,
                    uploaded,
                    generation: 0,
                    head: None,
                    events,
                    pending: VecDeque::new(),
                    to_delete: VecDeque::new(),
                    pending_upload_n: None,
                    pending_snapshot: None,
                    snapshot_wanted: false,
                    snapshot_after,
                }
                .run(receiver, foreground_poll, background_poll, retry)
            })?;
        Ok(Self { commands })
    }

    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn fresh_epoch(previous: u64) -> Result<u64> {
    loop {
        let epoch = getrandom::u64()?;
        if epoch != 0 && epoch != previous {
            return Ok(epoch);
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub(crate) struct Head {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) epoch: u64,
    pub(crate) logs: Seen,
    pub(crate) snapshot: Option<Snapshot>,
}

impl Head {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let head: Self = serde_json::from_slice(bytes)?;
        if let Some(snapshot) = &head.snapshot
            && !is_valid_snapshot_key(&snapshot.key)
        {
            bail!("invalid snapshot key in head");
        }
        Ok(head)
    }

    fn device_seq(&self, device: u64) -> u64 {
        let log_n = self.logs.get(&device).copied().unwrap_or(0);
        let snap_n = self
            .snapshot
            .as_ref()
            .and_then(|s| s.covers.get(&device).copied())
            .unwrap_or(0);
        log_n.max(snap_n)
    }
}

fn is_valid_snapshot_key(key: &str) -> bool {
    let Some(name) = key.strip_prefix("snap/") else {
        return false;
    };
    !name.is_empty()
        && !matches!(name, "." | "..")
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct Snapshot {
    pub(crate) key: String,
    pub(crate) covers: Seen,
}

pub(crate) fn log_key(device: u64, n: u64) -> String {
    format!("log/{device:016x}/{n}")
}

/// Retry state for the `Command::Snapshot` at the front of `Worker::pending`.
struct PendingSnapshot {
    /// Object key chosen for this snapshot, reused across retries.
    key: String,
    /// Bucket epoch in which `key` was uploaded (`None` if not yet uploaded, or
    /// uploaded under legacy `epoch == 0` where we re-upload on retry).
    uploaded_epoch: Option<u64>,
    /// Whether an earlier `replace_head` returned an ambiguous error (may have committed).
    attempted: bool,
    /// Previous snapshot observed in `head` before that ambiguous `replace_head`.
    replaced: Option<Snapshot>,
}

enum UploadOutcome {
    Committed {
        seq: u64,
        epoch: u64,
        want_snapshot: bool,
    },
    /// The bucket was wiped or rolled back; this pre-wipe incremental delta was dropped
    /// instead of being published into the new bucket.
    Dropped,
}

/// An object queued for deletion, carrying enough provenance to avoid deleting live
/// post-wipe objects if a previous delete attempt failed and is retried later.
enum PendingDelete {
    /// A log covered by a committed snapshot; only safe while `head` stays in `epoch`
    /// and its snapshot still covers `seq`.
    CoveredLog { device: u64, seq: u64, epoch: u64 },
    /// An uncommitted upload log; only safe while `head` stays in `epoch` and
    /// `seq > head.device_seq(device)`.
    OrphanLog { device: u64, seq: u64, epoch: u64 },
    /// A superseded or uncommitted random snapshot key; never safe if active in `head`.
    Snapshot(String),
}

impl PendingDelete {
    fn key(&self) -> String {
        match self {
            Self::CoveredLog { device, seq, .. } | Self::OrphanLog { device, seq, .. } => {
                log_key(*device, *seq)
            }
            Self::Snapshot(key) => key.clone(),
        }
    }

    fn is_safe_against(&self, head: &Head, head_exists: bool) -> bool {
        match self {
            Self::CoveredLog { device, seq, epoch } => {
                head_exists
                    && (head.epoch == 0 || head.epoch == *epoch)
                    && head
                        .snapshot
                        .as_ref()
                        .and_then(|s| s.covers.get(device))
                        .copied()
                        .unwrap_or(0)
                        >= *seq
            }
            Self::OrphanLog { device, seq, epoch } => {
                (*epoch == 0 || head.epoch == 0 || head.epoch == *epoch)
                    && *seq > head.device_seq(*device)
            }
            Self::Snapshot(key) => {
                head.snapshot.as_ref().map(|s| s.key.as_str()) != Some(key.as_str())
            }
        }
    }
}

pub(crate) struct Worker {
    remote: Remote,
    device: u64,
    seen: Seen,
    /// Last bucket epoch observed (`0` before seeing a bucket with an epoch).
    epoch: u64,
    /// This device's newest committed batch in the current bucket generation.
    uploaded: u64,
    /// Incremented whenever `poll()` detects a bucket wipe or rollback; tags outgoing
    /// `Event::Remote` and incoming `Command::Upload`/`Command::Snapshot`.
    generation: u64,
    /// The last head read or written, with its ETag.
    head: Option<(Head, String)>,
    events: UnboundedSender<Event>,
    pending: VecDeque<Command>,
    /// Superseded logs and snapshots waiting to be deleted from the bucket.
    to_delete: VecDeque<PendingDelete>,
    /// Sequence number of the log object uploaded for the `Command::Upload` at the front
    /// of `pending`, kept across retries so a post-wipe retry cleans up higher orphans.
    pending_upload_n: Option<u64>,
    pending_snapshot: Option<PendingSnapshot>,
    snapshot_wanted: bool,
    snapshot_after: u64,
}

impl Worker {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_test(
        code: &SyncCode,
        device: u64,
        mut seen: Seen,
        epoch: u64,
        uploaded: u64,
        events: UnboundedSender<Event>,
        snapshot_after: u64,
        timeout: Duration,
    ) -> Result<Self> {
        seen.remove(&device);
        seen.retain(|_, n| *n > 0);
        Ok(Self {
            remote: Remote::new_with_timeout(code, timeout)?,
            device,
            seen,
            epoch,
            uploaded,
            generation: 0,
            head: None,
            events,
            pending: VecDeque::new(),
            to_delete: VecDeque::new(),
            pending_upload_n: None,
            pending_snapshot: None,
            snapshot_wanted: false,
            snapshot_after,
        })
    }

    fn has_synced_state(&self) -> bool {
        self.epoch != 0 || self.uploaded != 0 || !self.seen.is_empty()
    }

    /// True if `head` belongs to a different bucket epoch than the one we synced with.
    /// `head.epoch` is only assigned when creating a fresh `head` in an empty bucket,
    /// so transitioning from a synced legacy `epoch == 0` bucket to a non-zero `head.epoch`
    /// proves the bucket was wiped and recreated.
    fn epoch_changed(&self, head: &Head) -> bool {
        head.epoch != 0
            && ((self.epoch != 0 && head.epoch != self.epoch)
                || (self.epoch == 0 && self.has_synced_state()))
    }

    fn rolled_back_against(&self, head: &Head) -> bool {
        self.uploaded > head.device_seq(self.device)
            || self
                .seen
                .iter()
                .any(|(&device, &s)| s > head.device_seq(device))
    }

    #[cfg(test)]
    pub(crate) fn push_command(&mut self, command: Command) {
        self.pending.push_back(command);
    }

    #[cfg(test)]
    pub(crate) fn step_once(&mut self, status: &mut Option<Status>) -> Status {
        self.step(status)
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len() + self.to_delete.len()
    }

    fn run(
        mut self,
        commands: mpsc::Receiver<Command>,
        foreground_poll: Duration,
        background_poll: Duration,
        retry: Duration,
    ) {
        let mut active = true;
        let mut status = None;
        let mut wait = Duration::ZERO;
        loop {
            let mut next = commands.recv_timeout(wait);
            loop {
                match next {
                    Ok(Command::Active(now)) => active = now,
                    Ok(command) => self.pending.push_back(command),
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                next = commands.recv_timeout(Duration::ZERO);
            }
            let now = self.step(&mut status);
            wait = match (now, active) {
                (Status::Reached, true) => foreground_poll,
                (Status::Reached, false) => background_poll,
                _ => retry,
            };
        }
    }

    fn step(&mut self, status: &mut Option<Status>) -> Status {
        let result = self.flush().and_then(|()| self.poll());
        let now = match &result {
            Ok(()) => Status::Reached,
            Err(err) if transient(err) => Status::Unreachable,
            Err(err) => Status::Failed(format!("{err:#}")),
        };
        if status.as_ref() != Some(&now) {
            if let Err(err) = &result {
                log::warn!("sync: {err:#}");
            }
            *status = Some(now.clone());
            let _ = self.events.unbounded_send(Event::Status(now.clone()));
        }
        now
    }

    /// Sends queued uploads and snapshots, oldest first.
    fn flush(&mut self) -> Result<()> {
        self.drain_deletes(true)?;
        while let Some(command) = self.pending.front() {
            let mut stop_for_poll = false;
            match command {
                Command::Upload { batch, generation } => {
                    if *generation != self.generation {
                        let _ = self.events.unbounded_send(Event::UploadDropped);
                    } else {
                        match self.upload(batch.encode())? {
                            UploadOutcome::Committed {
                                seq,
                                epoch,
                                want_snapshot,
                            } => {
                                self.pending_upload_n = None;
                                self.uploaded = seq;
                                if self.epoch == 0 && epoch != 0 {
                                    self.epoch = epoch;
                                }
                                // Notify Uploaded before WantSnapshot so the model records `seq`
                                // in its `covers` map when building the snapshot.
                                let _ = self
                                    .events
                                    .unbounded_send(Event::Uploaded { seq, epoch });
                                if want_snapshot {
                                    self.snapshot_wanted = true;
                                    let _ = self.events.unbounded_send(Event::WantSnapshot);
                                }
                            }
                            UploadOutcome::Dropped => {
                                let _ = self.events.unbounded_send(Event::UploadDropped);
                                // Let `poll()` run immediately to advance `generation` and
                                // notify the model of the wipe before any more queued uploads.
                                stop_for_poll = true;
                            }
                        }
                    }
                }
                Command::Snapshot {
                    batch,
                    covers,
                    epoch,
                    generation,
                } => {
                    if *generation != self.generation {
                        if let Some(pending) = self.pending_snapshot.take() {
                            self.to_delete.push_back(PendingDelete::Snapshot(pending.key));
                        }
                        self.snapshot_wanted = false;
                    } else {
                        self.snapshot(batch.encode(), covers.clone(), *epoch)?;
                        self.pending_snapshot = None;
                        self.snapshot_wanted = false;
                    }
                }
                Command::CancelSnapshot => {
                    self.snapshot_wanted = false;
                }
                Command::Active(_) => {}
            }
            self.pending.pop_front();
            self.drain_deletes(false)?;
            if stop_for_poll {
                break;
            }
        }
        Ok(())
    }

    fn drain_deletes(&mut self, verify_head: bool) -> Result<()> {
        if self.to_delete.is_empty() {
            return Ok(());
        }
        if verify_head {
            let (head, etag) = self.refresh_head()?;
            let head_exists = etag.is_some();
            self.to_delete
                .retain(|item| item.is_safe_against(&head, head_exists));
        }
        while let Some(item) = self.to_delete.front() {
            self.remote.delete(&item.key())?;
            self.to_delete.pop_front();
        }
        Ok(())
    }

    fn queue_log_deletes(&mut self, device: u64, after: u64, up_to: u64, epoch: u64) {
        if after < up_to {
            for k in (after + 1)..=up_to {
                self.to_delete.push_back(PendingDelete::CoveredLog {
                    device,
                    seq: k,
                    epoch,
                });
            }
        }
    }

    fn head(&mut self) -> Result<(Head, Option<String>)> {
        if let Some((head, etag)) = &self.head {
            return Ok((head.clone(), Some(etag.clone())));
        }
        self.refresh_head()
    }

    fn refresh_head(&mut self) -> Result<(Head, Option<String>)> {
        let cached = self.head.as_ref().map(|(_, etag)| etag.clone());
        match self.remote.get("head", cached.as_deref())? {
            Got::NotModified => match &self.head {
                Some((head, etag)) => Ok((head.clone(), Some(etag.clone()))),
                None => Ok((Head::default(), None)),
            },
            Got::Missing => {
                self.head = None;
                Ok((Head::default(), None))
            }
            Got::Found(bytes, etag) => {
                let head = Head::decode(&bytes)?;
                self.head = Some((head.clone(), etag.clone()));
                Ok((head, Some(etag)))
            }
        }
    }

    /// Replaces `head` if it's still `etag` (absent if `None`). Returns whether it was.
    fn replace_head(&mut self, head: Head, etag: Option<String>) -> Result<bool> {
        let cond = match &etag {
            Some(etag) => Cond::IfMatch(etag),
            None => Cond::IfAbsent,
        };
        match self.remote.put("head", &serde_json::to_vec(&head)?, cond) {
            Ok(Some(etag)) => {
                self.head = Some((head, etag));
                Ok(true)
            }
            Ok(None) => {
                self.head = None;
                Ok(false)
            }
            Err(err) => {
                // The write may have committed before the response was lost; drop our
                // cached `head` so the next attempt observes the bucket's real state.
                self.head = None;
                Err(err)
            }
        }
    }

    fn upload(&mut self, batch: Vec<u8>) -> Result<UploadOutcome> {
        let mut uploaded_in_head: Option<(u64, u64)> = None;
        for _ in 0..16 {
            let (mut head, etag) = self.head()?;
            let wiped = (etag.is_none() && self.has_synced_state())
                || self.epoch_changed(&head)
                || self.rolled_back_against(&head);
            if wiped {
                // Never publish a pre-wipe incremental delta into a wiped bucket; drop
                // it and clean up any orphaned log object from an earlier attempt.
                if let Some(prev) = self.pending_upload_n.take()
                    && prev > head.device_seq(self.device)
                {
                    self.to_delete.push_back(PendingDelete::OrphanLog {
                        device: self.device,
                        seq: prev,
                        epoch: head.epoch,
                    });
                }
                return Ok(UploadOutcome::Dropped);
            }
            let prev_head_epoch = head.epoch;
            if etag.is_none() && head.epoch == 0 {
                head.epoch = fresh_epoch(self.epoch)?;
            }
            let n = head
                .device_seq(self.device)
                .checked_add(1)
                .ok_or_else(|| anyhow!("device batch sequence overflow"))?;
            // Re-PUT if the bucket was wiped (`etag.is_none()`), moved to a different epoch,
            // is a legacy `epoch == 0` bucket, or our sequence number changed; otherwise a
            // wipe between `PUT log/<dev>/1` and `PUT head` would leave a dangling `head`.
            let need_put =
                etag.is_none() || head.epoch == 0 || uploaded_in_head != Some((head.epoch, n));
            if need_put {
                if let Some(prev) = self.pending_upload_n
                    && prev > n
                {
                    self.to_delete.push_back(PendingDelete::OrphanLog {
                        device: self.device,
                        seq: prev,
                        epoch: prev_head_epoch,
                    });
                }
                self.pending_upload_n = Some(n);
                if let Err(err) = self
                    .remote
                    .put(&log_key(self.device, n), &batch, Cond::None)
                {
                    // Drop any cached `head` so the retry re-checks the bucket's current
                    // epoch/sequence before writing again (and cleans up `n` if `n` dropped).
                    self.head = None;
                    return Err(err);
                }
                uploaded_in_head = Some((head.epoch, n));
            }
            head.logs.insert(self.device, n);
            let backlog = head.logs.iter().fold(0u64, |acc, (device, n)| {
                let covered = head.snapshot.as_ref().and_then(|s| s.covers.get(device));
                acc.saturating_add(n - covered.copied().unwrap_or(0).min(*n))
            });
            let epoch = head.epoch;
            if self.replace_head(head, etag)? {
                let want_snapshot = backlog >= self.snapshot_after && !self.snapshot_wanted;
                return Ok(UploadOutcome::Committed {
                    seq: n,
                    epoch,
                    want_snapshot,
                });
            }
        }
        Err(Transient("bucket kept changing while uploading".into()).into())
    }

    fn snapshot(&mut self, batch: Vec<u8>, covers: Seen, covers_epoch: u64) -> Result<()> {
        for _ in 0..16 {
            let (mut head, etag) = self.refresh_head()?;
            let wrong_epoch =
                (covers_epoch != 0 && head.epoch != 0 && covers_epoch != head.epoch)
                    || self.epoch_changed(&head);
            let rolled_back = self.rolled_back_against(&head)
                || covers
                    .iter()
                    .any(|(&device, &n)| n > head.device_seq(device));
            if wrong_epoch || rolled_back {
                // Bucket was wiped or rolled back; never publish a pre-wipe snapshot or
                // delete post-wipe logs under this head.
                if let Some(pending) = self.pending_snapshot.take() {
                    self.to_delete.push_back(PendingDelete::Snapshot(pending.key));
                }
                return Ok(());
            }
            let head_epoch = head.epoch;
            let old = head.snapshot.clone();
            let prev_replaced = self
                .pending_snapshot
                .as_mut()
                .and_then(|pending| pending.replaced.take());
            if let Some(prev) = &prev_replaced
                && old.as_ref().map(|s| s.key.as_str()) != Some(prev.key.as_str())
            {
                // A previous ambiguous `replace_head` succeeded (or someone else moved past
                // `prev`); ensure the superseded snapshot is deleted.
                self.to_delete
                    .push_back(PendingDelete::Snapshot(prev.key.clone()));
            }
            if let Some(pending) = &self.pending_snapshot
                && let Some(cur) = &old
                && cur.key == pending.key
            {
                // Our previous attempt already committed `head` before its response was lost.
                // Queue only the logs newly covered since the snapshot we replaced.
                let prev_covers = prev_replaced.map(|s| s.covers).unwrap_or_default();
                for (&device, &n) in &cur.covers {
                    let prev = prev_covers.get(&device).copied().unwrap_or(0);
                    self.queue_log_deletes(device, prev, n, head_epoch);
                }
                return Ok(());
            }
            let old_covers = old.as_ref().map(|s| s.covers.clone()).unwrap_or_default();
            let covers: Seen = covers
                .iter()
                .filter_map(|(&device, &n)| (n > 0).then_some((device, n)))
                .collect();
            let superseded = covers.is_empty()
                || old_covers
                    .iter()
                    .any(|(device, n)| covers.get(device).copied().unwrap_or(0) < *n)
                || (old.is_some()
                    && covers
                        .iter()
                        .all(|(device, n)| old_covers.get(device).copied().unwrap_or(0) >= *n));
            if superseded {
                // Someone else's newer or equivalent snapshot got there first (or the
                // bucket has nothing covered by this snapshot).
                if let Some(pending) = self.pending_snapshot.take() {
                    self.to_delete.push_back(PendingDelete::Snapshot(pending.key));
                    if pending.attempted {
                        // Our earlier ambiguous `replace_head` may have committed before being
                        // superseded; the superseding snapshot only deleted logs above our
                        // `covers`, so ensure logs between `prev` and `min(covers, old_covers)`
                        // are cleaned up.
                        let prev_covers = prev_replaced.map(|s| s.covers).unwrap_or_default();
                        for (&device, &n) in &covers {
                            let prev = prev_covers.get(&device).copied().unwrap_or(0);
                            let up_to = n.min(old_covers.get(&device).copied().unwrap_or(0));
                            self.queue_log_deletes(device, prev, up_to, head_epoch);
                        }
                    }
                }
                return Ok(());
            }
            let pending = match &mut self.pending_snapshot {
                Some(pending) => {
                    pending.attempted = false;
                    pending
                }
                slot @ None => slot.insert(PendingSnapshot {
                    key: format!("snap/{:016x}", getrandom::u64()?),
                    uploaded_epoch: None,
                    attempted: false,
                    replaced: None,
                }),
            };
            let key = pending.key.clone();
            if head.epoch == 0 || pending.uploaded_epoch != Some(head.epoch) {
                self.remote.put(&key, &batch, Cond::None)?;
                pending.uploaded_epoch = (head.epoch != 0).then_some(head.epoch);
            }
            head.snapshot = Some(Snapshot {
                key,
                covers: covers.clone(),
            });
            pending.replaced = old.clone();
            pending.attempted = true;
            if !self.replace_head(head, etag)? {
                if let Some(pending) = &mut self.pending_snapshot {
                    pending.replaced = None;
                    pending.attempted = false;
                }
                continue;
            }
            self.pending_snapshot = None;
            for (&device, &n) in &covers {
                let prev = old_covers.get(&device).copied().unwrap_or(0);
                self.queue_log_deletes(device, prev, n, head_epoch);
            }
            if let Some(old) = old {
                self.to_delete.push_back(PendingDelete::Snapshot(old.key));
            }
            return Ok(());
        }
        Err(Transient("bucket kept changing while compacting".into()).into())
    }

    /// Fetches other devices' batches that haven't been seen yet.
    fn poll(&mut self) -> Result<()> {
        let mut last_missing_etag: Option<String> = None;
        for _ in 0..8 {
            let cached = self.head.as_ref().map(|(_, etag)| etag.clone());
            let (head, etag): (Head, String) = match self.remote.get("head", cached.as_deref())? {
                Got::NotModified => match &self.head {
                    Some((head, etag)) => (head.clone(), etag.clone()),
                    None => return Ok(()),
                },
                Got::Missing => {
                    self.head = None;
                    if self.has_synced_state() {
                        self.seen.clear();
                        self.epoch = 0;
                        self.uploaded = 0;
                        self.snapshot_wanted = false;
                        self.to_delete
                            .retain(|item| !matches!(item, PendingDelete::CoveredLog { .. }));
                        self.generation += 1;
                        let _ = self.events.unbounded_send(Event::Remote {
                            batches: Vec::new(),
                            seen: Seen::new(),
                            epoch: 0,
                            generation: self.generation,
                        });
                    }
                    return Ok(());
                }
                Got::Found(bytes, etag) => {
                    let head = Head::decode(&bytes)?;
                    self.head = Some((head.clone(), etag.clone()));
                    (head, etag)
                }
            };
            let mut seen = self.seen.clone();
            // `head` is strictly monotonic within an epoch. Detect external bucket wipe /
            // rollback either via a changed `epoch` (even when sequence numbers caught up to
            // pre-wipe values) or via any device's sequence (peer or own) moving backwards,
            // and clear ALL cursors when detected.
            let epoch_changed = self.epoch_changed(&head);
            let rolled_back = self.rolled_back_against(&head);
            let wiped = epoch_changed || rolled_back;
            if wiped {
                seen.clear();
            }
            let mut batches = Vec::new();
            let behind = |seen: &Seen, device: &u64, n: &u64| {
                *device != self.device && seen.get(device).copied().unwrap_or(0) < *n
            };
            let mut missing_key: Option<String> = None;
            if let Some(snapshot) = &head.snapshot
                && snapshot.covers.iter().any(|(d, n)| behind(&seen, d, n))
            {
                match self.remote.get(&snapshot.key, None)? {
                    Got::Found(bytes, _) => {
                        batches.push(Batch::decode(&bytes)?);
                        for (&device, &n) in &snapshot.covers {
                            if device != self.device && n > 0 {
                                let entry = seen.entry(device).or_default();
                                *entry = (*entry).max(n);
                            }
                        }
                    }
                    // Replaced meanwhile; discard this partial cut and re-read head.
                    _ => {
                        self.head = None;
                        missing_key = Some(snapshot.key.clone());
                    }
                }
            }
            if missing_key.is_none() {
                'devices: for (&device, &n) in &head.logs {
                    while behind(&seen, &device, &n) {
                        let k = seen.get(&device).copied().unwrap_or(0) + 1;
                        let key = log_key(device, k);
                        match self.remote.get(&key, None)? {
                            Got::Found(bytes, _) => {
                                batches.push(Batch::decode(&bytes)?);
                                seen.insert(device, k);
                            }
                            // Compacted into a snapshot meanwhile; discard any partial
                            // batches from this stale head so we never emit a causally
                            // incomplete cut, and re-read the new head.
                            _ => {
                                self.head = None;
                                missing_key = Some(key);
                                break 'devices;
                            }
                        }
                    }
                }
            }
            if let Some(key) = missing_key {
                if last_missing_etag.as_deref() == Some(etag.as_str()) {
                    bail!("missing {key} referenced by head");
                }
                last_missing_etag = Some(etag);
                continue;
            }
            let new_epoch = if head.epoch != 0 {
                head.epoch
            } else if wiped {
                0
            } else {
                self.epoch
            };
            if !batches.is_empty() || seen != self.seen || new_epoch != self.epoch || wiped {
                self.seen = seen.clone();
                self.epoch = new_epoch;
                if wiped {
                    self.uploaded = 0;
                    self.snapshot_wanted = false;
                    self.to_delete
                        .retain(|item| !matches!(item, PendingDelete::CoveredLog { .. }));
                    self.generation += 1;
                }
                let _ = self.events.unbounded_send(Event::Remote {
                    batches,
                    seen,
                    epoch: new_epoch,
                    generation: self.generation,
                });
            }
            return Ok(());
        }
        Err(Transient("bucket kept changing while polling".into()).into())
    }
}

enum Got {
    Found(Vec<u8>, String),
    NotModified,
    Missing,
}

enum Cond<'a> {
    None,
    IfMatch(&'a str),
    IfAbsent,
}

/// The bucket, over plain HTTPS with presigned requests.
struct Remote {
    bucket: Bucket,
    prefix: String,
    credentials: Credentials,
    cipher: XChaCha20Poly1305,
    agent: ureq::Agent,
}

impl Remote {
    fn new_with_timeout(code: &SyncCode, timeout: Duration) -> Result<Self> {
        Ok(Self {
            bucket: code.bucket()?,
            prefix: code.prefix.clone(),
            credentials: Credentials::new(code.key_id.clone(), code.secret.clone()),
            cipher: XChaCha20Poly1305::new(&code.key()?.into()),
            agent: ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(timeout))
                .build()
                .into(),
        })
    }

    fn get(&self, key: &str, if_none_match: Option<&str>) -> Result<Got> {
        let object = format!("{}{key}", self.prefix);
        let mut action = actions::GetObject::new(&self.bucket, Some(&self.credentials), &object);
        if let Some(etag) = if_none_match {
            action.headers_mut().insert("if-none-match", etag);
        }
        let mut request = self.agent.get(action.sign(SIGNATURE_LIFETIME).as_str());
        if let Some(etag) = if_none_match {
            request = request.header("if-none-match", etag);
        }
        let mut response = request.call()?;
        match response.status().as_u16() {
            200 => {
                let etag = etag(&response)?;
                let sealed = response
                    .body_mut()
                    .with_config()
                    .limit(u64::MAX)
                    .read_to_vec()?;
                let bytes = open_with(&self.cipher, &sealed, key.as_bytes())
                    .with_context(|| format!("{key} (wrong sync code?)"))?;
                Ok(Got::Found(bytes, etag))
            }
            304 if if_none_match.is_some() => Ok(Got::NotModified),
            404 => {
                if is_no_such_bucket(&mut response)? {
                    Err(HttpStatus(404))
                        .context(format!("bucket {} does not exist", self.bucket.name()))
                } else {
                    Ok(Got::Missing)
                }
            }
            status => Err(HttpStatus(status)).context(format!("reading {key}")),
        }
    }

    /// Writes an object, returning its new ETag, or `None` if `cond` didn't hold.
    fn put(&self, key: &str, bytes: &[u8], cond: Cond) -> Result<Option<String>> {
        let header = match cond {
            Cond::None => None,
            Cond::IfMatch(etag) => Some(("if-match", etag)),
            Cond::IfAbsent => Some(("if-none-match", "*")),
        };
        let object = format!("{}{key}", self.prefix);
        let mut action = actions::PutObject::new(&self.bucket, Some(&self.credentials), &object);
        if let Some((name, value)) = header {
            action.headers_mut().insert(name, value);
        }
        let mut request = self.agent.put(action.sign(SIGNATURE_LIFETIME).as_str());
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        let sealed = seal_with(&self.cipher, bytes, key.as_bytes())?;
        let mut response = request.send(&sealed[..])?;
        match response.status().as_u16() {
            200 | 201 => Ok(Some(etag(&response)?)),
            412 | 409 if !matches!(cond, Cond::None) => Ok(None),
            404 => {
                if is_no_such_bucket(&mut response)? {
                    Err(HttpStatus(404))
                        .context(format!("bucket {} does not exist", self.bucket.name()))
                } else if matches!(cond, Cond::IfMatch(_)) {
                    // AWS S3 returns 404 NoSuchKey when PutObject with If-Match targets a missing key.
                    Ok(None)
                } else {
                    Err(HttpStatus(404)).context(format!("writing {key}"))
                }
            }
            status => Err(HttpStatus(status)).context(format!("writing {key}")),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let object = format!("{}{key}", self.prefix);
        let action = actions::DeleteObject::new(&self.bucket, Some(&self.credentials), &object);
        let mut response = self
            .agent
            .delete(action.sign(SIGNATURE_LIFETIME).as_str())
            .call()?;
        match response.status().as_u16() {
            200 | 204 => Ok(()),
            404 => {
                if is_no_such_bucket(&mut response)? {
                    Err(HttpStatus(404))
                        .context(format!("bucket {} does not exist", self.bucket.name()))
                } else {
                    Ok(())
                }
            }
            status => Err(HttpStatus(status)).context(format!("deleting {key}")),
        }
    }
}

/// Distinguishes S3 `404 NoSuchBucket` (missing/deleted bucket) from `404 NoSuchKey` (missing object).
/// Fails transiently if the response body is interrupted mid-stream so a network drop on 404
/// cannot be misclassified as a confirmed `Got::Missing` bucket wipe.
fn is_no_such_bucket(response: &mut ureq::http::Response<ureq::Body>) -> Result<bool> {
    use std::io::Read;
    let mut buf = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(4096)
        .read_to_end(&mut buf)
        .map_err(|err| Transient(format!("reading 404 response: {err}")))?;
    const TAG: &[u8] = b"<Code>NoSuchBucket</Code>";
    Ok(buf.windows(TAG.len()).any(|w| w == TAG))
}

/// A status the bucket answered with that it shouldn't have.
#[derive(Debug)]
struct HttpStatus(u16);

impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "HTTP {}", self.0)
    }
}

impl std::error::Error for HttpStatus {}

/// A failure that may pass by itself (e.g. concurrent compaction storm).
#[derive(Debug)]
struct Transient(String);

impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Transient {}

fn transient_http_status(status: u16) -> bool {
    status >= 500 || status == 408 || status == 409 || status == 429
}

fn transient_ureq(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::StatusCode(code) => transient_http_status(*code),
        ureq::Error::Http(_)
        | ureq::Error::BadUri(_)
        | ureq::Error::RedirectFailed
        | ureq::Error::InvalidProxyUrl
        | ureq::Error::BodyExceedsLimit(_)
        | ureq::Error::TooManyRedirects
        | ureq::Error::RequireHttpsOnly(_)
        | ureq::Error::LargeResponseHeader(_, _)
        | ureq::Error::TlsRequired => false,
        _ => true,
    }
}

/// Whether `err` may pass by itself: the bucket didn't answer, or failed on its side.
pub(crate) fn transient(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        e.downcast_ref::<ureq::Error>().is_some_and(transient_ureq)
            || e.is::<Transient>()
            || e.downcast_ref::<HttpStatus>()
                .is_some_and(|s| transient_http_status(s.0))
    })
}

fn etag<B>(response: &ureq::http::Response<B>) -> Result<String> {
    let mut values = response.headers().get_all("etag").iter();
    let first = values
        .next()
        .ok_or_else(|| anyhow!("no ETag"))?
        .to_str()?
        .trim();
    if first.is_empty() || first == "*" || first.chars().any(char::is_control) {
        bail!("invalid ETag");
    }
    for other in values {
        if other.to_str()?.trim() != first {
            bail!("conflicting ETags");
        }
    }
    Ok(first.to_string())
}
