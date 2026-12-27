//! Exhaustive unit, fault-injection, multi-device sync, and Hegel property tests for `PwaEngine`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, VecDeque},
    rc::Rc,
};

use futures::executor::block_on;
use hegel::{TestCase, generators as gs};
use quick_edit_core::{
    bucket::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, SyncCode, TransportError},
    note::{Utf16Edit, normalize_line_endings},
    state::MoveTarget,
    sync_model::SyncStatus,
};

use crate::{
    engine::{PwaEngine, RemoteTabDiff, TransportFactory},
    storage::{META_STATE, META_VAULT, META_WORKSPACE, MemoryStore},
};

/// In-memory S3 bucket supporting ETag CAS (`If-Match`, `If-None-Match`), `304`, `404`,
/// and fault injection for deterministic WASM engine testing.
#[derive(Default, Clone)]
struct MockS3Bucket {
    inner: Rc<RefCell<MockS3Inner>>,
}

#[derive(Default)]
struct MockS3Inner {
    objects: HashMap<String, (Vec<u8>, String)>,
    next_etag: u64,
    faults: VecDeque<MockFault>,
    no_such_bucket: bool,
    request_count: usize,
}

#[derive(Clone)]
enum MockFault {
    TransientError,
    HttpStatus(u16),
    DropAfterCommit,
    CorruptGet,
    Redirect,
}

impl MockS3Bucket {
    fn new() -> Self {
        Self::default()
    }

    fn push_fault(&self, fault: MockFault) {
        self.inner.borrow_mut().faults.push_back(fault);
    }

    fn wipe(&self) {
        self.inner.borrow_mut().objects.clear();
    }

    fn object_keys(&self) -> Vec<String> {
        let mut keys: Vec<_> = self.inner.borrow().objects.keys().cloned().collect();
        keys.sort();
        keys
    }

    fn set_no_such_bucket(&self, missing: bool) {
        self.inner.borrow_mut().no_such_bucket = missing;
    }

    fn sync_code(&self, prefix: &str, key: [u8; 32]) -> SyncCode {
        SyncCode::for_test(
            "https://mock-s3.example.test".into(),
            "qe-bucket".into(),
            prefix.into(),
            key,
        )
    }

    fn factory(&self) -> MockTransportFactory {
        MockTransportFactory {
            bucket: self.clone(),
        }
    }
}

#[derive(Clone)]
struct MockTransportFactory {
    bucket: MockS3Bucket,
}

impl TransportFactory for MockTransportFactory {
    type Transport = MockTransport;
    fn create(&self) -> Self::Transport {
        MockTransport {
            bucket: self.bucket.clone(),
        }
    }
}

#[derive(Clone)]
struct MockTransport {
    bucket: MockS3Bucket,
}

fn extract_key(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let path = without_query
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(_, p)| p)
        .unwrap_or("");
    // Strip `<bucket>/` prefix from path-style URL.
    path.split_once('/').map(|(_, k)| k).unwrap_or(path).to_string()
}

fn header_val<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

impl HttpTransport for MockTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut inner = self.bucket.inner.borrow_mut();
        inner.request_count += 1;

        if let Some(fault) = inner.faults.pop_front() {
            match fault {
                MockFault::TransientError => {
                    return Err(TransportError::Transient("injected network drop".into()));
                }
                MockFault::HttpStatus(status) => {
                    return Ok(HttpResponse {
                        status,
                        etags: Vec::new(),
                        body: Vec::new(),
                    });
                }
                MockFault::Redirect => {
                    return Err(TransportError::Fatal("unexpected HTTP redirect".into()));
                }
                MockFault::DropAfterCommit => {
                    if request.method == HttpMethod::Put {
                        let key = extract_key(&request.url);
                        let ok = check_put_cond(&inner, &key, &request);
                        if ok {
                            inner.next_etag += 1;
                            let etag = format!("\"{}\"", inner.next_etag);
                            inner
                                .objects
                                .insert(key, (request.body.unwrap_or_default(), etag));
                        }
                    }
                    return Err(TransportError::Transient("dropped ACK after commit".into()));
                }
                MockFault::CorruptGet => {
                    if request.method == HttpMethod::Get {
                        let key = extract_key(&request.url);
                        if let Some((bytes, etag)) = inner.objects.get(&key).cloned() {
                            let mut corrupted = bytes;
                            if let Some(b) = corrupted.last_mut() {
                                *b ^= 0xFF;
                            }
                            return Ok(HttpResponse {
                                status: 200,
                                etags: vec![etag],
                                body: corrupted,
                            });
                        }
                    }
                }
            }
        }

        if inner.no_such_bucket {
            return Ok(HttpResponse {
                status: 404,
                etags: Vec::new(),
                body: b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
            });
        }

        let key = extract_key(&request.url);
        match request.method {
            HttpMethod::Get => match inner.objects.get(&key) {
                None => Ok(HttpResponse {
                    status: 404,
                    etags: Vec::new(),
                    body: b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                }),
                Some((bytes, etag)) => {
                    if header_val(&request, "if-none-match") == Some(etag.as_str()) {
                        return Ok(HttpResponse {
                            status: 304,
                            etags: vec![etag.clone()],
                            body: Vec::new(),
                        });
                    }
                    Ok(HttpResponse {
                        status: 200,
                        etags: vec![etag.clone()],
                        body: bytes.clone(),
                    })
                }
            },
            HttpMethod::Put => {
                if !check_put_cond(&inner, &key, &request) {
                    return Ok(HttpResponse {
                        status: 412,
                        etags: Vec::new(),
                        body: Vec::new(),
                    });
                }
                inner.next_etag += 1;
                let etag = format!("\"{}\"", inner.next_etag);
                inner
                    .objects
                    .insert(key, (request.body.unwrap_or_default(), etag.clone()));
                Ok(HttpResponse {
                    status: 200,
                    etags: vec![etag],
                    body: Vec::new(),
                })
            }
            HttpMethod::Delete => {
                inner.objects.remove(&key);
                Ok(HttpResponse {
                    status: 204,
                    etags: Vec::new(),
                    body: Vec::new(),
                })
            }
        }
    }
}

fn check_put_cond(inner: &MockS3Inner, key: &str, req: &HttpRequest) -> bool {
    if let Some(if_match) = header_val(req, "if-match") {
        return inner
            .objects
            .get(key)
            .is_some_and(|(_, etag)| etag == if_match);
    }
    if header_val(req, "if-none-match") == Some("*") {
        return !inner.objects.contains_key(key);
    }
    true
}

fn apply_remote_diff_to_mirror(mirror: &mut String, diff: &RemoteTabDiff) {
    if let Some(full) = &diff.replace_all {
        *mirror = full.clone();
        return;
    }
    let mut units: Vec<u16> = mirror.encode_utf16().collect();
    for edit in diff.edits.iter().rev() {
        let repl: Vec<u16> = edit.insert.encode_utf16().collect();
        units.splice(edit.from..edit.to, repl);
    }
    *mirror = String::from_utf16(&units).expect("valid UTF-16 after remote diff");
}

#[test]
fn vault_lifecycle_wrong_key_tamper_and_lock_zeroize() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let store = MemoryStore::new();
        let prf_key = [0x11u8; 32];
        let wrong_key = [0x22u8; 32];

        let app = PwaEngine::new(store.clone(), bucket.factory());
        assert!(!app.has_vault().await.unwrap());
        assert!(!app.is_unlocked());
        assert!(app.workspace_snapshot().is_err());

        app.setup_vault(&prf_key, None).await.unwrap();
        assert!(app.has_vault().await.unwrap());
        assert!(app.is_unlocked());

        // Create content and flush.
        let snap = app.workspace_snapshot().unwrap();
        let tab_id: u64 = snap.windows[0].active_tab_id.parse().unwrap();
        let opened = app.open_tab(tab_id).await.unwrap();
        assert_eq!(opened.text, "");
        let ack = app
            .apply_edits(
                tab_id,
                &[Utf16Edit {
                    from: 0,
                    to: 0,
                    insert: "# Hello 🚀\nSecret note".into(),
                }],
            )
            .unwrap();
        assert!(ack.title_changed);
        assert_eq!(ack.title, "Hello 🚀");
        assert_eq!(ack.word_count, 5);

        app.lock().await;
        assert!(!app.is_unlocked());
        assert!(app.workspace_snapshot().is_err());

        // Wrong PRF key fails to unlock.
        assert!(app.unlock(&wrong_key).await.is_err());
        assert!(!app.is_unlocked());

        // Right PRF key restores everything including decrypted note.
        app.unlock(&prf_key).await.unwrap();
        let reopened = app.open_tab(tab_id).await.unwrap();
        assert_eq!(reopened.text, "# Hello 🚀\nSecret note");
        assert_eq!(reopened.title, "Hello 🚀");

        // Tampering with vault ciphertext prevents unlock.
        app.lock().await;
        let mut raw = store.raw_meta(META_VAULT).unwrap();
        raw[10] ^= 0xFF;
        store.corrupt_meta(META_VAULT, raw);
        assert!(app.unlock(&prf_key).await.is_err());
    });
}

#[test]
fn windows_tabs_reorder_move_and_archive_semantics() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let store = MemoryStore::new();
        let prf_key = [0x33u8; 32];
        let app = PwaEngine::new(store.clone(), bucket.factory());
        app.setup_vault(&prf_key, None).await.unwrap();

        let w1: u64 = app.workspace_snapshot().unwrap().windows[0]
            .id
            .parse()
            .unwrap();
        let t1: u64 = app.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        app.open_tab(t1).await.unwrap();
        app.apply_edits(
            t1,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "First note".into(),
            }],
        )
        .unwrap();

        let t2 = app.new_tab(w1).unwrap();
        app.open_tab(t2).await.unwrap();
        app.apply_edits(
            t2,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "Second note".into(),
            }],
        )
        .unwrap();

        let t3 = app.new_tab(w1).unwrap(); // stays empty

        // Reorder t2 before t1.
        app.reorder_tab(w1, t2, 0).unwrap();
        let tabs: Vec<u64> = app.workspace_snapshot().unwrap().windows[0]
            .tabs
            .iter()
            .map(|t| t.id.parse().unwrap())
            .collect();
        assert_eq!(tabs, vec![t2, t1, t3]);

        // Move t2 to a new window.
        let w2 = app.move_tab_to(t2, MoveTarget::NewWindow, None).unwrap();
        assert_ne!(w1, w2);
        assert_eq!(app.workspace_snapshot().unwrap().windows.len(), 2);

        // Closing non-empty t1 archives it on disk; closing empty t3 deletes it.
        app.flush_dirty().await.unwrap();
        app.close_tab(w1, t1).await.unwrap();
        assert!(store.is_in_archive(t1));
        assert!(!store.is_in_docs(t1));
        app.close_tab(w1, t3).await.unwrap();
        assert!(!store.is_in_archive(t3));
        assert!(!store.is_in_docs(t3));

        // Closing the last tab of w1 automatically creates a fresh blank tab.
        let w1_view = app
            .workspace_snapshot()
            .unwrap()
            .windows
            .into_iter()
            .find(|w| w.id == w1.to_string())
            .unwrap();
        assert_eq!(w1_view.tabs.len(), 1);
    });
}

#[test]
fn two_devices_sync_concurrent_edits_compaction_and_third_device_join() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let code = bucket.sync_code("ipad/", [0x55u8; 32]).encode();
        let prf_a = [0xA1u8; 32];
        let prf_b = [0xB2u8; 32];
        let prf_c = [0xC3u8; 32];

        let dev_a =
            PwaEngine::new(MemoryStore::new(), bucket.factory()).with_snapshot_after(3);
        let dev_b =
            PwaEngine::new(MemoryStore::new(), bucket.factory()).with_snapshot_after(3);

        dev_a.setup_vault(&prf_a, Some(code.clone())).await.unwrap();
        let w1: u64 = dev_a.workspace_snapshot().unwrap().windows[0]
            .id
            .parse()
            .unwrap();
        let t1: u64 = dev_a.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        dev_a.open_tab(t1).await.unwrap();
        dev_a
            .apply_edits(
                t1,
                &[Utf16Edit {
                    from: 0,
                    to: 0,
                    insert: "# Shared Note\nHello 🌍".into(),
                }],
            )
            .unwrap();
        let rep = dev_a.sync_step().await.unwrap();
        assert_eq!(rep.status, SyncStatus::UpToDate);

        // Device B joins and pulls A's workspace + note.
        dev_b.setup_vault(&prf_b, Some(code.clone())).await.unwrap();
        let rep_b = dev_b.sync_step().await.unwrap();
        assert!(rep_b.structure_changed);
        let opened_b = dev_b.open_tab(t1).await.unwrap();
        assert_eq!(opened_b.text, "# Shared Note\nHello 🌍");

        // Concurrent edits on both A and B while open!
        let mut mirror_a = dev_a.open_tab(t1).await.unwrap().text;
        let mut mirror_b = opened_b.text.clone();

        let len_a_utf16 = mirror_a.encode_utf16().count();
        dev_a
            .apply_edits(
                t1,
                &[Utf16Edit {
                    from: len_a_utf16,
                    to: len_a_utf16,
                    insert: "\nFrom Mac 💻".into(),
                }],
            )
            .unwrap();
        mirror_a.push_str("\nFrom Mac 💻");

        dev_b
            .apply_edits(
                t1,
                &[Utf16Edit {
                    from: 0,
                    to: 0,
                    insert: "Top line ✨\n".into(),
                }],
            )
            .unwrap();
        mirror_b.insert_str(0, "Top line ✨\n");

        // Trigger multiple sync cycles (crossing `snapshot_after = 3` to force compaction!).
        for i in 0..4 {
            let tail_a = mirror_a.encode_utf16().count();
            let extra = format!(" a{i}");
            dev_a
                .apply_edits(
                    t1,
                    &[Utf16Edit {
                        from: tail_a,
                        to: tail_a,
                        insert: extra.clone(),
                    }],
                )
                .unwrap();
            mirror_a.push_str(&extra);

            let ra = dev_a.sync_step().await.unwrap();
            for diff in &ra.remote_edits {
                if diff.tab_id == t1.to_string() {
                    apply_remote_diff_to_mirror(&mut mirror_a, diff);
                }
            }
            let rb = dev_b.sync_step().await.unwrap();
            for diff in &rb.remote_edits {
                if diff.tab_id == t1.to_string() {
                    apply_remote_diff_to_mirror(&mut mirror_b, diff);
                }
            }
        }
        // Final convergence rounds (also lets snapshot commit & covered logs delete).
        for _ in 0..3 {
            let ra = dev_a.sync_step().await.unwrap();
            for diff in &ra.remote_edits {
                if diff.tab_id == t1.to_string() {
                    apply_remote_diff_to_mirror(&mut mirror_a, diff);
                }
            }
            let rb = dev_b.sync_step().await.unwrap();
            for diff in &rb.remote_edits {
                if diff.tab_id == t1.to_string() {
                    apply_remote_diff_to_mirror(&mut mirror_b, diff);
                }
            }
        }

        let text_a = dev_a.open_tab(t1).await.unwrap().text;
        let text_b = dev_b.open_tab(t1).await.unwrap().text;
        assert_eq!(text_a, text_b);
        assert_eq!(mirror_a, text_a);
        assert_eq!(mirror_b, text_b);
        assert!(text_a.contains("Top line ✨"));
        assert!(text_a.contains("From Mac 💻"));
        assert!(
            bucket.object_keys().iter().any(|k| k.contains("/snap/")),
            "compaction snapshot should exist in bucket: {:?}",
            bucket.object_keys()
        );

        // Brand-new Device C joins purely from the compacted snapshot + remaining logs.
        let dev_c = PwaEngine::new(MemoryStore::new(), bucket.factory());
        dev_c.setup_vault(&prf_c, Some(code)).await.unwrap();
        let rc = dev_c.sync_step().await.unwrap();
        assert!(rc.structure_changed);
        assert_eq!(dev_c.open_tab(t1).await.unwrap().text, text_a);
        assert!(
            dev_c
                .workspace_snapshot()
                .unwrap()
                .windows
                .iter()
                .any(|w| w.id == w1.to_string())
        );
    });
}

#[test]
fn fault_injection_offline_drop_after_commit_wipe_and_redirect() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let code = bucket.sync_code("fault/", [0x77u8; 32]).encode();
        let prf = [0x99u8; 32];

        let app = PwaEngine::new(MemoryStore::new(), bucket.factory());
        app.setup_vault(&prf, Some(code.clone())).await.unwrap();
        let t1: u64 = app.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        app.open_tab(t1).await.unwrap();
        app.apply_edits(
            t1,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "Resilient note".into(),
            }],
        )
        .unwrap();

        // 1. Transient 503 -> Offline, retries cleanly on next step.
        bucket.push_fault(MockFault::HttpStatus(503));
        let r1 = app.sync_step().await.unwrap();
        assert!(matches!(r1.status, SyncStatus::Offline(_)));

        // 2. Dropped ACK after PUT commit -> heals on retry with zero data loss.
        bucket.push_fault(MockFault::DropAfterCommit);
        let _ = app.sync_step().await.unwrap();
        let r_ok = app.sync_step().await.unwrap();
        assert_eq!(r_ok.status, SyncStatus::UpToDate);

        // 3. External bucket wipe -> detected and local state automatically re-uploaded!
        bucket.wipe();
        let _ = app.sync_step().await.unwrap(); // detects wipe & queues all docs
        let _ = app.sync_step().await.unwrap(); // re-uploads everything
        assert!(bucket.object_keys().iter().any(|k| k.ends_with("/head")));

        let verifier = PwaEngine::new(MemoryStore::new(), bucket.factory());
        verifier.setup_vault(&[0x44; 32], Some(code)).await.unwrap();
        verifier.sync_step().await.unwrap();
        assert_eq!(verifier.open_tab(t1).await.unwrap().text, "Resilient note");

        // 4. Corrupted ciphertext from bucket -> non-transient Failed (auth tag mismatch).
        bucket.push_fault(MockFault::CorruptGet);
        let r_corrupt = app.sync_step().await.unwrap();
        assert!(matches!(r_corrupt.status, SyncStatus::Failed(_)));

        // 5. Captive portal redirect -> non-transient Failed (never followed).
        bucket.push_fault(MockFault::Redirect);
        let r_redir = app.sync_step().await.unwrap();
        assert!(matches!(r_redir.status, SyncStatus::Failed(_)));

        // 6. Missing bucket (404 NoSuchBucket) -> non-transient Failed (not treated as wipe).
        bucket.set_no_such_bucket(true);
        let r_missing = app.sync_step().await.unwrap();
        assert!(matches!(r_missing.status, SyncStatus::Failed(_)));
    });
}

#[test]
fn corrupted_local_state_and_workspace_recover_cleanly() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let store = MemoryStore::new();
        let prf = [0x12; 32];

        let app = PwaEngine::new(store.clone(), bucket.factory());
        app.setup_vault(&prf, None).await.unwrap();
        let t1: u64 = app.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        app.open_tab(t1).await.unwrap();
        app.apply_edits(
            t1,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "Keep me".into(),
            }],
        )
        .unwrap();
        app.lock().await;

        // Corrupt workspace metadata; state should rebuild it cleanly without losing t1!
        store.corrupt_meta(META_WORKSPACE, b"corrupt-garbage".to_vec());
        app.unlock(&prf).await.unwrap();
        assert_eq!(app.open_tab(t1).await.unwrap().text, "Keep me");

        // Corrupt both state and workspace; unlock still succeeds cleanly with a fresh window.
        app.lock().await;
        store.corrupt_meta(META_STATE, b"bad".to_vec());
        store.corrupt_meta(META_WORKSPACE, b"bad".to_vec());
        app.unlock(&prf).await.unwrap();
        assert_eq!(app.workspace_snapshot().unwrap().windows.len(), 1);
    });
}

#[test]
fn placeholder_window_never_leaks_on_record_view_before_first_sync() {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let code = bucket.sync_code("pair/", [0x88u8; 32]).encode();

        let mac = PwaEngine::new(MemoryStore::new(), bucket.factory());
        mac.setup_vault(&[0x01; 32], Some(code.clone())).await.unwrap();
        let mac_t1: u64 = mac.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        mac.open_tab(mac_t1).await.unwrap();
        mac.apply_edits(
            mac_t1,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "# Expensive Tables\nReal note".into(),
            }],
        )
        .unwrap();
        mac.sync_step().await.unwrap();

        // Newly paired iPad opens its placeholder tab, fires record_view + flush_dirty
        // BEFORE the first sync_step completes.
        let ipad = PwaEngine::new(MemoryStore::new(), bucket.factory());
        ipad.setup_vault(&[0x02; 32], Some(code)).await.unwrap();
        let ph_win: u64 = ipad.workspace_snapshot().unwrap().windows[0]
            .id
            .parse()
            .unwrap();
        let ph_tab: u64 = ipad.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        ipad.open_tab(ph_tab).await.unwrap();
        ipad.record_view(ph_win, ph_tab, (0, 0), 0, (0.0, 0.0));
        ipad.flush_dirty().await.unwrap();

        // Sync now: iPad must pull Mac's 1 window and NOT leak the placeholder "Untitled" window!
        ipad.sync_step().await.unwrap();
        mac.sync_step().await.unwrap();

        let ipad_snap = ipad.workspace_snapshot().unwrap();
        let mac_snap = mac.workspace_snapshot().unwrap();
        assert_eq!(ipad_snap.windows.len(), 1);
        assert_eq!(mac_snap.windows.len(), 1);
        assert_eq!(ipad_snap.windows[0].title, "Expensive Tables");
        assert_eq!(mac_snap.windows[0].title, "Expensive Tables");
    });
}

#[test]
fn close_window_and_edits_succeed_concurrently_during_in_flight_sync_step() {
    use futures::channel::oneshot;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone)]
    struct GatedTransportFactory {
        inner: MockTransportFactory,
        entered: Rc<RefCell<Option<oneshot::Sender<()>>>>,
        release: Rc<RefCell<Option<oneshot::Receiver<()>>>>,
    }

    struct GatedTransport {
        inner: MockTransport,
        entered: Rc<RefCell<Option<oneshot::Sender<()>>>>,
        release: Rc<RefCell<Option<oneshot::Receiver<()>>>>,
    }

    impl TransportFactory for GatedTransportFactory {
        type Transport = GatedTransport;
        fn create(&self) -> Self::Transport {
            GatedTransport {
                inner: self.inner.create(),
                entered: self.entered.clone(),
                release: self.release.clone(),
            }
        }
    }

    impl HttpTransport for GatedTransport {
        async fn send(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
            if let Some(tx) = self.entered.borrow_mut().take() {
                let _ = tx.send(());
            }
            let rx = self.release.borrow_mut().take();
            if let Some(rx) = rx {
                let _ = rx.await;
            }
            self.inner.send(req).await
        }
    }

    block_on(async {
        let bucket = MockS3Bucket::new();
        let code = bucket.sync_code("conc/", [0x99u8; 32]).encode();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let factory = GatedTransportFactory {
            inner: bucket.factory(),
            entered: Rc::new(RefCell::new(Some(entered_tx))),
            release: Rc::new(RefCell::new(Some(release_rx))),
        };

        let app = PwaEngine::new(MemoryStore::new(), factory);
        app.setup_vault(&[0x33; 32], Some(code)).await.unwrap();

        let w1: u64 = app.workspace_snapshot().unwrap().windows[0]
            .id
            .parse()
            .unwrap();
        let t1: u64 = app.workspace_snapshot().unwrap().windows[0].tabs[0]
            .id
            .parse()
            .unwrap();
        app.open_tab(t1).await.unwrap();
        app.apply_edits(
            t1,
            &[Utf16Edit {
                from: 0,
                to: 0,
                insert: "# Real Window\nHello".into(),
            }],
        )
        .unwrap();
        let untitled_win = app.new_window().unwrap();
        app.flush_dirty().await.unwrap();
        assert_eq!(app.workspace_snapshot().unwrap().windows.len(), 2);

        // Start sync_step() and suspend it mid-network-GET while running UI edits and
        // close_window(untitled_win) concurrently on the same engine!
        let sync_fut = app.sync_step();
        let ui_fut = async {
            entered_rx.await.unwrap();
            // While sync_step() is awaiting HTTP GET, all sync & async UI methods must work!
            assert!(app.is_unlocked());
            assert_eq!(app.workspace_snapshot().unwrap().windows.len(), 2);
            app.apply_edits(
                t1,
                &[Utf16Edit {
                    from: 19,
                    to: 19,
                    insert: " world".into(),
                }],
            )
            .unwrap();
            app.close_window(untitled_win).await.unwrap();
            let after_close = app.workspace_snapshot().unwrap();
            assert_eq!(after_close.windows.len(), 1);
            assert_eq!(after_close.windows[0].id, w1.to_string());
            let _ = release_tx.send(());
        };

        let (sync_res, _) = futures::join!(sync_fut, ui_fut);
        sync_res.unwrap();

        // One more sync_step uploads both the close_window deletion and the concurrent edit.
        app.sync_step().await.unwrap();
        let snap = app.workspace_snapshot().unwrap();
        assert_eq!(snap.windows.len(), 1);
        assert_eq!(snap.windows[0].title, "Real Window");
        assert_eq!(app.open_tab(t1).await.unwrap().text, "# Real Window\nHello world");
    });
}

#[hegel::test]
fn property_multi_device_pwa_convergence_with_faults(tc: TestCase) {
    block_on(async {
        let bucket = MockS3Bucket::new();
        let code = bucket.sync_code("prop/", [0x66u8; 32]).encode();
        let prf_a = [0x11u8; 32];
        let prf_b = [0x22u8; 32];
        let store_a = MemoryStore::new();
        let store_b = MemoryStore::new();

        let mut a = PwaEngine::new(store_a, bucket.factory()).with_snapshot_after(4);
        let mut b = PwaEngine::new(store_b, bucket.factory()).with_snapshot_after(4);

        a.setup_vault(&prf_a, Some(code.clone())).await.unwrap();
        a.sync_step().await.unwrap();
        b.setup_vault(&prf_b, Some(code)).await.unwrap();
        b.sync_step().await.unwrap();

        let mut mirrors_a: BTreeMap<u64, String> = BTreeMap::new();
        let mut mirrors_b: BTreeMap<u64, String> = BTreeMap::new();

        let alphabet = "abc123 \n\r#*-🚀é日";
        let steps = tc.draw(gs::integers::<usize>().min_value(4).max_value(16));

        for _ in 0..steps {
            let op = tc.draw(gs::integers::<u8>().min_value(0).max_value(8));
            let use_a = tc.draw(gs::booleans());
            let (dev, mirrors) = if use_a {
                (&mut a, &mut mirrors_a)
            } else {
                (&mut b, &mut mirrors_b)
            };

            match op {
                0..=3 => {
                    // Edit active tab of a random window using UTF-16 offsets.
                    let snap = dev.workspace_snapshot().unwrap();
                    if snap.windows.is_empty() {
                        continue;
                    }
                    let w_idx = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(snap.windows.len() - 1),
                    );
                    let tab_id: u64 = snap.windows[w_idx].active_tab_id.parse().unwrap();
                    let opened = dev.open_tab(tab_id).await.unwrap();
                    let mirror = mirrors.entry(tab_id).or_insert_with(|| opened.text.clone());
                    assert_eq!(*mirror, opened.text);

                    let boundaries: Vec<usize> = mirror
                        .char_indices()
                        .map(|(bi, _)| mirror[..bi].encode_utf16().count())
                        .chain(std::iter::once(mirror.encode_utf16().count()))
                        .collect();
                    let fi = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(boundaries.len() - 1),
                    );
                    let ti = tc.draw(
                        gs::integers::<usize>()
                            .min_value(fi)
                            .max_value(boundaries.len() - 1),
                    );
                    let insert = tc.draw(gs::text().alphabet(alphabet).max_size(12));
                    let edit = Utf16Edit {
                        from: boundaries[fi],
                        to: boundaries[ti],
                        insert: insert.clone(),
                    };
                    dev.apply_edits(tab_id, &[edit]).unwrap();
                    let mut norm = insert;
                    normalize_line_endings(&mut norm);
                    let mut units: Vec<u16> = mirror.encode_utf16().collect();
                    units.splice(boundaries[fi]..boundaries[ti], norm.encode_utf16());
                    *mirror = String::from_utf16(&units).unwrap();
                }
                4 => {
                    // Add a new tab in an existing window.
                    let snap = dev.workspace_snapshot().unwrap();
                    if let Some(w) = snap.windows.first() {
                        let wid: u64 = w.id.parse().unwrap();
                        let _ = dev.new_tab(wid);
                    }
                }
                5 => {
                    // Create a new window (bounded to keep state compact).
                    if dev.workspace_snapshot().unwrap().windows.len() < 4 {
                        let _ = dev.new_window();
                    }
                }
                6 => {
                    // Sync step, occasionally injecting a transient fault first.
                    if tc.draw(gs::booleans()) {
                        bucket.push_fault(if tc.draw(gs::booleans()) {
                            MockFault::TransientError
                        } else {
                            MockFault::HttpStatus(503)
                        });
                    }
                    let report = dev.sync_step().await.unwrap();
                    for diff in &report.remote_edits {
                        let tid: u64 = diff.tab_id.parse().unwrap();
                        if let Some(mirror) = mirrors.get_mut(&tid) {
                            apply_remote_diff_to_mirror(mirror, diff);
                        }
                    }
                }
                7 => {
                    // Lock & unlock round-trip (simulates iOS suspending/killing PWA!).
                    let prf = if use_a { &prf_a } else { &prf_b };
                    dev.lock().await;
                    mirrors.clear();
                    dev.unlock(prf).await.unwrap();
                }
                _ => {
                    // Flush dirty local edits.
                    dev.flush_dirty().await.unwrap();
                }
            }
        }

        // Heal network and converge both devices completely.
        for _ in 0..8 {
            let ra = a.sync_step().await.unwrap();
            for diff in &ra.remote_edits {
                let tid: u64 = diff.tab_id.parse().unwrap();
                if let Some(mirror) = mirrors_a.get_mut(&tid) {
                    apply_remote_diff_to_mirror(mirror, diff);
                }
            }
            let rb = b.sync_step().await.unwrap();
            for diff in &rb.remote_edits {
                let tid: u64 = diff.tab_id.parse().unwrap();
                if let Some(mirror) = mirrors_b.get_mut(&tid) {
                    apply_remote_diff_to_mirror(mirror, diff);
                }
            }
        }

        let snap_a = a.workspace_snapshot().unwrap();
        let snap_b = b.workspace_snapshot().unwrap();
        assert_eq!(snap_a.sync_status, SyncStatus::UpToDate);
        assert_eq!(snap_b.sync_status, SyncStatus::UpToDate);

        // Windows and their ordered tab IDs must be identical across both devices once
        // anything has been synced (if neither device ever made an edit, each stays on its
        // own local unsynced empty placeholder window).
        let structure_a: Vec<(String, Vec<String>)> = snap_a
            .windows
            .iter()
            .map(|w| (w.id.clone(), w.tabs.iter().map(|t| t.id.clone()).collect()))
            .collect();
        let structure_b: Vec<(String, Vec<String>)> = snap_b
            .windows
            .iter()
            .map(|w| (w.id.clone(), w.tabs.iter().map(|t| t.id.clone()).collect()))
            .collect();
        if bucket.object_keys().is_empty() {
            assert_eq!(structure_a.len(), 1);
            assert_eq!(structure_b.len(), 1);
        } else {
            assert_eq!(structure_a, structure_b);
            // Every live tab's text must match across both devices AND match live CodeMirror mirrors!
            for (_, tabs) in &structure_a {
                for tid_str in tabs {
                    let tid: u64 = tid_str.parse().unwrap();
                    let ta = a.open_tab(tid).await.unwrap().text;
                    let tb = b.open_tab(tid).await.unwrap().text;
                    assert_eq!(ta, tb, "note {tid} diverged between A and B");
                    if let Some(m) = mirrors_a.get(&tid) {
                        assert_eq!(*m, ta, "CodeMirror mirror A drifted for note {tid}");
                    }
                    if let Some(m) = mirrors_b.get(&tid) {
                        assert_eq!(*m, tb, "CodeMirror mirror B drifted for note {tid}");
                    }
                }
            }
        }
    });
}
