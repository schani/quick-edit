//! Hegel (`hegel.dev`) property-based tests for QuickEdit's crypto, batch framing,
//! sync code serialization, Unicode text diffing, note conversion, and Workspace CRDT.

use std::collections::BTreeSet;

use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use hegel::{TestCase, generators as gs};
use loro::{ContainerTrait as _, ExportMode, LoroDoc, event::Diff};

use crate::{
    bucket::{Batch, DocKey, SyncCode},
    model::{byte_edits, note_from_text, title_of},
    state::{ArchivedTab, State, TabState, WindowState},
    store::{open_with, seal_with},
    workspace::Workspace,
};

#[hegel::test]
fn seal_and_open_roundtrip_and_tamper_detection(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let other_key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let plaintext = tc.draw(gs::binary().max_size(1024));
    let aad = tc.draw(gs::binary().max_size(128));
    let other_aad = tc.draw(gs::binary().max_size(128));

    let cipher = XChaCha20Poly1305::new(&key.into());
    let sealed1 = seal_with(&cipher, &plaintext, &aad).expect("seal_with");
    let sealed2 = seal_with(&cipher, &plaintext, &aad).expect("seal_with");

    // Round-trip succeeds.
    assert_eq!(open_with(&cipher, &sealed1, &aad).unwrap(), plaintext);
    assert_eq!(open_with(&cipher, &sealed2, &aad).unwrap(), plaintext);
    // Fresh random nonces make ciphertexts distinct.
    assert_ne!(sealed1, sealed2);

    // Wrong AAD fails authentication.
    if other_aad != aad {
        assert!(open_with(&cipher, &sealed1, &other_aad).is_err());
    }
    // Wrong key fails authentication.
    if other_key != key {
        let wrong = XChaCha20Poly1305::new(&other_key.into());
        assert!(open_with(&wrong, &sealed1, &aad).is_err());
    }

    // Any single-byte bit flip anywhere in magic, nonce, ciphertext, or tag fails.
    let flip_idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(sealed1.len() - 1));
    let flip_mask = tc.draw(gs::integers::<u8>().min_value(1).max_value(u8::MAX));
    let mut tampered = sealed1.clone();
    tampered[flip_idx] ^= flip_mask;
    assert!(open_with(&cipher, &tampered, &aad).is_err());

    // Any truncation fails.
    let trunc_len = tc.draw(gs::integers::<usize>().min_value(0).max_value(sealed1.len() - 1));
    assert!(open_with(&cipher, &sealed1[..trunc_len], &aad).is_err());
}

#[hegel::test]
fn batch_encode_decode_roundtrip(tc: TestCase) {
    let count = tc.draw(gs::integers::<usize>().min_value(0).max_value(20));
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let is_workspace = tc.draw(gs::booleans());
        let key = if is_workspace {
            DocKey::Workspace
        } else {
            DocKey::Note(tc.draw(gs::integers::<u64>()))
        };
        let payload = tc.draw(gs::binary().max_size(256));
        entries.push((key, payload));
    }
    let batch = Batch(entries);
    let encoded = batch.encode();
    let decoded = Batch::decode(&encoded).expect("valid batch decodes");
    assert_eq!(decoded, batch);

    // Truncating any non-empty encoded batch must never panic and must either
    // error or decode a strict prefix of entries.
    if !encoded.is_empty() {
        let cut = tc.draw(gs::integers::<usize>().min_value(0).max_value(encoded.len() - 1));
        if let Ok(partial) = Batch::decode(&encoded[..cut]) {
            assert!(partial.0.len() < batch.0.len());
        }
    }
}

#[hegel::test]
fn batch_decode_arbitrary_bytes_never_panics(tc: TestCase) {
    let garbage = tc.draw(gs::binary().max_size(512));
    let _ = Batch::decode(&garbage);
}

#[hegel::test]
fn sync_code_roundtrip(tc: TestCase) {
    let host = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
            .min_size(1)
            .max_size(20),
    );
    let bucket = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
            .min_size(1)
            .max_size(20),
    );
    let prefix = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789/_-")
            .max_size(20),
    );
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));

    let code = SyncCode::for_test(format!("https://{host}.example.com"), bucket, prefix, key);
    let encoded = code.encode();
    let parsed = SyncCode::parse(&encoded).expect("parse encoded sync code");
    assert_eq!(parsed.endpoint, code.endpoint);
    assert_eq!(parsed.bucket, code.bucket);
    assert_eq!(parsed.prefix, code.prefix);
    assert_eq!(parsed.encode(), encoded);

    // Malformed endpoints, non-http(s) schemes, or empty bucket names must be rejected
    // at parse time (before `join_sync` persists anything to Keychain).
    let bad_endpoint = SyncCode::for_test("not a url".into(), code.bucket.clone(), String::new(), key);
    assert!(SyncCode::parse(&bad_endpoint.encode()).is_err());
    let bad_scheme = SyncCode::for_test("file:///tmp".into(), code.bucket.clone(), String::new(), key);
    assert!(SyncCode::parse(&bad_scheme.encode()).is_err());
    let empty_bucket = SyncCode::for_test(code.endpoint.clone(), String::new(), String::new(), key);
    assert!(SyncCode::parse(&empty_bucket.encode()).is_err());
}

/// Applies Zed-style byte-range edits (ordered, non-overlapping offsets into `old`)
/// to produce the new string, mirroring `Buffer::edit`.
fn apply_byte_edits(old: &str, edits: &[(std::ops::Range<usize>, String)]) -> String {
    let mut out = String::with_capacity(old.len());
    let mut cursor = 0;
    for (range, replacement) in edits {
        assert!(
            range.start >= cursor && range.start <= range.end && range.end <= old.len(),
            "invalid edit range {range:?} for len {} (cursor {cursor})",
            old.len()
        );
        assert!(
            old.is_char_boundary(range.start) && old.is_char_boundary(range.end),
            "edit range {range:?} splits UTF-8 codepoint in {old:?}"
        );
        out.push_str(&old[cursor..range.start]);
        out.push_str(replacement);
        cursor = range.end;
    }
    out.push_str(&old[cursor..]);
    out
}

#[hegel::test]
fn byte_edits_matches_loro_diff_on_unicode(tc: TestCase) {
    // Include ASCII, accented Latin, CJK, and 4-byte emoji (surrogate pairs in UTF-16).
    let alphabet = "abc 123\n#éü日本語🚀🎉👨\u{200d}👩\u{200d}👧";
    let initial = tc.draw(gs::text().alphabet(alphabet).max_size(80));

    let doc_a = LoroDoc::new();
    doc_a.set_peer_id(1).unwrap();
    doc_a.get_text("text").insert(0, &initial).unwrap();
    doc_a.commit();

    let doc_b = LoroDoc::new();
    doc_b.set_peer_id(2).unwrap();
    doc_b
        .import(&doc_a.export(ExportMode::Snapshot).unwrap())
        .unwrap();

    // Perform random concurrent edits on both A and B.
    let ops = tc.draw(gs::integers::<usize>().min_value(1).max_value(12));
    for _ in 0..ops {
        let on_a = tc.draw(gs::booleans());
        let doc = if on_a { &doc_a } else { &doc_b };
        let text = doc.get_text("text");
        let cur = text.to_string();
        let char_len = cur.chars().count();
        let do_insert = tc.draw(gs::booleans()) || char_len == 0;
        if do_insert {
            let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(char_len));
            let s = tc.draw(gs::text().alphabet(alphabet).min_size(1).max_size(12));
            text.insert(pos, &s).unwrap();
        } else {
            let pos = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(char_len - 1),
            );
            let max_del = (char_len - pos).min(8);
            let len = tc.draw(gs::integers::<usize>().min_value(1).max_value(max_del));
            text.delete(pos, len).unwrap();
        }
        doc.commit();
    }

    // Now mirror `Doc::apply_remote`: merge B into A, diff `before..after`, apply `byte_edits`.
    let before = doc_a.state_frontiers();
    let old = doc_a.get_text("text").to_string();
    let b_updates = doc_b.export(ExportMode::all_updates()).unwrap();
    doc_a.import(&b_updates).unwrap();
    let text = doc_a.get_text("text");
    let diff = doc_a.diff(&before, &doc_a.state_frontiers()).unwrap();
    let edits: Vec<_> = diff
        .iter()
        .filter(|(id, _)| **id == text.id())
        .flat_map(|(_, d)| match d {
            Diff::Text(deltas) => byte_edits(&old, deltas),
            _ => Vec::new(),
        })
        .collect();

    let applied = apply_byte_edits(&old, &edits);
    let expected = text.to_string();
    assert_eq!(
        applied, expected,
        "byte_edits diverged from LoroText on Unicode diff (old={old:?}, edits={edits:?})"
    );
}

#[hegel::test]
fn title_of_and_note_from_text_invariants(tc: TestCase) {
    let text = tc.draw(gs::text().max_size(200));
    let title = title_of(&text);
    // Title is at most 40 chars + optional ellipsis.
    assert!(title.chars().count() <= 41);
    assert!(!title.contains('\n'));
    if text.chars().all(|c| c == '#' || c.is_whitespace()) {
        assert!(title.is_empty());
    }

    // Plain-text migration produces a valid Loro snapshot with normalized line endings,
    // and migrating a Loro snapshot is a no-op (`Ok(None)`).
    let migrated = note_from_text(text.as_bytes()).expect("migrate plain text");
    if let Some(snapshot) = migrated {
        let doc = LoroDoc::new();
        doc.import(&snapshot).expect("import migrated snapshot");
        let mut expected = text.clone();
        text::LineEnding::normalize(&mut expected);
        assert_eq!(doc.get_text("text").to_string(), expected);
        assert!(
            note_from_text(&snapshot).expect("idempotent check").is_none(),
            "already-Loro snapshot should not be re-migrated"
        );
    }
}

#[hegel::test]
fn state_normalize_establishes_invariants(tc: TestCase) {
    let num_windows = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
    let mut windows = Vec::with_capacity(num_windows);
    for _ in 0..num_windows {
        let num_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
        let tabs: Vec<TabState> = (0..num_tabs)
            .map(|_| TabState {
                // Intentionally draw from a small range including 0 to force collisions.
                id: tc.draw(gs::integers::<u64>().min_value(0).max_value(8)),
                ..Default::default()
            })
            .collect();
        let active_tab = tc.draw(gs::integers::<u64>().min_value(0).max_value(10));
        windows.push(WindowState {
            id: tc.draw(gs::integers::<u64>().min_value(0).max_value(4)),
            tabs,
            active_tab,
            open: tc.draw(gs::booleans()),
            bounds: None,
            last_activated: 0,
        });
    }
    let num_archived = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
    let archived: Vec<ArchivedTab> = (0..num_archived)
        .map(|_| ArchivedTab {
            id: tc.draw(gs::integers::<u64>().min_value(0).max_value(8)),
            archived_at: tc.draw(gs::integers::<u64>().min_value(0).max_value(1000)),
        })
        .collect();
    let mut state = State {
        windows,
        archived,
        ..Default::default()
    };
    state.normalize();

    let mut seen_windows = std::collections::HashSet::new();
    let mut seen_tabs = std::collections::HashSet::new();
    for w in &state.windows {
        assert_ne!(w.id, 0, "window id must be non-zero");
        assert!(seen_windows.insert(w.id), "duplicate window id {}", w.id);
        assert!(!w.tabs.is_empty(), "every window must have at least one tab");
        for t in &w.tabs {
            assert_ne!(t.id, 0, "tab id must be non-zero");
            assert!(seen_tabs.insert(t.id), "duplicate live tab id {}", t.id);
        }
        assert!(
            w.tabs.iter().any(|t| t.id == w.active_tab),
            "active_tab must belong to window"
        );
    }
    let mut seen_archived = std::collections::HashSet::new();
    for a in &state.archived {
        assert_ne!(a.id, 0, "archived tab id must be non-zero");
        assert!(
            !seen_tabs.contains(&a.id),
            "tab {} is both live and archived",
            a.id
        );
        assert!(
            seen_archived.insert(a.id),
            "duplicate archived tab id {}",
            a.id
        );
    }

    // Normalization must be idempotent.
    let before = canonical_structure(&state);
    state.normalize();
    let after = canonical_structure(&state);
    assert_eq!(before, after, "State::normalize must be idempotent");
}

fn canonical_structure(state: &State) -> (Vec<(u64, Vec<u64>)>, BTreeSet<(u64, u64)>) {
    let mut windows: Vec<(u64, Vec<u64>)> = state
        .windows
        .iter()
        .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
        .collect();
    windows.sort_by_key(|(id, _)| *id);
    let archived: BTreeSet<(u64, u64)> = state
        .archived
        .iter()
        .map(|a| (a.id, a.archived_at))
        .collect();
    (windows, archived)
}

#[hegel::test]
fn workspace_crdt_concurrent_convergence(tc: TestCase) {
    // Initialize two replicas from a shared starting workspace.
    let mut ws_a = Workspace::load(None).unwrap();
    ws_a.doc().set_peer_id(1).unwrap();
    let mut state_a = State {
        windows: vec![WindowState {
            id: 1,
            tabs: vec![
                TabState {
                    id: 10,
                    ..Default::default()
                },
                TabState {
                    id: 11,
                    ..Default::default()
                },
            ],
            active_tab: 10,
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    ws_a.update(&state_a).unwrap();

    let snap = ws_a.snapshot().unwrap();
    let mut ws_b = Workspace::load(Some(&snap)).unwrap();
    ws_b.doc().set_peer_id(2).unwrap();
    let mut state_b = ws_b.project(State::default());

    let mut next_id = 100u64;
    let steps = tc.draw(gs::integers::<usize>().min_value(1).max_value(20));
    for _ in 0..steps {
        let on_a = tc.draw(gs::booleans());
        let (ws, st) = if on_a {
            (&mut ws_a, &mut state_a)
        } else {
            (&mut ws_b, &mut state_b)
        };
        let action = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
        match action {
            0 => {
                // Add a new window with a new tab.
                next_id += 2;
                let wid = next_id - 1;
                let tid = next_id;
                st.windows.push(WindowState {
                    id: wid,
                    tabs: vec![TabState {
                        id: tid,
                        ..Default::default()
                    }],
                    active_tab: tid,
                    open: true,
                    bounds: None,
                    last_activated: 0,
                });
            }
            1 if !st.windows.is_empty() => {
                // Add a new tab to an existing window.
                let wi = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                next_id += 1;
                st.windows[wi].tabs.push(TabState {
                    id: next_id,
                    ..Default::default()
                });
            }
            2 if !st.windows.is_empty() => {
                // Reorder tabs within a window.
                let wi = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                let len = st.windows[wi].tabs.len();
                if len >= 2 {
                    let from = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                    let to = tc.draw(gs::integers::<usize>().min_value(0).max_value(len - 1));
                    let tab = st.windows[wi].tabs.remove(from);
                    st.windows[wi].tabs.insert(to, tab);
                }
            }
            3 if st.windows.len() >= 2 => {
                // Move a tab between windows (leaving source non-empty).
                let from_w = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                let to_w = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                if from_w != to_w && st.windows[from_w].tabs.len() >= 2 {
                    let ti = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(st.windows[from_w].tabs.len() - 1),
                    );
                    let tab = st.windows[from_w].tabs.remove(ti);
                    st.windows[to_w].tabs.push(tab);
                }
            }
            4 if !st.windows.is_empty() => {
                // Archive a tab (keeping at least 1 tab in the window).
                let wi = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                if st.windows[wi].tabs.len() >= 2 {
                    let ti = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(st.windows[wi].tabs.len() - 1),
                    );
                    let tab = st.windows[wi].tabs.remove(ti);
                    st.archived.push(ArchivedTab {
                        id: tab.id,
                        archived_at: 1000 + tab.id,
                    });
                }
            }
            5 if st.windows.len() >= 2 => {
                // Discard an entire window (like closing an empty window).
                let wi = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(st.windows.len() - 1),
                );
                st.windows.remove(wi);
            }
            _ => {}
        }
        ws.update(st).unwrap();
    }

    // Exchange updates in both directions and verify strong eventual consistency.
    let upd_a = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b = ws_b.doc().export(ExportMode::all_updates()).unwrap();
    ws_a.import(&[upd_b]).unwrap();
    ws_b.import(&[upd_a]).unwrap();

    let proj_a = ws_a.project(state_a);
    let proj_b = ws_b.project(state_b);
    assert_eq!(
        canonical_structure(&proj_a),
        canonical_structure(&proj_b),
        "replicas diverged after merging workspace CRDT updates"
    );
}

/// Reproduces a CRDT clobbering bug in `Workspace::update`:
/// When Replica A closes/deletes the first tab of `[t0, t1, t2]`, it should only delete `t0`,
/// NOT emit spurious `mov_to` ops on `t1` and `t2`. If it emits spurious moves before deleting
/// `t0`, those moves clobber Replica B's concurrent reorder of `t1` and `t2`!
#[hegel::test]
fn workspace_delete_first_tab_preserves_concurrent_reorder(tc: TestCase) {
    let a_higher_peer = tc.draw(gs::booleans());
    let (peer_a, peer_b) = if a_higher_peer { (20, 10) } else { (10, 20) };
    let extra_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
    let tab_ids: Vec<u64> = (0..(3 + extra_tabs)).map(|i| 10 + i as u64).collect();

    let mut ws_a = Workspace::load(None).unwrap();
    ws_a.doc().set_peer_id(peer_a).unwrap();
    let make_state = || State {
        windows: vec![WindowState {
            id: 1,
            tabs: tab_ids
                .iter()
                .map(|&id| TabState {
                    id,
                    ..Default::default()
                })
                .collect(),
            active_tab: tab_ids[0],
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    ws_a.update(&make_state()).unwrap();

    let snap = ws_a.snapshot().unwrap();
    let mut ws_b = Workspace::load(Some(&snap)).unwrap();
    ws_b.doc().set_peer_id(peer_b).unwrap();

    // Replica A deletes the first tab (`tab_ids[0]`), leaving `[t1, t2, ...]`.
    let mut state_a = make_state();
    state_a.windows[0].tabs.remove(0);
    ws_a.update(&state_a).unwrap();

    // Concurrently, Replica B swaps `t1` and `t2` (moving `t2` before `t1`).
    let mut state_b = make_state();
    state_b.windows[0].tabs.swap(1, 2);
    ws_b.update(&state_b).unwrap();

    // Merge both ways.
    let upd_a = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b = ws_b.doc().export(ExportMode::all_updates()).unwrap();
    ws_a.import(&[upd_b]).unwrap();
    ws_b.import(&[upd_a]).unwrap();

    let proj_a = ws_a.project(state_a);
    let proj_b = ws_b.project(state_b);
    let order_a: Vec<u64> = proj_a.windows[0].tabs.iter().map(|t| t.id).collect();
    let order_b: Vec<u64> = proj_b.windows[0].tabs.iter().map(|t| t.id).collect();
    assert_eq!(order_a, order_b);

    let mut expected = tab_ids[1..].to_vec();
    expected.swap(0, 1);
    assert_eq!(
        order_a, expected,
        "deleting the first tab on replica A (peer {peer_a}) clobbered replica B's (peer {peer_b}) concurrent reorder"
    );
}

/// Verifies `Store::doc_is_empty`, `read_doc`, `write_doc`, and `archive_doc` behave
/// consistently across live (`docs/`) and archived (`archive/`) notes.
#[hegel::test(test_cases = 20)]
fn store_archive_and_doc_is_empty(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let id = tc.draw(gs::integers::<u64>().min_value(1).max_value(100_000));
    let content1 = tc.draw(gs::binary().min_size(1).max_size(128));
    let content2 = tc.draw(gs::binary().min_size(1).max_size(128));

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-store-test-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    assert!(store.doc_is_empty(id));
    assert_eq!(store.read_doc(id).unwrap(), None);

    store.write_doc(id, &content1).unwrap();
    assert!(!store.doc_is_empty(id));
    assert_eq!(store.read_doc(id).unwrap().as_deref(), Some(content1.as_slice()));

    store.archive_doc(id).unwrap();
    // An archived document still has content on disk and is NOT empty!
    assert_eq!(store.read_doc(id).unwrap().as_deref(), Some(content1.as_slice()));
    assert!(
        !store.doc_is_empty(id),
        "archived document {id} was falsely reported as empty by Store::doc_is_empty"
    );

    store.write_doc(id, &content2).unwrap();
    assert_eq!(store.read_doc(id).unwrap().as_deref(), Some(content2.as_slice()));
    assert!(store.doc_ids().unwrap().contains(&id));

    store.unarchive_doc(id).unwrap();
    assert!(!store.doc_is_empty(id));
    assert_eq!(store.read_doc(id).unwrap().as_deref(), Some(content2.as_slice()));
    assert!(dir.join("docs").join(format!("{id}.qe")).exists());
    assert!(!dir.join("archive").join(format!("{id}.qe")).exists());

    let _ = std::fs::remove_dir_all(&dir);
}

struct ReplicaNode {
    dir: std::path::PathBuf,
    store: crate::store::Store,
    workspace: Workspace,
    state: State,
}

impl ReplicaNode {
    fn new(peer: u64, key: [u8; 32], initial_ws: Option<&[u8]>) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "quick-edit-ws-store-{}-{}-{}",
            std::process::id(),
            peer,
            getrandom::u64().unwrap()
        ));
        let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();
        let workspace = Workspace::load(initial_ws).unwrap();
        workspace.doc().set_peer_id(peer).unwrap();
        let state = workspace.project(State::default());
        Self {
            dir,
            store,
            workspace,
            state,
        }
    }

    /// Mirrors `Model::apply_remote_workspace` for on-disk `docs/` and `archive/` placement.
    fn sync_from(&mut self, other: &ReplicaNode) {
        for id in other.store.doc_ids().unwrap() {
            let Some(remote_bytes) = other.store.read_doc(id).unwrap() else {
                continue;
            };
            let doc = LoroDoc::new();
            if let Some(local_bytes) = self.store.read_doc(id).unwrap() {
                doc.import(&local_bytes).unwrap();
            }
            doc.import(&remote_bytes).unwrap();
            self.store
                .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                .unwrap();
        }
        self.workspace.update(&self.state).unwrap();
        let upd = other
            .workspace
            .doc()
            .export(ExportMode::all_updates())
            .unwrap();
        self.workspace.import(&[upd]).unwrap();
        let local = std::mem::take(&mut self.state);
        self.state = self.workspace.project(local);
        self.state.normalize();
        for tab in &self.state.archived {
            self.store.archive_doc(tab.id).unwrap();
        }
        for w in &self.state.windows {
            for t in &w.tabs {
                self.store.unarchive_doc(t.id).unwrap();
            }
        }
    }

    fn check_store_invariants(&self) {
        let mut live = BTreeSet::new();
        for w in &self.state.windows {
            for t in &w.tabs {
                live.insert(t.id);
                let live_file = self.dir.join("docs").join(format!("{}.qe", t.id));
                let arch_file = self.dir.join("archive").join(format!("{}.qe", t.id));
                assert!(
                    !arch_file.exists(),
                    "live tab {} still has file in archive/",
                    t.id
                );
                assert_eq!(self.store.doc_is_empty(t.id), !live_file.exists());
            }
        }
        for a in &self.state.archived {
            assert!(!live.contains(&a.id), "tab {} is both live and archived", a.id);
            let live_file = self.dir.join("docs").join(format!("{}.qe", a.id));
            let arch_file = self.dir.join("archive").join(format!("{}.qe", a.id));
            assert!(
                !live_file.exists(),
                "archived tab {} still has file in docs/",
                a.id
            );
            assert_eq!(self.store.doc_is_empty(a.id), !arch_file.exists());
        }
    }
}

impl Drop for ReplicaNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct WorkspaceStoreMachine {
    replicas: [ReplicaNode; 2],
    next_id: u64,
}

impl WorkspaceStoreMachine {
    fn add_tab_with_content(&mut self, tc: TestCase) {
        let idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        self.next_id += 1;
        let tid = self.next_id;
        let text = tc.draw(gs::text().alphabet("abc123 🚀").min_size(1).max_size(12));
        let r = &mut self.replicas[idx];
        if r.state.windows.is_empty() {
            return;
        }
        let wi = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows.len() - 1),
        );
        r.state.windows[wi].tabs.push(TabState {
            id: tid,
            ..Default::default()
        });
        let doc = LoroDoc::new();
        doc.set_peer_id((idx as u64 + 1) * 1000 + tid).unwrap();
        doc.get_text("text").insert(0, &text).unwrap();
        doc.commit();
        r.store
            .write_doc(tid, &doc.export(ExportMode::Snapshot).unwrap())
            .unwrap();
        r.workspace.update(&r.state).unwrap();
    }

    fn add_window(&mut self, tc: TestCase) {
        let idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        self.next_id += 2;
        let wid = self.next_id - 1;
        let tid = self.next_id;
        let r = &mut self.replicas[idx];
        r.state.windows.push(WindowState {
            id: wid,
            tabs: vec![TabState {
                id: tid,
                ..Default::default()
            }],
            active_tab: tid,
            open: true,
            bounds: None,
            last_activated: 0,
        });
        r.workspace.update(&r.state).unwrap();
    }

    fn archive_tab(&mut self, tc: TestCase) {
        let idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let r = &mut self.replicas[idx];
        if r.state.windows.is_empty() {
            return;
        }
        let wi = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows.len() - 1),
        );
        if r.state.windows[wi].tabs.len() < 2 {
            return;
        }
        let ti = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows[wi].tabs.len() - 1),
        );
        let tab = r.state.windows[wi].tabs.remove(ti);
        if r.store.doc_is_empty(tab.id) {
            r.store.delete_doc(tab.id);
        } else {
            r.store.archive_doc(tab.id).unwrap();
            r.state.archived.push(ArchivedTab {
                id: tab.id,
                archived_at: 1000 + tab.id,
            });
        }
        r.workspace.update(&r.state).unwrap();
    }

    fn unarchive_tab(&mut self, tc: TestCase) {
        let idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let r = &mut self.replicas[idx];
        if r.state.archived.is_empty() || r.state.windows.is_empty() {
            return;
        }
        let ai = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.archived.len() - 1),
        );
        let arch = r.state.archived.remove(ai);
        let wi = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows.len() - 1),
        );
        r.store.unarchive_doc(arch.id).unwrap();
        r.state.windows[wi].tabs.push(TabState {
            id: arch.id,
            ..Default::default()
        });
        r.workspace.update(&r.state).unwrap();
    }

    fn reorder_or_move_tab(&mut self, tc: TestCase) {
        let idx = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
        let r = &mut self.replicas[idx];
        if r.state.windows.is_empty() {
            return;
        }
        let from_w = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows.len() - 1),
        );
        let to_w = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows.len() - 1),
        );
        if r.state.windows[from_w].tabs.len() < 2 {
            return;
        }
        let from_t = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(r.state.windows[from_w].tabs.len() - 1),
        );
        let tab = r.state.windows[from_w].tabs.remove(from_t);
        let max_to = r.state.windows[to_w].tabs.len();
        let to_t = tc.draw(gs::integers::<usize>().min_value(0).max_value(max_to));
        r.state.windows[to_w].tabs.insert(to_t, tab);
        r.workspace.update(&r.state).unwrap();
    }

    fn sync_one_way(&mut self, tc: TestCase) {
        let a_to_b = tc.draw(gs::booleans());
        let [a, b] = &mut self.replicas;
        if a_to_b {
            b.sync_from(a);
        } else {
            a.sync_from(b);
        }
    }

    fn store_layout_matches_state(&self) {
        for r in &self.replicas {
            r.check_store_invariants();
        }
    }
}

#[hegel::test(test_cases = 25)]
fn hegel_workspace_and_store_state_machine(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let mut seed_ws = Workspace::load(None).unwrap();
    seed_ws.doc().set_peer_id(1).unwrap();
    let init_state = State {
        windows: vec![WindowState {
            id: 1,
            tabs: vec![TabState {
                id: 10,
                ..Default::default()
            }],
            active_tab: 10,
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    seed_ws.update(&init_state).unwrap();
    let snap = seed_ws.snapshot().unwrap();

    let m = WorkspaceStoreMachine {
        replicas: [
            ReplicaNode::new(1, key, Some(&snap)),
            ReplicaNode::new(2, key, Some(&snap)),
        ],
        next_id: 100,
    };
    let m_cell = std::sync::Arc::new(std::sync::Mutex::new(m));
    struct Runner(std::sync::Arc<std::sync::Mutex<WorkspaceStoreMachine>>);
    #[hegel::state_machine]
    impl Runner {
        #[rule(weight = 3)]
        fn add_tab_with_content(&mut self, tc: TestCase) {
            self.0.lock().unwrap().add_tab_with_content(tc);
        }
        #[rule(weight = 2)]
        fn add_window(&mut self, tc: TestCase) {
            self.0.lock().unwrap().add_window(tc);
        }
        #[rule(weight = 2)]
        fn archive_tab(&mut self, tc: TestCase) {
            self.0.lock().unwrap().archive_tab(tc);
        }
        #[rule(weight = 2)]
        fn unarchive_tab(&mut self, tc: TestCase) {
            self.0.lock().unwrap().unarchive_tab(tc);
        }
        #[rule(weight = 2)]
        fn reorder_or_move_tab(&mut self, tc: TestCase) {
            self.0.lock().unwrap().reorder_or_move_tab(tc);
        }
        #[rule(weight = 3)]
        fn sync_one_way(&mut self, tc: TestCase) {
            self.0.lock().unwrap().sync_one_way(tc);
        }
        #[invariant(always_run)]
        fn store_layout_matches_state(&self, _: TestCase) {
            self.0.lock().unwrap().store_layout_matches_state();
        }
    }

    hegel::stateful::machine(Runner(m_cell.clone()))
        .steps(25)
        .run(tc);

    // Final bidirectional sync: both replicas must converge identically on workspace AND Store.
    let mut guard = m_cell.lock().unwrap();
    let [a, b] = &mut guard.replicas;
    a.sync_from(b);
    b.sync_from(a);
    a.check_store_invariants();
    b.check_store_invariants();
    assert_eq!(
        canonical_structure(&a.state),
        canonical_structure(&b.state),
        "replicas diverged on workspace structure"
    );
    let ids_a: BTreeSet<u64> = a.store.doc_ids().unwrap().into_iter().collect();
    let ids_b: BTreeSet<u64> = b.store.doc_ids().unwrap().into_iter().collect();
    assert_eq!(ids_a, ids_b, "replicas diverged on stored doc_ids");
    for id in ids_a {
        let doc_a = LoroDoc::new();
        doc_a.import(&a.store.read_doc(id).unwrap().unwrap()).unwrap();
        let doc_b = LoroDoc::new();
        doc_b.import(&b.store.read_doc(id).unwrap().unwrap()).unwrap();
        assert_eq!(
            doc_a.get_text("text").to_string(),
            doc_b.get_text("text").to_string(),
            "replicas diverged on stored note {id}"
        );
    }
}

/// Reproduces Bug I: importing an untouched blank note's Loro snapshot via
/// `apply_to_stored_note` must NOT write a file on disk or flip `store.doc_is_empty(id)`
/// to `false`, whereas a note with actual history (even if text was later cleared) MUST
/// be persisted so CRDT tombstones survive.
#[hegel::test(test_cases = 20)]
fn apply_to_stored_note_preserves_blank_invariant(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let blank_id = tc.draw(gs::integers::<u64>().min_value(1).max_value(50_000));
    let cleared_id = blank_id + 50_001;
    let body = tc.draw(gs::text().min_size(1).max_size(40));

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-blank-note-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    // 1. Untouched LoroDoc exported as Snapshot (oplog_vv is empty).
    let blank_doc = LoroDoc::new();
    let blank_snap = blank_doc.export(ExportMode::Snapshot).unwrap();
    crate::model::apply_to_stored_note(&store, blank_id, &[blank_snap]).unwrap();
    assert!(
        store.doc_is_empty(blank_id),
        "Bug I: untouched blank snapshot created a file for note {blank_id}"
    );
    assert!(
        !store.doc_ids().unwrap().contains(&blank_id),
        "Bug I: untouched blank note {blank_id} appeared in store.doc_ids()"
    );

    // 2. A note that was edited and then cleared has non-empty oplog_vv and MUST be kept.
    let cleared_doc = LoroDoc::new();
    let text = cleared_doc.get_text("text");
    text.insert(0, &body).unwrap();
    let char_len = body.chars().count();
    text.delete(0, char_len).unwrap();
    cleared_doc.commit();
    let cleared_snap = cleared_doc.export(ExportMode::Snapshot).unwrap();
    crate::model::apply_to_stored_note(&store, cleared_id, &[cleared_snap]).unwrap();
    assert!(
        !store.doc_is_empty(cleared_id),
        "note with non-empty CRDT history must be persisted"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Reproduces Bug J: two replicas concurrently move the last two tabs out of Window 1
/// into Window 2. Merging leaves Window 1 with zero children in the CRDT tree.
/// Projecting + normalizing + re-updating + re-syncing must NOT fabricate diverging
/// random ghost tabs on each replica; Window 1 should vanish cleanly and both replicas
/// must converge with only Window 2 containing all tabs.
#[hegel::test(test_cases = 20)]
fn workspace_concurrent_empty_window_no_ghost_tabs(tc: TestCase) {
    let a_higher_peer = tc.draw(gs::booleans());
    let (peer_a, peer_b) = if a_higher_peer { (20, 10) } else { (10, 20) };
    let archive_instead_of_move = tc.draw(gs::booleans());

    let mut ws_a = Workspace::load(None).unwrap();
    ws_a.doc().set_peer_id(peer_a).unwrap();
    let make_init = || State {
        windows: vec![
            WindowState {
                id: 1,
                tabs: vec![
                    TabState { id: 10, ..Default::default() },
                    TabState { id: 11, ..Default::default() },
                ],
                active_tab: 10,
                open: true,
                bounds: None,
                last_activated: 1,
            },
            WindowState {
                id: 2,
                tabs: vec![TabState { id: 20, ..Default::default() }],
                active_tab: 20,
                open: true,
                bounds: None,
                last_activated: 2,
            },
        ],
        ..Default::default()
    };
    ws_a.update(&make_init()).unwrap();

    let snap = ws_a.snapshot().unwrap();
    let mut ws_b = Workspace::load(Some(&snap)).unwrap();
    ws_b.doc().set_peer_id(peer_b).unwrap();

    // Replica A removes tab 10 from Window 1 (moves to Window 2 or archives).
    let mut state_a = make_init();
    let t10 = state_a.windows[0].tabs.remove(0);
    if archive_instead_of_move {
        state_a.archived.push(ArchivedTab { id: t10.id, archived_at: 100 });
    } else {
        state_a.windows[1].tabs.push(t10);
    }
    ws_a.update(&state_a).unwrap();

    // Replica B concurrently removes tab 11 from Window 1.
    let mut state_b = make_init();
    let t11 = state_b.windows[0].tabs.remove(1);
    if archive_instead_of_move {
        state_b.archived.push(ArchivedTab { id: t11.id, archived_at: 200 });
    } else {
        state_b.windows[1].tabs.push(t11);
    }
    ws_b.update(&state_b).unwrap();

    // Round 1 merge — mirrors `Model::apply_remote_workspace`:
    // project -> normalize -> save_state_now (`workspace.update(&state)`).
    let upd_a1 = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b1 = ws_b.doc().export(ExportMode::all_updates()).unwrap();

    ws_a.import(&[upd_b1]).unwrap();
    state_a = ws_a.project(state_a);
    state_a.normalize();
    ws_a.update(&state_a).unwrap();

    ws_b.import(&[upd_a1]).unwrap();
    state_b = ws_b.project(state_b);
    state_b.normalize();
    ws_b.update(&state_b).unwrap();

    // Round 2 merge: if either replica fabricated a random ghost tab, it now spreads!
    let upd_a2 = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b2 = ws_b.doc().export(ExportMode::all_updates()).unwrap();
    ws_a.import(&[upd_b2]).unwrap();
    state_a = ws_a.project(state_a);
    state_a.normalize();
    ws_b.import(&[upd_a2]).unwrap();
    state_b = ws_b.project(state_b);
    state_b.normalize();

    assert_eq!(
        canonical_structure(&state_a),
        canonical_structure(&state_b),
        "replicas diverged after concurrent empty window merge"
    );
    assert!(
        state_a.window(1).is_none(),
        "Bug J: empty Window 1 survived with fabricated ghost tab(s): {:?}",
        state_a.window(1).map(|w| w.tabs.iter().map(|t| t.id).collect::<Vec<_>>())
    );
    let all_live_ids: BTreeSet<u64> = state_a
        .windows
        .iter()
        .flat_map(|w| w.tabs.iter().map(|t| t.id))
        .collect();
    if archive_instead_of_move {
        assert_eq!(all_live_ids, BTreeSet::from([20]));
    } else {
        assert_eq!(all_live_ids, BTreeSet::from([10, 11, 20]));
    }
}

/// Probes LoroTree + Workspace behavior when Replica A deletes Window 1 while Replica B
/// concurrently adds a new tab (or moves an existing tab) into Window 1.
#[hegel::test(test_cases = 20)]
fn workspace_concurrent_delete_window_vs_add_tab(tc: TestCase) {
    let a_higher_peer = tc.draw(gs::booleans());
    let (peer_a, peer_b) = if a_higher_peer { (20, 10) } else { (10, 20) };
    let move_existing = tc.draw(gs::booleans());

    let mut ws_a = Workspace::load(None).unwrap();
    ws_a.doc().set_peer_id(peer_a).unwrap();
    let make_init = || State {
        windows: vec![
            WindowState {
                id: 1,
                tabs: vec![TabState { id: 10, ..Default::default() }],
                active_tab: 10,
                open: true,
                bounds: None,
                last_activated: 1,
            },
            WindowState {
                id: 2,
                tabs: vec![
                    TabState { id: 20, ..Default::default() },
                    TabState { id: 21, ..Default::default() },
                ],
                active_tab: 20,
                open: true,
                bounds: None,
                last_activated: 2,
            },
        ],
        ..Default::default()
    };
    ws_a.update(&make_init()).unwrap();

    let snap = ws_a.snapshot().unwrap();
    let mut ws_b = Workspace::load(Some(&snap)).unwrap();
    ws_b.doc().set_peer_id(peer_b).unwrap();

    // Replica A closes/discards Window 1 (removes window 1 and its blank tab 10).
    let mut state_a = make_init();
    state_a.windows.retain(|w| w.id != 1);
    ws_a.update(&state_a).unwrap();

    // Replica B concurrently adds tab 30 to Window 1 (or moves tab 21 into Window 1).
    let mut state_b = make_init();
    if move_existing {
        let t21 = state_b.windows[1].tabs.remove(1);
        state_b.windows[0].tabs.push(t21);
    } else {
        state_b.windows[0].tabs.push(TabState { id: 30, ..Default::default() });
    }
    ws_b.update(&state_b).unwrap();

    // Exchange updates both ways.
    let upd_a = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b = ws_b.doc().export(ExportMode::all_updates()).unwrap();
    ws_a.import(&[upd_b]).unwrap();
    ws_b.import(&[upd_a]).unwrap();

    let proj_a = ws_a.project(state_a);
    let proj_b = ws_b.project(state_b);
    assert_eq!(
        canonical_structure(&proj_a),
        canonical_structure(&proj_b),
        "replicas diverged on concurrent window delete vs tab add/move"
    );
    // Crucially, no live tab should have silently turned into an archived tab with archived_at == 0,
    // and every projected window must have non-empty tabs.
    assert!(
        proj_a.archived.is_empty(),
        "tab unexpectedly became archived during concurrent window delete: {:?}",
        proj_a.archived.iter().map(|a| (a.id, a.archived_at)).collect::<Vec<_>>()
    );
    for w in &proj_a.windows {
        assert!(!w.tabs.is_empty(), "empty window {} after merge", w.id);
    }

    // Round 2: calling `update` and re-exchanging must keep both replicas clean and converged.
    ws_a.update(&proj_a).unwrap();
    ws_b.update(&proj_b).unwrap();
    let upd_a2 = ws_a.doc().export(ExportMode::all_updates()).unwrap();
    let upd_b2 = ws_b.doc().export(ExportMode::all_updates()).unwrap();
    ws_a.import(&[upd_b2]).unwrap();
    ws_b.import(&[upd_a2]).unwrap();
    let proj_a2 = ws_a.project(proj_a);
    let proj_b2 = ws_b.project(proj_b);
    assert_eq!(canonical_structure(&proj_a2), canonical_structure(&proj_b2));
}

/// Verifies that archiving -> unarchiving -> re-archiving a tab updates its `archived_at`
/// timestamp in the workspace CRDT instead of keeping the stale original timestamp.
#[hegel::test(test_cases = 20)]
fn workspace_rearchive_updates_archived_at(tc: TestCase) {
    let t1 = tc.draw(gs::integers::<u64>().min_value(1).max_value(1_000_000));
    let delta = tc.draw(gs::integers::<u64>().min_value(1).max_value(1_000_000));
    let t2 = t1 + delta;

    let mut ws = Workspace::load(None).unwrap();
    let mut state = State {
        windows: vec![WindowState {
            id: 1,
            tabs: vec![
                TabState { id: 10, ..Default::default() },
                TabState { id: 11, ..Default::default() },
            ],
            active_tab: 10,
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    ws.update(&state).unwrap();

    // Archive tab 11 at t1.
    let t11 = state.windows[0].tabs.remove(1);
    state.archived.push(ArchivedTab { id: t11.id, archived_at: t1 });
    ws.update(&state).unwrap();
    let p1 = ws.project(State::default());
    assert_eq!(p1.archived.len(), 1);
    assert_eq!(p1.archived[0].archived_at, t1);

    // Unarchive tab 11 back into Window 1.
    state.archived.clear();
    state.windows[0].tabs.push(TabState { id: 11, ..Default::default() });
    ws.update(&state).unwrap();

    // Re-archive tab 11 at t2.
    state.windows[0].tabs.retain(|t| t.id != 11);
    state.archived.push(ArchivedTab { id: 11, archived_at: t2 });
    ws.update(&state).unwrap();

    let p2 = ws.project(State::default());
    assert_eq!(p2.archived.len(), 1);
    assert_eq!(
        p2.archived[0].archived_at, t2,
        "re-archiving tab 11 kept stale archived_at={t1} instead of {t2}"
    );
}

/// End-to-end Hegel test exercising REAL Zed `text::Buffer` + `text::Subscription<usize>` +
/// `mirror_buffer_edits` + `LoroDoc::diff` + `byte_edits` + `text::Buffer::edit` across two
/// concurrently editing peers with Unicode, emoji, CJK, CRLF, and multi-cursor edits.
/// Asserts that `byte_edits` ALWAYS keeps the real `text::Buffer` in exact lockstep with
/// `LoroDoc` without ever needing `set_text` fallback.
#[hegel::test(test_cases = 40)]
fn real_text_buffer_mirror_and_byte_edits_convergence(tc: TestCase) {
    struct Peer {
        buffer: text::Buffer,
        edits: text::Subscription<usize>,
        note: LoroDoc,
    }
    impl Peer {
        fn new(peer_id: u64) -> Self {
            let mut buffer = text::Buffer::new(
                text::ReplicaId::LOCAL,
                text::BufferId::new(peer_id).unwrap(),
                "",
            );
            let edits = buffer.subscribe();
            let note = LoroDoc::new();
            note.set_peer_id(peer_id).unwrap();
            Self {
                buffer,
                edits,
                note,
            }
        }

        fn mirror(&mut self) {
            crate::model::mirror_buffer_edits(&self.buffer, &self.edits, &self.note)
                .expect("mirror_buffer_edits failed");
            assert_eq!(
                self.note.get_text("text").to_string(),
                self.buffer.text(),
                "LoroDoc drifted from real text::Buffer after mirror_buffer_edits"
            );
        }

        fn apply_remote(&mut self, updates: &[Vec<u8>]) {
            self.mirror();
            let before = self.note.state_frontiers();
            self.note.import_batch(updates).expect("import_batch");
            let text = self.note.get_text("text");
            let old = self.buffer.text();
            let diff = self
                .note
                .diff(&before, &self.note.state_frontiers())
                .expect("diff");
            let edits: Vec<_> = diff
                .iter()
                .filter(|(id, _)| **id == text.id())
                .flat_map(|(_, diff)| match diff {
                    Diff::Text(deltas) => byte_edits(&old, deltas),
                    _ => Vec::new(),
                })
                .collect();
            self.buffer.edit(edits);
            self.edits.consume();
            assert_eq!(
                self.buffer.text(),
                text.to_string(),
                "real text::Buffer diverged from LoroDoc after applying byte_edits"
            );
        }
    }

    let mut peers = [Peer::new(1), Peer::new(2)];
    let steps = tc.draw(gs::integers::<usize>().min_value(1).max_value(25));
    let alphabet = "abcéü日本語🚀\n\r ";

    for _ in 0..steps {
        let action = tc.draw(gs::integers::<u8>().min_value(0).max_value(4));
        match action {
            0 | 1 => {
                // Single edit (insert, delete, or replace) on a real `text::Buffer`.
                let p = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
                let cur = peers[p].buffer.text();
                let boundaries: Vec<usize> = cur
                    .char_indices()
                    .map(|(i, _)| i)
                    .chain(std::iter::once(cur.len()))
                    .collect();
                let a = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(boundaries.len() - 1),
                );
                let b = tc.draw(
                    gs::integers::<usize>()
                        .min_value(a)
                        .max_value(boundaries.len() - 1),
                );
                let replacement = tc.draw(gs::text().alphabet(alphabet).max_size(12));
                peers[p]
                    .buffer
                    .edit([(boundaries[a]..boundaries[b], replacement)]);
                // Sometimes defer mirroring so multiple edits coalesce in `Subscription`.
                if tc.draw(gs::booleans()) {
                    peers[p].mirror();
                }
            }
            2 => {
                // Multi-cursor simultaneous non-overlapping edits in a single `buffer.edit`.
                let p = tc.draw(gs::integers::<usize>().min_value(0).max_value(1));
                let cur = peers[p].buffer.text();
                let boundaries: Vec<usize> = cur
                    .char_indices()
                    .map(|(i, _)| i)
                    .chain(std::iter::once(cur.len()))
                    .collect();
                if boundaries.len() >= 3 {
                    let mid = boundaries.len() / 2;
                    let a1 = tc.draw(gs::integers::<usize>().min_value(0).max_value(mid - 1));
                    let b1 = tc.draw(gs::integers::<usize>().min_value(a1).max_value(mid - 1));
                    let a2 = tc.draw(
                        gs::integers::<usize>()
                            .min_value(mid)
                            .max_value(boundaries.len() - 1),
                    );
                    let b2 = tc.draw(
                        gs::integers::<usize>()
                            .min_value(a2)
                            .max_value(boundaries.len() - 1),
                    );
                    let r1 = tc.draw(gs::text().alphabet(alphabet).max_size(6));
                    let r2 = tc.draw(gs::text().alphabet(alphabet).max_size(6));
                    peers[p].buffer.edit([
                        (boundaries[a1]..boundaries[b1], r1),
                        (boundaries[a2]..boundaries[b2], r2),
                    ]);
                }
                if tc.draw(gs::booleans()) {
                    peers[p].mirror();
                }
            }
            3 => {
                // Sync A -> B.
                peers[0].mirror();
                let upd = peers[0].note.export(ExportMode::all_updates()).unwrap();
                peers[1].apply_remote(&[upd]);
            }
            _ => {
                // Sync B -> A.
                peers[1].mirror();
                let upd = peers[1].note.export(ExportMode::all_updates()).unwrap();
                peers[0].apply_remote(&[upd]);
            }
        }
    }

    // Final bidirectional sync: both real `text::Buffer`s and both `LoroDoc`s must match.
    peers[0].mirror();
    peers[1].mirror();
    let u0 = peers[0].note.export(ExportMode::all_updates()).unwrap();
    let u1 = peers[1].note.export(ExportMode::all_updates()).unwrap();
    peers[0].apply_remote(&[u1]);
    peers[1].apply_remote(&[u0]);
    assert_eq!(peers[0].buffer.text(), peers[1].buffer.text());
    assert_eq!(
        peers[0].note.get_text("text").to_string(),
        peers[1].note.get_text("text").to_string()
    );
}

/// Verifies `suggested_filename` never returns an empty name, a hidden dotfile (e.g. `.md`
/// or `. .md`), a path separator, or control characters for any arbitrary title string.
#[hegel::test(test_cases = 100)]
fn suggested_filename_always_safe_and_non_hidden(tc: TestCase) {
    let title = tc.draw(gs::one_of([
        gs::text().max_size(80),
        gs::text().alphabet(". \t\r\n/\\:\0…mdMDa").max_size(30),
    ]));
    let name = crate::window_view::suggested_filename(&title);
    assert!(!name.is_empty(), "empty filename for title {title:?}");
    assert!(
        !name.starts_with('.'),
        "hidden dotfile {name:?} generated from title {title:?}"
    );
    assert!(
        name.to_ascii_lowercase().ends_with(".md"),
        "filename {name:?} does not end with .md for title {title:?}"
    );
    let stem = &name[..name.len() - 3];
    assert!(
        !stem.trim().is_empty(),
        "empty stem in filename {name:?} for title {title:?}"
    );
    assert!(
        !name.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control()),
        "unsafe character in filename {name:?} for title {title:?}"
    );
}

/// Verifies `Store` rejects cross-file AAD substitution (e.g. swapping `docs/1.qe` into
/// `docs/2.qe` or `state.qe` into `workspace.qe`) and gracefully recovers from corrupted
/// `state.qe` / `workspace.qe` / `sync.qe` files.
#[hegel::test(test_cases = 20)]
fn store_aad_isolation_and_corrupt_file_recovery(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let id1 = tc.draw(gs::integers::<u64>().min_value(1).max_value(10_000));
    let id2 = id1 + 1;
    let body = tc.draw(gs::binary().min_size(1).max_size(128));
    let garbage = tc.draw(gs::binary().max_size(128));
    let plain_text = tc.draw(gs::one_of([
        gs::text().max_size(60),
        gs::text().alphabet("loro abc\n🚀").max_size(40),
    ]));

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-store-corrupt-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    // 1. Cross-document AAD substitution MUST fail decryption.
    store.write_doc(id1, &body).unwrap();
    let sealed_doc1 = std::fs::read(dir.join("docs").join(format!("{id1}.qe"))).unwrap();
    std::fs::write(dir.join("docs").join(format!("{id2}.qe")), &sealed_doc1).unwrap();
    assert!(
        store.read_doc(id2).is_err(),
        "copying docs/{id1}.qe over docs/{id2}.qe must fail AAD check"
    );
    let _ = std::fs::remove_file(dir.join("docs").join(format!("{id2}.qe")));

    // 2. Swapping sealed doc1 into state.qe / workspace.qe / sync.qe MUST fail & recover.
    std::fs::write(dir.join("state.qe"), &sealed_doc1).unwrap();
    let recovered_state = store.load_state().unwrap();
    assert!(recovered_state.windows.is_empty());
    assert!(!dir.join("state.qe").exists(), "unreadable state.qe should be set aside");

    std::fs::write(dir.join("workspace.qe"), &sealed_doc1).unwrap();
    assert!(store.read_workspace().unwrap().is_none());
    assert!(
        !dir.join("workspace.qe").exists(),
        "unreadable workspace.qe should be set aside"
    );

    std::fs::write(dir.join("sync.qe"), &sealed_doc1).unwrap();
    assert!(store.read_sync_state().is_none());

    // 3. Random garbage bytes in state.qe / workspace.qe / sync.qe must not panic.
    std::fs::write(dir.join("state.qe"), &garbage).unwrap();
    let _ = store.load_state().unwrap();
    std::fs::write(dir.join("workspace.qe"), &garbage).unwrap();
    assert!(store.read_workspace().unwrap().is_none());
    std::fs::write(dir.join("sync.qe"), &garbage).unwrap();
    assert!(store.read_sync_state().is_none());

    // 4. Legacy plain-text migration via `convert_docs` + `note_from_text` is lossless & idempotent,
    //    even if an unrelated corrupt `.qe` file is sitting in `docs/`.
    let mig_id = id2 + 100;
    let corrupt_id = id2 + 101;
    store.write_doc(mig_id, plain_text.as_bytes()).unwrap();
    let _ = std::fs::remove_file(dir.join("docs").join(format!("{id1}.qe")));
    std::fs::write(dir.join("docs").join(format!("{corrupt_id}.qe")), b"corrupt-note").unwrap();
    store.convert_docs(note_from_text).unwrap();
    let mut expected_text = plain_text.clone();
    text::LineEnding::normalize(&mut expected_text);
    let migrated = store.read_doc(mig_id).unwrap().unwrap();
    let doc = LoroDoc::new();
    doc.import(&migrated).unwrap();
    assert_eq!(doc.get_text("text").to_string(), expected_text);
    // Second migration pass must be a no-op.
    store.convert_docs(note_from_text).unwrap();
    let doc2 = LoroDoc::new();
    doc2.import(&store.read_doc(mig_id).unwrap().unwrap()).unwrap();
    assert_eq!(doc2.get_text("text").to_string(), expected_text);
    let _ = std::fs::remove_file(dir.join("docs").join(format!("{corrupt_id}.qe")));

    // 5. If both `docs/{id}.qe` and `archive/{id}.qe` somehow exist simultaneously,
    //    `doc_ids()` must not return duplicate IDs and `unarchive_doc()` must clean up the stale archive copy.
    let dup_id = id2 + 200;
    store.write_doc(dup_id, b"live-version").unwrap();
    let live_sealed = std::fs::read(dir.join("docs").join(format!("{dup_id}.qe"))).unwrap();
    std::fs::write(dir.join("archive").join(format!("{dup_id}.qe")), &live_sealed).unwrap();
    let ids = store.doc_ids().unwrap();
    assert_eq!(
        ids.iter().filter(|&&id| id == dup_id).count(),
        1,
        "doc_ids() must deduplicate IDs present in both docs/ and archive/"
    );
    store.unarchive_doc(dup_id).unwrap();
    assert!(
        !dir.join("archive").join(format!("{dup_id}.qe")).exists(),
        "unarchive_doc must remove stale archive copy when live doc already exists"
    );
    assert_eq!(store.read_doc(dup_id).unwrap().as_deref(), Some(b"live-version".as_slice()));

    let _ = std::fs::remove_dir_all(&dir);
}

/// If one device's `workspace.qe` is corrupted/lost and rebuilt from `state.qe` (creating
/// brand-new Loro `TreeID`s for existing window & tab IDs) while another device still holds
/// the original `Workspace` (and makes concurrent edits), merging must NOT create duplicate
/// windows, duplicate tabs, or undeletable ghost `TreeID`s.
#[hegel::test(test_cases = 25)]
fn workspace_rebuild_corruption_deduplicates_and_converges(tc: TestCase) {
    let initial = State {
        windows: vec![
            WindowState {
                id: 10,
                tabs: vec![
                    TabState { id: 101, ..Default::default() },
                    TabState { id: 102, ..Default::default() },
                ],
                active_tab: 101,
                open: true,
                bounds: None,
                last_activated: 1,
            },
            WindowState {
                id: 20,
                tabs: vec![TabState { id: 201, ..Default::default() }],
                active_tab: 201,
                open: true,
                bounds: None,
                last_activated: 2,
            },
        ],
        archived: vec![ArchivedTab {
            id: 301,
            archived_at: 500,
        }],
        ..Default::default()
    };

    // Device 1 & Device 2 start from the same initial workspace.
    let mut ws1 = Workspace::load(None).unwrap();
    ws1.doc().set_peer_id(1).unwrap();
    ws1.update(&initial).unwrap();
    let snap = ws1.snapshot().unwrap();

    let mut ws2 = Workspace::load(Some(&snap)).unwrap();
    ws2.doc().set_peer_id(2).unwrap();

    let st1 = ws1.project(State::default());
    let mut st2 = ws2.project(initial);

    // Device 1 loses/corrupts `workspace.qe` and rebuilds it from `state.qe` (just like `Model::init`).
    let mut ws1 = Workspace::load(None).unwrap();
    ws1.doc().set_peer_id(1001).unwrap();
    ws1.update(&st1).unwrap();

    // Concurrently, Device 2 performs random workspace mutations on the original tree.
    let op = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
    match op {
        0 => {
            // Add a new tab to window 10.
            st2.windows[0].tabs.push(TabState {
                id: 103,
                ..Default::default()
            });
        }
        1 => {
            // Archive tab 102 from window 10.
            let t = st2.windows[0].tabs.remove(1);
            st2.archived.push(ArchivedTab {
                id: t.id,
                archived_at: 999,
            });
        }
        2 => {
            // Unarchive tab 301 into window 20.
            let a = st2.archived.remove(0);
            st2.windows[1].tabs.push(TabState {
                id: a.id,
                ..Default::default()
            });
        }
        _ => {
            // Move tab 102 from window 10 to window 20.
            let t = st2.windows[0].tabs.remove(1);
            st2.windows[1].tabs.push(t);
        }
    }
    ws2.update(&st2).unwrap();

    // Bidirectional merge (just like S3 sync).
    let u1 = ws1.doc().export(ExportMode::all_updates()).unwrap();
    let u2 = ws2.doc().export(ExportMode::all_updates()).unwrap();
    ws1.import(&[u2]).unwrap();
    ws2.import(&[u1]).unwrap();

    let mut p1 = ws1.project(st1);
    let p2 = ws2.project(st2);

    // Neither device may have duplicate windows, duplicate tabs, or a tab both live & archived.
    for (label, st) in [("dev1", &p1), ("dev2", &p2)] {
        let mut seen_w = BTreeSet::new();
        let mut seen_t = BTreeSet::new();
        for w in &st.windows {
            assert!(seen_w.insert(w.id), "{label}: duplicate window {}", w.id);
            for t in &w.tabs {
                assert!(seen_t.insert(t.id), "{label}: duplicate live tab {}", t.id);
            }
        }
        let mut seen_a = BTreeSet::new();
        for a in &st.archived {
            assert!(seen_a.insert(a.id), "{label}: duplicate archived tab {}", a.id);
            assert!(
                !seen_t.contains(&a.id),
                "{label}: tab {} is both live and archived",
                a.id
            );
        }
    }

    let canon = |st: &State| {
        let mut ws: Vec<(u64, Vec<u64>)> = st
            .windows
            .iter()
            .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
            .collect();
        ws.sort_by_key(|(id, _)| *id);
        let mut ar: Vec<(u64, u64)> = st.archived.iter().map(|a| (a.id, a.archived_at)).collect();
        ar.sort();
        (ws, ar)
    };
    assert_eq!(canon(&p1), canon(&p2), "devices diverged after workspace.qe rebuild");

    // Now Device 1 saves its projected state and deletes window 20 — NO duplicate ghost
    // nodes may survive in the Loro tree!
    p1.windows.retain(|w| w.id != 20);
    ws1.update(&p1).unwrap();
    let u1_clean = ws1.doc().export(ExportMode::all_updates()).unwrap();
    ws2.import(&[u1_clean]).unwrap();

    let final1 = ws1.project(p1);
    let final2 = ws2.project(p2);
    assert!(
        !final1.windows.iter().any(|w| w.id == 20),
        "window 20 ghost survived on dev1"
    );
    assert!(
        !final2.windows.iter().any(|w| w.id == 20),
        "window 20 ghost survived on dev2"
    );
    assert_eq!(canon(&final1), canon(&final2));
}

/// Verifies `SyncCode::bucket_id` deterministically binds `(endpoint, bucket, prefix, key)`:
/// rotating the key or moving boundaries between endpoint/bucket/prefix MUST produce a
/// distinct ID so `SyncState` is never reused across rotated keys or colliding prefixes.
#[hegel::test(test_cases = 50)]
fn sync_code_bucket_id_binds_all_fields_and_key(tc: TestCase) {
    let key1: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let mut key2: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    if key2 == key1 {
        key2[0] ^= 1;
    }
    let host = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz0123456789").min_size(1).max_size(10));
    let bucket1 = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz0123456789-").min_size(1).max_size(10));
    let prefix1 = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz0123456789/").max_size(12));

    let endpoint = format!("https://{host}.example.com");
    let code1 = SyncCode::for_test(endpoint.clone(), bucket1.clone(), prefix1.clone(), key1);
    let code1_dup = SyncCode::for_test(endpoint.clone(), bucket1.clone(), prefix1.clone(), key1);
    let id1 = code1.bucket_id().expect("bucket_id");
    assert_eq!(id1, code1_dup.bucket_id().expect("bucket_id deterministic"));

    // Rotating the key on the exact same endpoint/bucket/prefix MUST produce a new ID.
    let rotated = SyncCode::for_test(endpoint.clone(), bucket1.clone(), prefix1.clone(), key2);
    assert_ne!(
        id1,
        rotated.bucket_id().expect("rotated bucket_id"),
        "rotating the sync key must change bucket_id"
    );

    // Changing prefix or bucket changes bucket_id.
    let diff_prefix = SyncCode::for_test(
        endpoint.clone(),
        bucket1.clone(),
        format!("{prefix1}x"),
        key1,
    );
    assert_ne!(id1, diff_prefix.bucket_id().expect("diff_prefix bucket_id"));

    // Ambiguous slash boundaries between endpoint, bucket, and prefix must never collide.
    let a = SyncCode::for_test(
        format!("https://{host}.example.com/a"),
        "b".into(),
        "c".into(),
        key1,
    );
    let b = SyncCode::for_test(
        format!("https://{host}.example.com"),
        "a/b".into(),
        "c".into(),
        key1,
    );
    let c = SyncCode::for_test(
        format!("https://{host}.example.com"),
        "a".into(),
        "b/c".into(),
        key1,
    );
    let id_a = a.bucket_id().expect("id_a");
    let id_b = b.bucket_id().expect("id_b");
    let id_c = c.bucket_id().expect("id_c");
    assert_ne!(id_a, id_b);
    assert_ne!(id_b, id_c);
    assert_ne!(id_a, id_c);
}

/// Regression test: legacy plain-text notes containing `\r\n` or bare `\r` converted via
/// `note_from_text` must normalize line endings to match Zed's `text::Buffer` so subsequent
/// `mirror_buffer_edits` calls stay in exact lockstep (and return `true` iff edits existed).
#[hegel::test(test_cases = 50)]
fn note_from_text_normalizes_crlf_and_stays_locked_with_text_buffer(tc: TestCase) {
    let raw = tc.draw(
        gs::text()
            .alphabet("abcé日本語🚀\r\n ")
            .min_size(1)
            .max_size(80),
    );
    let converted = note_from_text(raw.as_bytes())
        .expect("note_from_text")
        .expect("plain text should convert");
    let note = LoroDoc::new();
    note.import(&converted).expect("import converted note");
    let initial = note.get_text("text").to_string();
    assert!(
        !initial.contains('\r'),
        "note_from_text must normalize CR/CRLF line endings, got {initial:?}"
    );

    let mut buffer = text::Buffer::new(
        text::ReplicaId::LOCAL,
        text::BufferId::new(1).unwrap(),
        initial.clone(),
    );
    let edits = buffer.subscribe();
    assert_eq!(buffer.text(), initial);

    // Calling mirror_buffer_edits with no edits must return Ok(false).
    assert!(
        !crate::model::mirror_buffer_edits(&buffer, &edits, &note).unwrap(),
        "mirror_buffer_edits should report false when no edits exist"
    );

    // Apply random edits including CRLF insertions and verify exact lockstep.
    let rounds = tc.draw(gs::integers::<usize>().min_value(1).max_value(10));
    for _ in 0..rounds {
        let cur = buffer.text();
        let boundaries: Vec<usize> = cur
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(cur.len()))
            .collect();
        let a = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(boundaries.len() - 1),
        );
        let b = tc.draw(
            gs::integers::<usize>()
                .min_value(a)
                .max_value(boundaries.len() - 1),
        );
        let ins = tc.draw(gs::text().alphabet("xy🚀\r\n").max_size(10));
        let start = boundaries[a];
        let end = boundaries[b];
        if start == end && ins.is_empty() {
            continue;
        }
        buffer.edit([(start..end, ins)]);
        let applied = crate::model::mirror_buffer_edits(&buffer, &edits, &note)
            .expect("mirror_buffer_edits");
        assert!(applied, "mirror_buffer_edits should report true after edit");
        assert!(
            !crate::model::mirror_buffer_edits(&buffer, &edits, &note).unwrap(),
            "second call with no new edits must report false"
        );
        assert_eq!(
            note.get_text("text").to_string(),
            buffer.text(),
            "LoroDoc drifted from text::Buffer after CRLF note_from_text + edit"
        );
    }
}

/// Multi-threaded concurrency stress test for `Store::save_state`: 8 threads concurrently
/// race `save_state` calls with paired `(state, workspace)` snapshots; every call must
/// succeed without `.tmp` collisions or corruption, and the final on-disk `state.qe` and
/// `workspace.qe` must both decrypt cleanly and match the same write generation.
#[test]
fn store_concurrent_save_state_ordering_and_integrity() {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    };

    let tmp = std::env::temp_dir().join(format!(
        "quick-edit-concurrent-store-{}",
        getrandom::u64().unwrap()
    ));
    let key = [0x6D; 32];
    let store = crate::store::Store::open_for_test(tmp.clone(), key).expect("open_for_test");

    let threads = 8usize;
    let iters = 20usize;
    let barrier = Arc::new(Barrier::new(threads));
    let counter = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let store = store.clone();
        let barrier = barrier.clone();
        let counter = counter.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..iters {
                let seq = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let win_id = (t as u64 + 1) * 1000 + i as u64 + 1;
                let tab_id = win_id * 10 + 1;
                let st = State {
                    activation_counter: seq,
                    windows: vec![WindowState {
                        id: win_id,
                        tabs: vec![TabState {
                            id: tab_id,
                            title: format!("seq-{seq}"),
                            ..Default::default()
                        }],
                        active_tab: tab_id,
                        open: true,
                        bounds: None,
                        last_activated: seq,
                    }],
                    archived: Vec::new(),
                    last_save_dir: None,
                };
                let mut ws = Workspace::load(None).unwrap();
                ws.update(&st).unwrap();
                let st_bytes = serde_json::to_vec(&st).unwrap();
                let ws_bytes = ws.snapshot().unwrap();
                store
                    .save_state(&st_bytes, &ws_bytes)
                    .expect("concurrent save_state must never fail");
            }
        }));
    }
    for h in handles {
        h.join().expect("writer thread panicked");
    }

    let loaded_state = store.load_state().expect("load_state after concurrent writes");
    let ws_bytes = store
        .read_workspace()
        .expect("read_workspace I/O")
        .expect("workspace.qe must be intact after concurrent writes");
    let ws = Workspace::load(Some(&ws_bytes)).expect("Workspace::load");
    let projected = ws.project(State::default());

    assert_eq!(loaded_state.windows.len(), 1);
    assert_eq!(projected.windows.len(), 1);
    assert_eq!(
        loaded_state.windows[0].id, projected.windows[0].id,
        "state.qe and workspace.qe tore across different concurrent writes!"
    );
    assert_eq!(
        loaded_state.windows[0].tabs[0].id, projected.windows[0].tabs[0].id,
        "tab id mismatch between state.qe and workspace.qe!"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Multi-threaded concurrency stress test for `Store::write_doc` (verifies unique temp filenames
/// in `write_atomic` never collide or leave `.tmp*` files behind) and `Store::delete_doc`
/// (verifies both `docs/<id>.qe` and `archive/<id>.qe` are removed cleanly).
#[test]
fn store_concurrent_write_doc_and_delete_clears_archive() {
    let tmp = std::env::temp_dir().join(format!(
        "quick-edit-concurrent-doc-{}",
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(tmp.clone(), [0x77; 32]).unwrap();
    let doc_id = 42u64;

    let valid_payloads: std::collections::HashSet<Vec<u8>> = (0..8u64)
        .flat_map(|t| {
            (0..25u64).map(move |i| {
                format!("thread-{t}-iter-{i}-{}", "x".repeat(i as usize * 7)).into_bytes()
            })
        })
        .collect();

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for t in 0..8u64 {
        let store = store.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..25u64 {
                let payload =
                    format!("thread-{t}-iter-{i}-{}", "x".repeat(i as usize * 7)).into_bytes();
                store
                    .write_doc(doc_id, &payload)
                    .expect("concurrent write_doc must never collide on temp file");
            }
        }));
    }
    for h in handles {
        h.join().expect("doc writer thread panicked");
    }

    let final_bytes = store
        .read_doc(doc_id)
        .expect("read_doc after concurrent writes")
        .expect("doc must exist");
    assert!(
        valid_payloads.contains(&final_bytes),
        "final decrypted doc must match one of the atomic writes"
    );

    // No leftover `.tmp*` files in `docs/`.
    for entry in std::fs::read_dir(tmp.join("docs")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.contains(".tmp"),
            "leftover temp file in docs/: {name}"
        );
    }

    // Archive and verify `delete_doc` clears archived doc so no ghost remains.
    store.archive_doc(doc_id).unwrap();
    assert!(!store.doc_is_empty(doc_id));
    store.write_doc(doc_id, b"in-archive").unwrap();
    store.delete_doc(doc_id);
    assert!(
        store.doc_is_empty(doc_id),
        "delete_doc must clear archived doc so doc_is_empty is true"
    );
    assert!(
        !store.doc_ids().unwrap().contains(&doc_id),
        "delete_doc must remove id from doc_ids()"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn store_instance_lock_enforces_single_instance() {
    let tmp = std::env::temp_dir().join(format!(
        "quick-edit-instance-lock-{}",
        getrandom::u64().unwrap()
    ));
    let lock1 = crate::store::acquire_instance_lock(&tmp).expect("first lock must succeed");
    assert!(
        crate::store::acquire_instance_lock(&tmp).is_err(),
        "second lock on same data dir must fail while first is held"
    );
    drop(lock1);
    let _lock2 = crate::store::acquire_instance_lock(&tmp)
        .expect("lock must succeed again after first is dropped");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn saved_bounds_rejects_non_finite_and_tiny() {
    use crate::state::{BoundsMode, SavedBounds};
    let ok = SavedBounds {
        mode: BoundsMode::Windowed,
        x: 100.0,
        y: 200.0,
        width: 760.0,
        height: 560.0,
    };
    assert!(ok.is_valid());
    for bad in [
        SavedBounds { x: f32::NAN, ..ok },
        SavedBounds {
            y: f32::INFINITY,
            ..ok
        },
        SavedBounds {
            width: f32::NAN,
            ..ok
        },
        SavedBounds {
            height: f32::NEG_INFINITY,
            ..ok
        },
        SavedBounds {
            width: 99.9,
            ..ok
        },
        SavedBounds {
            height: 59.9,
            ..ok
        },
    ] {
        assert!(!bad.is_valid(), "expected invalid bounds: {bad:?}");
    }
}

#[hegel::test(test_cases = 40)]
fn state_normalize_sanitizes_non_finite_scroll_and_invalid_bounds_for_json_roundtrip(tc: TestCase) {
    use crate::state::{BoundsMode, SavedBounds, State, TabState, WindowState};

    let bad_f64 = |choice: u8| match choice {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        _ => 42.5,
    };
    let bad_bounds = |choice: u8| match choice {
        0 => Some(SavedBounds {
            mode: BoundsMode::Windowed,
            x: f32::NAN,
            y: 10.0,
            width: 500.0,
            height: 400.0,
        }),
        1 => Some(SavedBounds {
            mode: BoundsMode::Windowed,
            x: 10.0,
            y: 10.0,
            width: 10.0,
            height: 10.0,
        }),
        2 => Some(SavedBounds {
            mode: BoundsMode::Windowed,
            x: 50.0,
            y: 60.0,
            width: 760.0,
            height: 560.0,
        }),
        _ => None,
    };

    let num_windows = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let mut windows = Vec::with_capacity(num_windows);
    for w in 0..num_windows {
        let num_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
        let mut tabs = Vec::with_capacity(num_tabs);
        for t in 0..num_tabs {
            let sx = bad_f64(tc.draw(gs::integers::<u8>().min_value(0).max_value(3)));
            let sy = bad_f64(tc.draw(gs::integers::<u8>().min_value(0).max_value(3)));
            tabs.push(TabState {
                id: ((w + 1) * 10 + t + 1) as u64,
                scroll_offset: (sx, sy),
                ..Default::default()
            });
        }
        windows.push(WindowState {
            id: (w + 1) as u64,
            tabs,
            active_tab: 0,
            open: tc.draw(gs::booleans()),
            bounds: bad_bounds(tc.draw(gs::integers::<u8>().min_value(0).max_value(3))),
            last_activated: w as u64,
        });
    }

    let mut state = State {
        windows,
        ..Default::default()
    };
    state.normalize();

    for w in &state.windows {
        assert!(w.bounds.is_none_or(|b| b.is_valid()));
        for t in &w.tabs {
            assert!(t.scroll_offset.0.is_finite());
            assert!(t.scroll_offset.1.is_finite());
        }
    }

    // Must roundtrip cleanly through serde_json (never emitting JSON `null` for f64/f32).
    let json = serde_json::to_vec(&state).expect("serialize normalized state");
    let decoded: State = serde_json::from_slice(&json).expect("deserialize normalized state");
    assert_eq!(decoded.windows.len(), state.windows.len());
}

#[test]
fn workspace_project_ignores_malformed_kind_nodes() {
    use crate::state::{State, TabState, WindowState};

    let mut ws = Workspace::load(None).unwrap();
    let initial = State {
        windows: vec![WindowState {
            id: 1,
            tabs: vec![TabState {
                id: 10,
                ..Default::default()
            }],
            active_tab: 10,
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    ws.update(&initial).unwrap();

    // Inject malformed nodes directly into the underlying LoroTree:
    // 1. A root node with missing `kind` and id 999 (must NOT appear in `archived`)
    // 2. A nested `window` node under window 1 (must NOT appear as a tab of window 1)
    let tree = ws.doc().get_tree("tabs");
    let win_root = tree.roots()[0];
    let bogus_root = tree.create(None).unwrap();
    tree.get_meta(bogus_root).unwrap().insert("id", 999i64).unwrap();
    let nested_win = tree.create(Some(win_root)).unwrap();
    tree.get_meta(nested_win).unwrap().insert("kind", "window").unwrap();
    tree.get_meta(nested_win).unwrap().insert("id", 888i64).unwrap();
    ws.doc().commit();

    let projected = ws.project(State::default());
    assert_eq!(projected.windows.len(), 1);
    assert_eq!(
        projected.windows[0].tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![10],
        "nested non-tab node must not appear as a live tab"
    );
    assert!(
        projected.archived.is_empty(),
        "root node without kind=\"tab\" must not appear in archived: {:?}",
        projected.archived.iter().map(|a| a.id).collect::<Vec<_>>()
    );
}

#[hegel::test(test_cases = 20)]
fn find_unsynced_notes_filters_open_synced_empty_and_corrupt(tc: TestCase) {
    use std::collections::{HashMap, HashSet};

    use crate::{model::find_unsynced_notes, store::Store};
    use loro::VersionVector;

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-find-unsynced-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = Store::open_for_test(dir.clone(), [0x5a; 32]).unwrap();

    let n_notes: usize = tc.draw(gs::integers().min_value(1).max_value(10));
    let mut open: HashSet<u64> = HashSet::new();
    let mut sent: HashMap<DocKey, VersionVector> = HashMap::new();
    let mut expected: HashSet<u64> = HashSet::new();

    for i in 0..n_notes {
        let id = (i as u64) + 1;
        let kind: u8 = tc.draw(gs::integers().min_value(0).max_value(5));
        let archived: bool = tc.draw(gs::booleans());
        let is_open: bool = tc.draw(gs::booleans());
        if is_open {
            open.insert(id);
        }
        match kind {
            // 0: unsynced note (never in `sent`)
            0 => {
                let doc = LoroDoc::new();
                doc.get_text("text").insert(0, "unsynced").unwrap();
                doc.commit();
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                if archived {
                    store.archive_doc(id).unwrap();
                }
                if !is_open {
                    expected.insert(id);
                }
            }
            // 1: note edited after last synced version
            1 => {
                let doc = LoroDoc::new();
                doc.get_text("text").insert(0, "v1").unwrap();
                doc.commit();
                sent.insert(DocKey::Note(id), doc.oplog_vv());
                doc.get_text("text").insert(2, " v2").unwrap();
                doc.commit();
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                if archived {
                    store.archive_doc(id).unwrap();
                }
                if !is_open {
                    expected.insert(id);
                }
            }
            // 2: fully synced note (in `sent` at current VV)
            2 => {
                let doc = LoroDoc::new();
                doc.get_text("text").insert(0, "synced").unwrap();
                doc.commit();
                sent.insert(DocKey::Note(id), doc.oplog_vv());
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                if archived {
                    store.archive_doc(id).unwrap();
                }
            }
            // 3: empty-history note on disk (must not trigger upload)
            3 => {
                let doc = LoroDoc::new();
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                if archived {
                    store.archive_doc(id).unwrap();
                }
            }
            // 4: corrupt encrypted file (must be logged & skipped, not abort scan)
            4 => {
                let subdir = if archived { "archive" } else { "docs" };
                std::fs::write(dir.join(subdir).join(format!("{id}.qe")), b"corrupt").unwrap();
            }
            // 5: corrupt Loro payload inside valid ciphertext (must be skipped)
            _ => {
                store.write_doc(id, b"not-valid-loro-bytes").unwrap();
                if archived {
                    store.archive_doc(id).unwrap();
                }
            }
        }
    }

    let found: HashSet<u64> = find_unsynced_notes(&store, &open, &sent)
        .unwrap()
        .into_iter()
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(found, expected);
}

#[hegel::test(test_cases = 30)]
fn workspace_malformed_kind_cannot_hijack_tab_or_break_nested_delete(tc: TestCase) {
    use crate::state::{State, TabState, WindowState};

    let tab_count: usize = tc.draw(gs::integers().min_value(1).max_value(5));
    let bogus_kind_choice: u8 = tc.draw(gs::integers().min_value(0).max_value(2));

    // Create a workspace with peer_id = 100 so injected malformed nodes with peer_id = 1
    // always have a strictly smaller `(peer, counter)` than the real tab nodes.
    let mut ws = Workspace::load(None).unwrap();
    ws.doc().set_peer_id(100).unwrap();
    let tabs: Vec<TabState> = (1..=tab_count as u64)
        .map(|id| TabState {
            id: id * 10,
            ..Default::default()
        })
        .collect();
    let state = State {
        windows: vec![WindowState {
            id: 1,
            active_tab: tabs[0].id,
            tabs: tabs.clone(),
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..Default::default()
    };
    ws.update(&state).unwrap();
    let snap = ws.snapshot().unwrap();

    // Build a peer doc with peer_id = 1 containing:
    // 1. Malformed root node sharing logical ID with tab 10, with missing/unknown kind.
    // 2. Nested window under a bogus window, and nested tab under a bogus tab (depth >= 2).
    let rogue = LoroDoc::new();
    rogue.set_peer_id(1).unwrap();
    rogue.import(&snap).unwrap();
    let tree = rogue.get_tree("tabs");
    tree.enable_fractional_index(0);

    let hijack = tree.create(None).unwrap();
    tree.get_meta(hijack).unwrap().insert("id", 10i64).unwrap();
    match bogus_kind_choice {
        0 => {} // missing `kind`
        1 => {
            tree.get_meta(hijack)
                .unwrap()
                .insert("kind", "bogus")
                .unwrap();
        }
        _ => {
            tree.get_meta(hijack)
                .unwrap()
                .insert("kind", 123i64)
                .unwrap();
        }
    }

    let outer_win = tree.create(None).unwrap();
    tree.get_meta(outer_win)
        .unwrap()
        .insert("kind", "window")
        .unwrap();
    tree.get_meta(outer_win)
        .unwrap()
        .insert("id", 9001i64)
        .unwrap();
    let inner_win = tree.create(Some(outer_win)).unwrap();
    tree.get_meta(inner_win)
        .unwrap()
        .insert("kind", "window")
        .unwrap();
    tree.get_meta(inner_win)
        .unwrap()
        .insert("id", 9002i64)
        .unwrap();

    let outer_tab = tree.create(None).unwrap();
    tree.get_meta(outer_tab)
        .unwrap()
        .insert("kind", "tab")
        .unwrap();
    tree.get_meta(outer_tab)
        .unwrap()
        .insert("id", 9003i64)
        .unwrap();
    let inner_tab = tree.create(Some(outer_tab)).unwrap();
    tree.get_meta(inner_tab)
        .unwrap()
        .insert("kind", "tab")
        .unwrap();
    tree.get_meta(inner_tab)
        .unwrap()
        .insert("id", 9004i64)
        .unwrap();

    rogue.commit();
    let rogue_update = rogue.export(ExportMode::Snapshot).unwrap();

    // Import into `ws`, re-index, update with `state`, and project.
    ws.import(&[rogue_update]).unwrap();
    ws.update(&state)
        .expect("Workspace::update must not fail when deleting nested malformed nodes");

    let projected = ws.project(State::default());
    assert_eq!(projected.windows.len(), 1);
    let projected_tabs: Vec<u64> = projected.windows[0].tabs.iter().map(|t| t.id).collect();
    let expected_tabs: Vec<u64> = tabs.iter().map(|t| t.id).collect();
    assert_eq!(
        projected_tabs, expected_tabs,
        "malformed node with lower peer_id must not hijack canonical tab node"
    );
    assert!(projected.archived.is_empty());
    // Exactly 1 window + `tab_count` tab nodes remain in the live LoroTree.
    assert_eq!(ws.doc().get_tree("tabs").get_nodes(false).len(), 1 + tab_count);
}

/// Regression test: if `workspace.qe` decrypts cleanly (valid ciphertext/AEAD) but
/// contains corrupt Loro bytes, `load_workspace_and_state` must quarantine it to
/// `workspace.unreadable-*`, delete `sync.qe` once, and persist the rebuilt workspace
/// immediately so a subsequent launch does NOT rebuild again or wipe a new `sync.qe`.
#[hegel::test(test_cases = 20)]
fn store_corrupt_loro_workspace_set_aside_and_repaired_on_init(tc: TestCase) {
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let win_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
    let mut state = State::default();
    let mut next_id = 10u64;
    for _ in 0..win_count {
        let wid = next_id;
        next_id += 1;
        let tab_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
        let mut tabs = Vec::with_capacity(tab_count);
        for _ in 0..tab_count {
            let tid = next_id;
            next_id += 1;
            tabs.push(TabState {
                id: tid,
                ..TabState::default()
            });
        }
        state.windows.push(WindowState {
            id: wid,
            tabs,
            active_tab: 0,
            open: true,
            bounds: None,
            last_activated: wid,
        });
    }
    let mut corrupt_loro = b"BAD_LORO!".to_vec();
    corrupt_loro.extend_from_slice(&tc.draw(gs::binary().max_size(120)));
    assert!(Workspace::load(Some(&corrupt_loro)).is_err());

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-corrupt-ws-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    // Write valid `state.qe`, valid-ciphertext corrupt-Loro `workspace.qe`, and `sync.qe`.
    let state_bytes = serde_json::to_vec(&state).unwrap();
    store.save_state(&state_bytes, &corrupt_loro).unwrap();
    store.write_sync_state(b"{\"device\":1}").unwrap();
    assert!(store.read_sync_state().is_some());

    // First launch: must quarantine corrupt workspace.qe, rebuild, delete sync.qe, and persist.
    let (_ws1, loaded1, rebuilt1) = crate::model::load_workspace_and_state(&store).unwrap();
    assert!(rebuilt1, "corrupt Loro workspace must trigger rebuild");
    assert!(
        store.read_sync_state().is_none(),
        "sync.qe must be cleared on workspace rebuild"
    );
    let quarantined = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("workspace.unreadable-")
        });
    assert!(
        quarantined,
        "corrupt Loro workspace.qe must be set aside to workspace.unreadable-*"
    );
    let persisted_ws = store
        .read_workspace()
        .expect("read_workspace I/O")
        .expect("rebuilt workspace.qe must be persisted immediately");
    Workspace::load(Some(&persisted_ws))
        .expect("persisted rebuilt workspace.qe must be valid Loro");

    // Simulate syncing again (writing fresh sync.qe), then relaunch without editing!
    store.write_sync_state(b"{\"device\":2}").unwrap();
    let (_ws2, loaded2, rebuilt2) = crate::model::load_workspace_and_state(&store).unwrap();
    assert!(
        !rebuilt2,
        "second launch must load the repaired workspace.qe without rebuilding again"
    );
    assert_eq!(
        store.read_sync_state().as_deref(),
        Some(&b"{\"device\":2}"[..]),
        "second launch must NOT wipe sync.qe"
    );
    let ids1: Vec<Vec<u64>> = loaded1
        .windows
        .iter()
        .map(|w| w.tabs.iter().map(|t| t.id).collect())
        .collect();
    let ids2: Vec<Vec<u64>> = loaded2
        .windows
        .iter()
        .map(|w| w.tabs.iter().map(|t| t.id).collect())
        .collect();
    assert_eq!(ids1, ids2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression test: malformed `id == 0` window, tab, and archived nodes in a `Workspace`
/// Loro tree must be ignored by `Workspace::index` and `Workspace::project` so
/// `State::normalize()` never replaces them with non-deterministic random IDs across peers.
#[hegel::test(test_cases = 25)]
fn workspace_project_ignores_zero_id_nodes_deterministically(tc: TestCase) {
    let tab_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(5));
    let archived_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));

    let mut state = State::default();
    let tabs: Vec<TabState> = (1..=tab_count as u64)
        .map(|i| TabState {
            id: 200 + i,
            ..TabState::default()
        })
        .collect();
    state.windows.push(WindowState {
        id: 100,
        tabs: tabs.clone(),
        active_tab: 0,
        open: true,
        bounds: None,
        last_activated: 1,
    });
    for i in 0..archived_count as u64 {
        state.archived.push(ArchivedTab {
            id: 300 + i,
            archived_at: 1000 + i,
        });
    }

    let mut ws_a = Workspace::load(None).unwrap();
    ws_a.update(&state).unwrap();
    let snap = ws_a.snapshot().unwrap();
    let mut ws_b = Workspace::load(Some(&snap)).unwrap();

    // Rogue peer injects `id == 0` nodes in every possible tree position.
    let rogue = LoroDoc::new();
    rogue.set_peer_id(1).unwrap();
    rogue.import(&snap).unwrap();
    let tree = rogue.get_tree("tabs");
    let valid_win = tree
        .roots()
        .into_iter()
        .find(|&r| {
            matches!(
                tree.get_meta(r).unwrap().get("id"),
                Some(loro::ValueOrContainer::Value(loro::LoroValue::I64(100)))
            )
        })
        .unwrap();

    // 1. Tab with id == 0 inside the valid window.
    let zero_tab_in_valid = tree.create(Some(valid_win)).unwrap();
    tree.get_meta(zero_tab_in_valid)
        .unwrap()
        .insert("kind", "tab")
        .unwrap();
    tree.get_meta(zero_tab_in_valid)
        .unwrap()
        .insert("id", 0i64)
        .unwrap();

    // 2. Root window with id == 0 containing both a valid tab and a zero-id tab.
    let zero_win = tree.create(None).unwrap();
    tree.get_meta(zero_win)
        .unwrap()
        .insert("kind", "window")
        .unwrap();
    tree.get_meta(zero_win).unwrap().insert("id", 0i64).unwrap();
    let child_of_zero_win = tree.create(Some(zero_win)).unwrap();
    tree.get_meta(child_of_zero_win)
        .unwrap()
        .insert("kind", "tab")
        .unwrap();
    tree.get_meta(child_of_zero_win)
        .unwrap()
        .insert("id", 999i64)
        .unwrap();

    // 3. Root archived tab with id == 0.
    let zero_arch = tree.create(None).unwrap();
    tree.get_meta(zero_arch)
        .unwrap()
        .insert("kind", "tab")
        .unwrap();
    tree.get_meta(zero_arch)
        .unwrap()
        .insert("id", 0i64)
        .unwrap();
    tree.get_meta(zero_arch)
        .unwrap()
        .insert("archived_at", 42i64)
        .unwrap();

    rogue.commit();
    let rogue_upd = rogue.export(ExportMode::Snapshot).unwrap();

    ws_a.import(&[rogue_upd.clone()]).unwrap();
    ws_b.import(&[rogue_upd]).unwrap();

    let mut proj_a = ws_a.project(State::default());
    proj_a.normalize();
    let mut proj_b = ws_b.project(State::default());
    proj_b.normalize();

    assert_eq!(proj_a.windows.len(), 1);
    assert_eq!(proj_b.windows.len(), 1);
    assert_eq!(proj_a.windows[0].id, 100);
    assert_eq!(proj_b.windows[0].id, 100);
    let a_tabs: Vec<u64> = proj_a.windows[0].tabs.iter().map(|t| t.id).collect();
    let b_tabs: Vec<u64> = proj_b.windows[0].tabs.iter().map(|t| t.id).collect();
    let expected_tabs: Vec<u64> = tabs.iter().map(|t| t.id).collect();
    assert_eq!(a_tabs, expected_tabs);
    assert_eq!(b_tabs, expected_tabs);
    let arch_key = |v: &[ArchivedTab]| -> Vec<(u64, u64)> {
        v.iter().map(|a| (a.id, a.archived_at)).collect()
    };
    assert_eq!(arch_key(&proj_a.archived), arch_key(&state.archived));
    assert_eq!(arch_key(&proj_b.archived), arch_key(&state.archived));

    // `update` cleans up all malformed `id == 0` nodes cleanly.
    ws_a.update(&proj_a).unwrap();
    assert_eq!(
        ws_a.doc().get_tree("tabs").get_nodes(false).len(),
        1 + tab_count + archived_count
    );
}

/// Regression test: `window_view::resize_edge` must never return a resize edge
/// involving any tiled side (including diagonal corners when only `left` or `right`
/// is tiled).
#[hegel::test(test_cases = 200)]
fn resize_edge_never_returns_tiled_side(tc: TestCase) {
    use gpui::{ResizeEdge, Tiling, point, px, size};

    let width = tc.draw(gs::integers::<u32>().min_value(80).max_value(1600)) as f32;
    let height = tc.draw(gs::integers::<u32>().min_value(80).max_value(1200)) as f32;
    let shadow = tc.draw(gs::integers::<u32>().min_value(4).max_value(24)) as f32;
    let tiling = Tiling {
        top: tc.draw(gs::booleans()),
        left: tc.draw(gs::booleans()),
        bottom: tc.draw(gs::booleans()),
        right: tc.draw(gs::booleans()),
    };

    // Sample points heavily biased toward the 4 corners and 4 edges, plus arbitrary interior points.
    let zone = tc.draw(gs::integers::<u8>().min_value(0).max_value(8));
    let margin = shadow * 1.5;
    let (x, y) = match zone {
        0 => (0.5, 0.5),
        1 => (width - 0.5, 0.5),
        2 => (0.5, height - 0.5),
        3 => (width - 0.5, height - 0.5),
        4 => (width * 0.5, 0.5),
        5 => (width * 0.5, height - 0.5),
        6 => (0.5, height * 0.5),
        7 => (width - 0.5, height * 0.5),
        _ => (
            tc.draw(gs::integers::<u32>().min_value(0).max_value(width as u32)) as f32,
            tc.draw(gs::integers::<u32>().min_value(0).max_value(height as u32)) as f32,
        ),
    };

    let edge = crate::window_view::resize_edge(
        point(px(x), px(y)),
        px(shadow),
        size(px(width), px(height)),
        tiling,
    );

    if let Some(e) = edge {
        if tiling.top {
            assert!(
                !matches!(e, ResizeEdge::Top | ResizeEdge::TopLeft | ResizeEdge::TopRight),
                "tiled top returned {e:?} at ({x},{y}) size=({width},{height}) shadow={shadow} tiling={tiling:?}"
            );
        }
        if tiling.bottom {
            assert!(
                !matches!(
                    e,
                    ResizeEdge::Bottom | ResizeEdge::BottomLeft | ResizeEdge::BottomRight
                ),
                "tiled bottom returned {e:?} at ({x},{y}) size=({width},{height}) shadow={shadow} tiling={tiling:?}"
            );
        }
        if tiling.left {
            assert!(
                !matches!(e, ResizeEdge::Left | ResizeEdge::TopLeft | ResizeEdge::BottomLeft),
                "tiled left returned {e:?} at ({x},{y}) size=({width},{height}) shadow={shadow} tiling={tiling:?}"
            );
        }
        if tiling.right {
            assert!(
                !matches!(
                    e,
                    ResizeEdge::Right | ResizeEdge::TopRight | ResizeEdge::BottomRight
                ),
                "tiled right returned {e:?} at ({x},{y}) size=({width},{height}) shadow={shadow} tiling={tiling:?}"
            );
        }
    }

    // Specific regression check: left-tiled window hovered in top-left corner returns Top, not TopLeft.
    let left_tiled = Tiling {
        left: true,
        ..Tiling::default()
    };
    let corner_edge = crate::window_view::resize_edge(
        point(px(1.0), px(1.0)),
        px(shadow),
        size(px(width), px(height)),
        left_tiled,
    );
    assert_eq!(corner_edge, Some(ResizeEdge::Top));

    // And an interior point strictly inside `margin` always returns `None`.
    if width > margin * 2.0 + 2.0 && height > margin * 2.0 + 2.0 {
        assert_eq!(
            crate::window_view::resize_edge(
                point(px(width * 0.5), px(height * 0.5)),
                px(shadow),
                size(px(width), px(height)),
                tiling,
            ),
            None
        );
    }
}

/// Property test: `State::normalize` always keeps `activation_counter >= max(window.last_activated)`
/// and preserves `open` / max `last_activated` when merging duplicate window IDs (including
/// near `u64::MAX`, where `saturating_add(1)` cannot panic).
#[hegel::test(test_cases = 100)]
fn state_normalize_enforces_activation_counter_and_merges_duplicate_windows(tc: TestCase) {
    let initial_counter = tc.draw(gs::integers::<u64>().min_value(0).max_value(50));
    let count = tc.draw(gs::integers::<usize>().min_value(1).max_value(8));
    let use_max_sentinel = tc.draw(gs::booleans());

    let mut state = State {
        activation_counter: initial_counter,
        ..State::default()
    };
    let mut expected_open: std::collections::HashMap<u64, bool> = std::collections::HashMap::new();
    let mut expected_last: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();

    for i in 0..count {
        // Intentionally draw from a small ID space (1..=3) to force duplicate window IDs.
        let win_id = tc.draw(gs::integers::<u64>().min_value(1).max_value(3));
        let open = tc.draw(gs::booleans());
        let last_activated = if use_max_sentinel && i == 0 {
            u64::MAX
        } else {
            tc.draw(gs::integers::<u64>().min_value(0).max_value(200))
        };
        *expected_open.entry(win_id).or_insert(false) |= open;
        let entry = expected_last.entry(win_id).or_insert(0);
        *entry = (*entry).max(last_activated);

        state.windows.push(WindowState {
            id: win_id,
            tabs: vec![TabState {
                id: 100 + i as u64,
                ..TabState::default()
            }],
            active_tab: 100 + i as u64,
            open,
            bounds: None,
            last_activated,
        });
    }

    state.normalize();

    assert_eq!(state.windows.len(), expected_open.len());
    for win in &state.windows {
        assert_eq!(
            win.open, expected_open[&win.id],
            "duplicate window merge must preserve open=true"
        );
        assert_eq!(
            win.last_activated, expected_last[&win.id],
            "duplicate window merge must preserve max(last_activated)"
        );
        assert!(
            state.activation_counter >= win.last_activated,
            "activation_counter ({}) must be >= window.last_activated ({})",
            state.activation_counter,
            win.last_activated
        );
    }
    // `Model::window_activated` uses saturating_add(1), which must never panic or wrap.
    let next = state.activation_counter.saturating_add(1);
    assert!(next >= state.activation_counter);
}

/// Property test: `Store::doc_ids` and `Store::convert_docs` ignore stray invalid `0.qe`
/// files in both `docs/` and `archive/` while still discovering and converting all valid IDs.
#[hegel::test(test_cases = 30)]
fn store_doc_ids_and_convert_docs_ignore_zero_id_files(tc: TestCase) {
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-zero-id-store-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let key = [0x42u8; 32];
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    let count = tc.draw(gs::integers::<usize>().min_value(1).max_value(6));
    let mut expected_ids = BTreeSet::new();
    for i in 1..=(count as u64) {
        let archived = tc.draw(gs::booleans());
        let text = tc.draw(gs::text().alphabet("abc123\n").min_size(1).max_size(32));
        store.write_doc(i, text.as_bytes()).unwrap();
        if archived {
            store.archive_doc(i).unwrap();
        }
        expected_ids.insert(i);
    }

    // Plant invalid `0.qe` files in both `docs/` and `archive/`.
    std::fs::write(dir.join("docs").join("0.qe"), b"bogus-zero-live").unwrap();
    std::fs::write(dir.join("archive").join("0.qe"), b"bogus-zero-archived").unwrap();

    let discovered: BTreeSet<u64> = store.doc_ids().unwrap().into_iter().collect();
    assert_eq!(discovered, expected_ids, "doc_ids must exclude 0.qe");

    let converted_count = std::cell::Cell::new(0usize);
    store
        .convert_docs(|bytes| {
            converted_count.set(converted_count.get() + 1);
            note_from_text(bytes)
        })
        .unwrap();
    assert_eq!(
        converted_count.get(),
        expected_ids.len(),
        "convert_docs must skip 0.qe and convert every valid doc"
    );
    // Verify valid docs converted cleanly to Loro snapshots.
    for id in expected_ids {
        let bytes = store.read_doc(id).unwrap().unwrap();
        let doc = LoroDoc::new();
        doc.import(&bytes).expect("converted doc is valid Loro");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Property test: `window_view::csd_frame_layout` always sets `shadow_inset == 0` whenever
/// ANY edge is tiled (so partially-tiled CSD windows never get transparent shadow padding on
/// untiled edges) and rounds each corner iff neither adjacent edge is tiled.
#[hegel::test(test_cases = 64)]
fn csd_frame_layout_matches_tiling_invariants(tc: TestCase) {
    use gpui::{Tiling, px};

    let tiling = Tiling {
        top: tc.draw(gs::booleans()),
        left: tc.draw(gs::booleans()),
        bottom: tc.draw(gs::booleans()),
        right: tc.draw(gs::booleans()),
    };

    let (shadow_inset, radii) = crate::window_view::csd_frame_layout(tiling);
    if tiling.is_tiled() {
        assert_eq!(
            shadow_inset,
            px(0.),
            "partially or fully tiled CSD window must have zero shadow_inset (tiling={tiling:?})"
        );
    } else {
        assert!(
            shadow_inset > px(0.),
            "untiled CSD window must have positive shadow_inset"
        );
    }

    assert_eq!(radii.top_left > px(0.), !tiling.top && !tiling.left);
    assert_eq!(radii.top_right > px(0.), !tiling.top && !tiling.right);
    assert_eq!(radii.bottom_left > px(0.), !tiling.bottom && !tiling.left);
    assert_eq!(radii.bottom_right > px(0.), !tiling.bottom && !tiling.right);
}

/// Property test: `SyncCode::parse` rejects unsafe bucket names and path-traversal prefixes,
/// and `Head::decode` rejects snapshot keys outside `snap/<single-segment>` (so a malformed
/// `head` can never read/delete `head`, logs, outside prefixes, or turn `DeleteObject` on `""`
/// into `DeleteBucket`).
#[hegel::test(test_cases = 64)]
fn hegel_sync_code_and_head_reject_path_traversal_and_unsafe_keys(tc: TestCase) {
    use std::collections::BTreeMap;

    use crate::bucket::{Head, Snapshot};

    let host = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
            .min_size(1)
            .max_size(12),
    );
    let endpoint = format!("https://{host}.example.com");
    let valid_bucket = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
            .min_size(1)
            .max_size(12),
    );
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));

    let bad_buckets = [
        "",
        "   ",
        ".",
        "..",
        "a/b",
        "a\\b",
        "my bucket",
        "bucket\tname",
        "/leading",
        "trailing/",
    ];
    for bad in bad_buckets {
        let code = SyncCode::for_test(endpoint.clone(), bad.into(), String::new(), key);
        assert!(
            SyncCode::parse(&code.encode()).is_err(),
            "SyncCode::parse must reject unsafe bucket {bad:?}"
        );
    }

    let seg = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789_-")
            .min_size(1)
            .max_size(8),
    );
    let bad_prefixes = [
        ".".to_string(),
        "..".to_string(),
        format!("./{seg}/"),
        format!("../{seg}/"),
        format!("{seg}/../other/"),
        format!("{seg}/."),
        format!("{seg}/.."),
        format!("{seg}\\sub/"),
    ];
    for bad in &bad_prefixes {
        let code = SyncCode::for_test(endpoint.clone(), valid_bucket.clone(), bad.clone(), key);
        assert!(
            SyncCode::parse(&code.encode()).is_err(),
            "SyncCode::parse must reject unsafe prefix {bad:?}"
        );
    }

    // Valid prefixes containing dots inside segment names (not `.` or `..`) must be accepted.
    for good in [
        String::new(),
        format!("{seg}/"),
        format!("{seg}.v1/notes/"),
        format!("..{seg}/"),
    ] {
        let code = SyncCode::for_test(endpoint.clone(), valid_bucket.clone(), good.clone(), key);
        assert!(
            SyncCode::parse(&code.encode()).is_ok(),
            "SyncCode::parse should accept valid prefix {good:?}"
        );
    }

    let bad_snap_keys = [
        "".to_string(),
        "head".to_string(),
        ".".to_string(),
        "..".to_string(),
        "../other-bucket/secret".to_string(),
        "log/0000000000000001/1".to_string(),
        "snap/".to_string(),
        "snap/.".to_string(),
        "snap/..".to_string(),
        format!("snap/{seg}/nested"),
        format!("snap/{seg}\\nested"),
        format!("/snap/{seg}"),
    ];
    for bad in &bad_snap_keys {
        let head = Head {
            epoch: 1,
            logs: BTreeMap::from([(1, 1)]),
            snapshot: Some(Snapshot {
                key: bad.clone(),
                covers: BTreeMap::from([(1, 1)]),
            }),
        };
        let bytes = serde_json::to_vec(&head).unwrap();
        assert!(
            Head::decode(&bytes).is_err(),
            "Head::decode must reject unsafe snapshot key {bad:?}"
        );
    }

    let good_head = Head {
        epoch: 1,
        logs: BTreeMap::from([(1, 1)]),
        snapshot: Some(Snapshot {
            key: format!("snap/{seg}"),
            covers: BTreeMap::from([(1, 1)]),
        }),
    };
    let decoded = Head::decode(&serde_json::to_vec(&good_head).unwrap()).unwrap();
    assert_eq!(decoded.snapshot.unwrap().key, format!("snap/{seg}"));
}

/// Verifies `Store::load_state` returns `State::default()` only when `state.qe` is genuinely
/// missing (`NotFound`), and propagates real I/O errors (such as `state.qe` being unreadable /
/// a directory) instead of silently starting fresh and clobbering state.
#[test]
fn store_load_state_propagates_non_not_found_io_error() {
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-load-state-io-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x42; 32]).unwrap();

    // Missing `state.qe` -> clean default state.
    let empty = store.load_state().expect("missing state.qe is ok");
    assert!(empty.windows.is_empty());

    // Directory at `state.qe` -> non-NotFound I/O error (`IsADirectory`) must be propagated.
    std::fs::create_dir(dir.join("state.qe")).unwrap();
    let err = store.load_state().err();
    assert!(
        err.is_some(),
        "non-NotFound I/O error on state.qe must fail instead of returning empty default state"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `Store::read_workspace` returns `Ok(None)` when `workspace.qe` is missing or
/// corrupt (set aside), but propagates real non-`NotFound` I/O errors so
/// `load_workspace_and_state` fails cleanly instead of rebuilding and wiping `sync.qe`.
#[test]
fn store_read_workspace_propagates_non_not_found_io_error() {
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-read-ws-io-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x43; 32]).unwrap();

    // Missing `workspace.qe` -> Ok(None).
    assert!(store.read_workspace().expect("missing workspace is ok").is_none());

    // Write valid `sync.qe` and put a directory at `workspace.qe` to force `IsADirectory`.
    store.write_sync_state(b"{\"device\":7}").unwrap();
    std::fs::create_dir(dir.join("workspace.qe")).unwrap();

    assert!(
        store.read_workspace().is_err(),
        "non-NotFound I/O error on workspace.qe must return Err"
    );
    assert!(
        crate::model::load_workspace_and_state(&store).is_err(),
        "load_workspace_and_state must propagate read_workspace I/O error"
    );
    assert!(
        store.read_sync_state().is_some(),
        "sync.qe must NOT be wiped when workspace.qe fails with a filesystem I/O error"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `stored_doc_status` distinguishes missing notes, non-empty notes, cleared notes
/// (empty text with non-empty Loro history), and corrupt/unreadable notes (never discarded).
#[hegel::test(test_cases = 20)]
fn hegel_stored_doc_status_distinguishes_cleared_nonempty_missing_and_corrupt(tc: TestCase) {
    let text = tc.draw(
        gs::text()
            .alphabet("abcdef012345 \n🦀")
            .min_size(1)
            .max_size(40),
    );
    let garbage: Vec<u8> = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(64));

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-doc-status-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x44; 32]).unwrap();

    // 1. Missing note -> empty, no history.
    assert_eq!(crate::model::stored_doc_status(&store, 1), (true, false));

    // 2. Non-empty note -> not empty, has history.
    let doc = LoroDoc::new();
    doc.get_text("text").insert(0, &text).unwrap();
    doc.commit();
    store
        .write_doc(2, &doc.export(ExportMode::Snapshot).unwrap())
        .unwrap();
    assert_eq!(crate::model::stored_doc_status(&store, 2), (false, true));

    // 3. Previously written, then cleared note -> empty text, STILL has history!
    let len = doc.get_text("text").len_unicode();
    doc.get_text("text").delete(0, len).unwrap();
    doc.commit();
    assert!(doc.get_text("text").is_empty());
    assert!(!doc.oplog_vv().is_empty());
    store
        .write_doc(3, &doc.export(ExportMode::Snapshot).unwrap())
        .unwrap();
    assert_eq!(
        crate::model::stored_doc_status(&store, 3),
        (true, true),
        "cleared note on disk must be recognized as empty while retaining history"
    );

    // 4. Corrupt sealed file on disk -> treated as (false, true) so never discarded.
    std::fs::write(dir.join("docs").join("4.qe"), &garbage).unwrap();
    assert_eq!(crate::model::stored_doc_status(&store, 4), (false, true));

    // 5. Validly sealed but corrupt Loro payload -> also treated as (false, true).
    store.write_doc(5, b"not-valid-loro-bytes").unwrap();
    assert_eq!(crate::model::stored_doc_status(&store, 5), (false, true));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `reconcile_doc_dirs` keeps `docs/` and `archive/` aligned for:
/// - cleared-and-closed tabs (leaving `prev_live` without appearing in `archived`),
/// - newly archived tabs (both previously live and previously absent), and
/// - unarchived/restored tabs entering `live`.
#[hegel::test(test_cases = 30)]
fn hegel_reconcile_doc_dirs_moves_cleared_archived_and_unarchived_notes(tc: TestCase) {
    use std::collections::HashSet;

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-reconcile-dirs-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x45; 32]).unwrap();

    let mut prev_live = HashSet::new();
    let mut live = HashSet::new();
    let mut prev_archived = HashSet::new();
    let mut archived = Vec::new();
    let mut initial_in_docs = HashSet::new();

    for id in 1u64..=12 {
        // Choose transition scenario for each note id.
        let scenario = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
        store.write_doc(id, format!("note-{id}").as_bytes()).unwrap();
        match scenario {
            // 0: stayed live
            0 => {
                prev_live.insert(id);
                live.insert(id);
                initial_in_docs.insert(id);
            }
            // 1: cleared-and-closed (left prev_live, NOT in archived) -> must move to archive/
            1 => {
                prev_live.insert(id);
                initial_in_docs.insert(id);
            }
            // 2: archived from live -> must move to archive/
            2 => {
                prev_live.insert(id);
                archived.push(ArchivedTab {
                    id,
                    archived_at: 100 + id,
                });
                initial_in_docs.insert(id);
            }
            // 3: newly archived remotely (never in prev_live, file landed in docs/) -> must move to archive/
            3 => {
                archived.push(ArchivedTab {
                    id,
                    archived_at: 200 + id,
                });
                initial_in_docs.insert(id);
            }
            // 4: restored from archive/ into live -> must move to docs/
            4 => {
                prev_archived.insert(id);
                live.insert(id);
                store.archive_doc(id).unwrap();
            }
            // 5: already archived and stayed archived -> remains in archive/
            _ => {
                prev_archived.insert(id);
                archived.push(ArchivedTab {
                    id,
                    archived_at: 300 + id,
                });
                store.archive_doc(id).unwrap();
            }
        }
    }

    crate::model::reconcile_doc_dirs(&store, &prev_live, &live, &prev_archived, &archived);

    for id in 1u64..=12 {
        let in_docs = dir.join("docs").join(format!("{id}.qe")).exists();
        let in_archive = dir.join("archive").join(format!("{id}.qe")).exists();
        if live.contains(&id) {
            assert!(
                in_docs && !in_archive,
                "live note {id} must be in docs/ (in_docs={in_docs}, in_archive={in_archive})"
            );
        } else {
            assert!(
                !in_docs && in_archive,
                "non-live note {id} must be in archive/ (in_docs={in_docs}, in_archive={in_archive}, was_docs={})",
                initial_in_docs.contains(&id)
            );
        }
        assert_eq!(
            store.read_doc(id).unwrap(),
            Some(format!("note-{id}").into_bytes())
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `SyncCode::parse` rejects endpoints with query/fragment, bucket names with `?`/`#`
/// or control chars, and prefixes/credentials with control chars; and `Head::decode` rejects
/// `snap/` keys containing `?`, `#`, whitespace, or control chars.
#[hegel::test(test_cases = 25)]
fn hegel_sync_code_and_head_reject_query_fragment_and_control_chars(tc: TestCase) {
    use std::collections::BTreeMap;

    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    use crate::bucket::{Head, Snapshot};

    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let seg = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789_-")
            .min_size(1)
            .max_size(10),
    );
    let ctrl_char = tc.draw(gs::sampled_from(vec!['\0', '\n', '\r', '\t', '\x1b', '\x7f']));
    let url_delim = tc.draw(gs::sampled_from(vec!['?', '#']));

    // Endpoint with query, fragment, or control chars must be rejected.
    let bad_endpoints = [
        format!("https://s3.example.com?{seg}=1"),
        format!("https://s3.example.com/path?{seg}=1"),
        format!("https://s3.example.com#{seg}"),
        format!("https://s3.example.com/path#{seg}"),
        format!("https://s3.example.com/{seg}{ctrl_char}"),
    ];
    for ep in &bad_endpoints {
        let code = SyncCode::for_test(ep.clone(), "notes".into(), "p/".into(), key);
        assert!(
            SyncCode::parse(&code.encode()).is_err(),
            "endpoint {ep:?} with query/fragment/control char must be rejected"
        );
    }

    // Bucket with `?`, `#`, or control char must be rejected.
    for bad_bucket in [
        format!("{seg}{url_delim}x"),
        format!("{seg}{ctrl_char}x"),
    ] {
        let code = SyncCode::for_test(
            "https://s3.example.com".into(),
            bad_bucket.clone(),
            "p/".into(),
            key,
        );
        assert!(
            SyncCode::parse(&code.encode()).is_err(),
            "bucket {bad_bucket:?} must be rejected"
        );
    }

    // Prefix with control char must be rejected.
    let bad_prefix = format!("{seg}{ctrl_char}x/");
    let code = SyncCode::for_test(
        "https://s3.example.com".into(),
        "notes".into(),
        bad_prefix.clone(),
        key,
    );
    assert!(
        SyncCode::parse(&code.encode()).is_err(),
        "prefix {bad_prefix:?} with control char must be rejected"
    );

    // Credentials with control chars must be rejected.
    let key_b64 = URL_SAFE_NO_PAD.encode(key);
    for (key_id, secret, label) in [
        (format!("{seg}{ctrl_char}k"), "good-secret".into(), "key_id"),
        ("good-key".into(), format!("{seg}{ctrl_char}s"), "secret"),
    ] {
        let json = serde_json::json!({
            "endpoint": "https://s3.example.com",
            "bucket": "notes",
            "prefix": "p/",
            "key_id": key_id,
            "secret": secret,
            "key": key_b64,
        });
        let encoded = format!(
            "qesync1.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json).unwrap())
        );
        assert!(
            SyncCode::parse(&encoded).is_err(),
            "{label} with control char must be rejected"
        );
    }

    // Head snapshot keys with `?`, `#`, whitespace, or control chars must be rejected.
    for bad_key in [
        format!("snap/{seg}{url_delim}x"),
        format!("snap/{seg} x"),
        format!("snap/{seg}{ctrl_char}x"),
    ] {
        let head = Head {
            epoch: 1,
            logs: BTreeMap::from([(1, 1)]),
            snapshot: Some(Snapshot {
                key: bad_key.clone(),
                covers: BTreeMap::from([(1, 1)]),
            }),
        };
        let bytes = serde_json::to_vec(&head).unwrap();
        assert!(
            Head::decode(&bytes).is_err(),
            "Head::decode must reject snapshot key {bad_key:?}"
        );
    }
}

/// Verifies `Store::doc_ids` and `Store::convert_docs` ignore directories named `<id>.qe` and
/// non-canonical stems (`+42.qe`, `0042.qe`, `0007.qe`) while preserving valid `<id>.qe` files.
#[test]
fn store_doc_files_ignores_directories_and_non_canonical_stems() {
    use std::sync::Mutex;

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-doc-files-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x46; 32]).unwrap();

    // Valid canonical doc files in `docs/` and `archive/`.
    store.write_doc(42, b"valid-live").unwrap();
    store.write_doc(7, b"valid-archived").unwrap();
    store.archive_doc(7).unwrap();

    // Bogus entries that must be ignored.
    std::fs::create_dir(dir.join("docs").join("123.qe")).unwrap();
    std::fs::create_dir(dir.join("archive").join("99.qe")).unwrap();
    std::fs::write(dir.join("docs").join("+42.qe"), b"bogus-plus").unwrap();
    std::fs::write(dir.join("docs").join("0042.qe"), b"bogus-leading-zero").unwrap();
    std::fs::write(dir.join("archive").join("0007.qe"), b"bogus-arch-zero").unwrap();
    std::fs::write(dir.join("docs").join("0.qe"), b"bogus-zero").unwrap();

    let mut ids = store.doc_ids().unwrap();
    ids.sort_unstable();
    assert_eq!(ids, vec![7, 42]);

    // Converting docs must succeed (never failing on `123.qe` directory or bogus files)
    // and visit only the two real notes.
    let visited = Mutex::new(Vec::new());
    store
        .convert_docs(|bytes| {
            visited.lock().unwrap().push(bytes.to_vec());
            Ok(Some(bytes.to_vec()))
        })
        .unwrap();
    let mut visited = visited.into_inner().unwrap();
    visited.sort();
    assert_eq!(
        visited,
        vec![b"valid-archived".to_vec(), b"valid-live".to_vec()]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `sync_status_label` sanitizes control characters and newlines in failed sync
/// errors and caps the displayed suffix at 60 characters plus an ellipsis.
#[hegel::test(test_cases = 40)]
fn hegel_sync_status_label_sanitizes_control_chars_and_bounds_length(tc: TestCase) {
    let raw = tc.draw(
        gs::text()
            .alphabet("abcXYZ0123 \n\r\t\0\x1b\x07é🦀")
            .min_size(0)
            .max_size(140),
    );
    let label = crate::window_view::sync_status_label(&crate::model::SyncStatus::Failed(raw));
    assert!(
        label.starts_with("Can't sync: "),
        "unexpected prefix: {label:?}"
    );
    assert!(
        !label.chars().any(char::is_control),
        "sync_status_label must not contain control chars: {label:?}"
    );
    let suffix = label.strip_prefix("Can't sync: ").unwrap();
    assert!(
        suffix.chars().count() <= 61,
        "suffix must be at most 60 chars + ellipsis, got {} in {label:?}",
        suffix.chars().count()
    );
    assert!(
        !suffix.contains("  "),
        "collapsed whitespace should not contain double spaces: {label:?}"
    );
}

/// Verifies `resize_edge` never returns a resize edge for coordinates outside the window
/// bounds (e.g. negative or beyond width/height) and strictly respects `Tiling` flags.
#[hegel::test(test_cases = 50)]
fn hegel_resize_edge_rejects_out_of_bounds_and_respects_tiling(tc: TestCase) {
    use gpui::{ResizeEdge, Tiling, point, px, size};

    use crate::window_view::resize_edge;

    let width = tc.draw(gs::integers::<i32>().min_value(120).max_value(1200)) as f32;
    let height = tc.draw(gs::integers::<i32>().min_value(80).max_value(900)) as f32;
    let shadow = px(10.);
    let tiling = Tiling {
        top: tc.draw(gs::booleans()),
        bottom: tc.draw(gs::booleans()),
        left: tc.draw(gs::booleans()),
        right: tc.draw(gs::booleans()),
    };
    let window_size = size(px(width), px(height));

    // Out-of-bounds coordinates on every side must always return `None`.
    let outside = [
        point(px(-1.), px(height / 2.)),
        point(px(-500.), px(5.)),
        point(px(width / 2.), px(-1.)),
        point(px(5.), px(-500.)),
        point(px(width + 1.), px(height / 2.)),
        point(px(width / 2.), px(height + 1.)),
        point(px(width + 50.), px(height + 50.)),
        point(px(-20.), px(-20.)),
    ];
    for pos in outside {
        assert_eq!(
            resize_edge(pos, shadow, window_size, tiling),
            None,
            "out-of-bounds pos {pos:?} for size {window_size:?} must return None"
        );
    }

    // Center of the window is strictly inside `inner`, so must return `None`.
    assert_eq!(
        resize_edge(point(px(width / 2.), px(height / 2.)), shadow, window_size, tiling),
        None
    );

    // Random in-bounds position must respect `tiling` flags (never return a tiled edge).
    let x = tc.draw(gs::integers::<i32>().min_value(0).max_value(width as i32 - 1)) as f32;
    let y = tc.draw(gs::integers::<i32>().min_value(0).max_value(height as i32 - 1)) as f32;
    if let Some(edge) = resize_edge(point(px(x), px(y)), shadow, window_size, tiling) {
        match edge {
            ResizeEdge::Top => assert!(!tiling.top),
            ResizeEdge::Bottom => assert!(!tiling.bottom),
            ResizeEdge::Left => assert!(!tiling.left),
            ResizeEdge::Right => assert!(!tiling.right),
            ResizeEdge::TopLeft => assert!(!tiling.top && !tiling.left),
            ResizeEdge::TopRight => assert!(!tiling.top && !tiling.right),
            ResizeEdge::BottomLeft => assert!(!tiling.bottom && !tiling.left),
            ResizeEdge::BottomRight => assert!(!tiling.bottom && !tiling.right),
        }
    }
}

/// Verifies `title_of` strips control characters, splits on bare `\r` as well as `\n`,
/// skips control-only lines, and bounds titles to 40 characters plus an ellipsis.
#[hegel::test(test_cases = 50)]
fn hegel_title_of_sanitizes_control_chars_and_bare_cr(tc: TestCase) {
    let raw = tc.draw(
        gs::text()
            .alphabet("abcXYZ0123# \n\r\t\0\x1b\x07é🦀")
            .min_size(0)
            .max_size(140),
    );
    let title = title_of(&raw);
    assert!(
        !title.chars().any(char::is_control),
        "title_of must never emit control chars: {title:?} from {raw:?}"
    );
    assert!(
        title.chars().count() <= 41,
        "title_of must cap length at 40 chars + ellipsis: {title:?}"
    );
    if raw
        .chars()
        .all(|c| c.is_whitespace() || c.is_control())
    {
        assert!(title.is_empty());
    }
    // Leading Markdown heading markers are stripped, while hashes in heading content stay.
    assert_eq!(title_of("  ###  \r\n"), "");
    assert_eq!(title_of("# #todo"), "#todo");
    // Bare CR separates lines cleanly and never leaks into the title.
    assert_eq!(title_of("\0\x07\r## Hello\x1bWorld\rSecond"), "Hello World");
}

/// Verifies `Workspace::update` safely deduplicates unnormalized `State` inputs containing
/// duplicate window IDs, duplicate tab IDs (within/across windows and archived), and `id == 0`,
/// without failing with Loro `mov_to` index errors.
#[hegel::test(test_cases = 35)]
fn hegel_workspace_update_handles_unnormalized_duplicate_and_zero_ids(tc: TestCase) {
    use std::collections::HashSet;

    let num_windows = tc.draw(gs::integers::<usize>().min_value(1).max_value(5));
    let mut state = State::default();
    for _ in 0..num_windows {
        let wid = tc.draw(gs::integers::<u64>().min_value(0).max_value(3));
        let num_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
        let mut tabs = Vec::with_capacity(num_tabs);
        for _ in 0..num_tabs {
            let tid = tc.draw(gs::integers::<u64>().min_value(0).max_value(5));
            tabs.push(TabState {
                id: tid,
                ..TabState::default()
            });
        }
        state.windows.push(WindowState {
            id: wid,
            tabs,
            active_tab: 0,
            open: true,
            bounds: None,
            last_activated: 1,
        });
    }
    let num_archived = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
    for i in 0..num_archived {
        let tid = tc.draw(gs::integers::<u64>().min_value(0).max_value(6));
        state.archived.push(ArchivedTab {
            id: tid,
            archived_at: 100 + i as u64,
        });
    }

    let mut ws = Workspace::load(None).unwrap();
    ws.update(&state)
        .expect("Workspace::update must succeed even on unnormalized duplicate/zero IDs");
    // Updating a second time with the same unnormalized state must also succeed idempotently.
    ws.update(&state)
        .expect("repeated Workspace::update must stay idempotent");

    let projected = ws.project(State::default());
    let mut seen_windows = HashSet::new();
    let mut seen_tabs = HashSet::new();
    for w in &projected.windows {
        assert_ne!(w.id, 0);
        assert!(seen_windows.insert(w.id), "duplicate projected window {}", w.id);
        for t in &w.tabs {
            assert_ne!(t.id, 0);
            assert!(seen_tabs.insert(t.id), "duplicate projected live tab {}", t.id);
        }
    }
    let mut seen_arch = HashSet::new();
    for a in &projected.archived {
        assert_ne!(a.id, 0);
        assert!(
            !seen_tabs.contains(&a.id),
            "tab {} must not be both live and archived",
            a.id
        );
        assert!(seen_arch.insert(a.id), "duplicate projected archived tab {}", a.id);
    }
}

/// Verifies `set_aside` preserves multiple corrupt backups within the same second without
/// overwriting earlier backups, and `Store` doc operations (`read_doc`, `doc_is_empty`,
/// `archive_doc`, `unarchive_doc`) ignore stray directories named `<id>.qe`.
#[test]
fn store_set_aside_and_doc_ops_preserve_backups_and_ignore_stray_dirs() {
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-set-aside-dirs-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x47; 32]).unwrap();

    // Two back-to-back corrupt `state.qe` loads within the same second must preserve BOTH backups.
    std::fs::write(dir.join("state.qe"), b"corrupt-state-one").unwrap();
    let _ = store.load_state().unwrap();
    std::fs::write(dir.join("state.qe"), b"corrupt-state-two").unwrap();
    let _ = store.load_state().unwrap();

    let mut backups: Vec<Vec<u8>> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("state.unreadable-")
        })
        .map(|e| std::fs::read(e.path()).unwrap())
        .collect();
    backups.sort();
    assert_eq!(
        backups,
        vec![b"corrupt-state-one".to_vec(), b"corrupt-state-two".to_vec()],
        "back-to-back set_aside calls must not overwrite earlier backup"
    );

    // Put a real archived note at `archive/42.qe` and a stray directory at `docs/42.qe`.
    store.write_doc(42, b"archived-payload").unwrap();
    store.archive_doc(42).unwrap();
    std::fs::create_dir(dir.join("docs").join("42.qe")).unwrap();

    assert!(
        !store.doc_is_empty(42),
        "real archived note 42 must not be reported empty"
    );
    assert_eq!(
        store.read_doc(42).unwrap(),
        Some(b"archived-payload".to_vec()),
        "stray directory docs/42.qe must not shadow archive/42.qe"
    );
    // `archive_doc(42)` must ignore the directory `docs/42.qe` instead of clobbering `archive/42.qe`.
    store.archive_doc(42).unwrap();
    assert_eq!(
        store.read_doc(42).unwrap(),
        Some(b"archived-payload".to_vec())
    );
    // A note with ONLY a stray directory (no real file) must be reported empty.
    std::fs::create_dir(dir.join("docs").join("99.qe")).unwrap();
    assert!(store.doc_is_empty(99));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies `SyncCode::parse` rejects endpoints containing ASCII whitespace or embedded
/// URL credentials (userinfo), while accepting clean `http`/`https` endpoints.
#[hegel::test(test_cases = 30)]
fn hegel_sync_code_rejects_endpoint_whitespace_and_userinfo(tc: TestCase) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let host = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz0123456789").min_size(3).max_size(12));
    let user = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz").min_size(1).max_size(8));
    let pass = tc.draw(gs::text().alphabet("abcdefghijklmnopqrstuvwxyz0123456789").min_size(1).max_size(8));
    let key = URL_SAFE_NO_PAD.encode([0x5A; 32]);

    let make = |endpoint: &str| {
        let json = serde_json::json!({
            "endpoint": endpoint,
            "bucket": "notes",
            "prefix": "p/",
            "key_id": "kid",
            "secret": "sec",
            "key": key,
        });
        format!("qesync1.{}", URL_SAFE_NO_PAD.encode(json.to_string().as_bytes()))
    };

    let clean = format!("https://{host}.example.com");
    assert!(
        SyncCode::parse(&make(&clean)).is_ok(),
        "clean endpoint {clean:?} must parse"
    );

    let bad_endpoints = [
        format!(" https://{host}.example.com"),
        format!("https://{host}.example.com "),
        format!("https://{host}.example.com/a b"),
        format!("https://{user}@{host}.example.com"),
        format!("https://{user}:{pass}@{host}.example.com"),
    ];
    for ep in bad_endpoints {
        assert!(
            SyncCode::parse(&make(&ep)).is_err(),
            "endpoint {ep:?} with whitespace or userinfo must be rejected"
        );
    }
}

/// Verifies `mirror_buffer_edits` self-heals via full text resync when `LoroDoc` has drifted
/// from `text::Buffer` (including when incremental `delete_utf8`/`insert_utf8` fails mid-batch
/// or byte lengths diverge), so subsequent remote merges never clobber local buffer edits.
#[hegel::test(test_cases = 40)]
fn hegel_mirror_buffer_edits_self_heals_after_drift_or_edit_error(tc: TestCase) {
    let initial = tc.draw(
        gs::text()
            .alphabet("abcxyz123 \né🦀")
            .min_size(2)
            .max_size(40),
    );
    let drifted = tc.draw(
        gs::text()
            .alphabet("pqrst098 \n")
            .min_size(0)
            .max_size(25),
    );
    let num_edits = tc.draw(gs::integers::<usize>().min_value(1).max_value(5));

    let mut buffer = text::Buffer::new(
        text::ReplicaId::LOCAL,
        text::BufferId::new(1).unwrap(),
        initial.as_str(),
    );
    let edits = buffer.subscribe();

    // Deliberately seed `note` with drifted text of a different byte length so either
    // an incremental edit fails mid-batch or `len_utf8() != buffer.len()` triggers resync.
    let drifted = if drifted.len() == initial.len() {
        format!("{drifted}!")
    } else {
        drifted
    };
    let note = LoroDoc::new();
    if !drifted.is_empty() {
        note.get_text("text").insert(0, &drifted).unwrap();
        note.commit();
    }

    for _ in 0..num_edits {
        let len = buffer.len();
        let start = tc.draw(gs::integers::<usize>().min_value(0).max_value(len));
        let end = tc.draw(gs::integers::<usize>().min_value(start).max_value(len));
        let start = buffer.clip_offset(start, text::Bias::Left);
        let end = buffer.clip_offset(end, text::Bias::Right);
        let replacement = tc.draw(
            gs::text()
                .alphabet("defgh456 \nü🚀")
                .min_size(0)
                .max_size(12),
        );
        buffer.edit([(start..end, replacement.as_str())]);
    }

    let applied = crate::model::mirror_buffer_edits(&buffer, &edits, &note)
        .expect("mirror_buffer_edits must self-heal instead of returning Err on drift");
    if applied {
        assert_eq!(
            note.get_text("text").to_string(),
            buffer.text(),
            "Loro note must match buffer text exactly after self-healing"
        );
    }
}

/// Verifies `Store::read_doc` never returns a spurious `Ok(None)` when another thread
/// concurrently alternates `archive_doc` and `unarchive_doc` (matching background
/// `find_unsynced_notes` racing with main-thread tab close/remote unarchive).
#[test]
fn store_read_doc_survives_concurrent_archive_and_unarchive() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-read-doc-race-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x61; 32]).unwrap();
    let payload = b"important-note-payload-must-never-vanish".to_vec();
    store.write_doc(77, &payload).unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let writer_store = store.clone();
    let writer_done = done.clone();
    let writer = std::thread::spawn(move || {
        for _ in 0..400 {
            writer_store.archive_doc(77).unwrap();
            writer_store.unarchive_doc(77).unwrap();
        }
        writer_done.store(true, Ordering::Release);
    });

    let mut reads = 0usize;
    while !done.load(Ordering::Acquire) || reads < 50 {
        let got = store
            .read_doc(77)
            .expect("concurrent archive/unarchive must not cause read_doc I/O error");
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "concurrent archive/unarchive must never make read_doc return Ok(None)"
        );
        assert!(
            !store.doc_is_empty(77),
            "concurrent archive/unarchive must never report doc_is_empty == true"
        );
        if reads % 25 == 0 {
            assert_eq!(
                store.doc_ids().unwrap(),
                vec![77],
                "concurrent archive/unarchive must never make doc_ids() skip an existing note"
            );
        }
        reads += 1;
    }

    writer.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression test: `Store::read_workspace` must fail with `Err` when the encryption key is
/// unavailable rather than treating the keychain failure as a corrupt file and moving an
/// intact `workspace.qe` aside to `workspace.unreadable-*`.
#[test]
fn store_read_workspace_with_unavailable_key_preserves_file() {
    let dir = std::env::temp_dir().join(format!(
        "quick-edit-locked-workspace-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let key = [0x42; 32];
    let store = crate::store::Store::open_for_test(dir.clone(), key).unwrap();

    let mut state = State {
        windows: vec![WindowState {
            id: 10,
            tabs: vec![
                TabState {
                    id: 101,
                    title: "Alpha".into(),
                    ..Default::default()
                },
                TabState {
                    id: 102,
                    title: "Beta".into(),
                    ..Default::default()
                },
            ],
            active_tab: 101,
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        ..State::default()
    };
    state.normalize();
    let mut ws = Workspace::load(None).unwrap();
    ws.update(&state).unwrap();
    store
        .save_state(&serde_json::to_vec(&state).unwrap(), &ws.snapshot().unwrap())
        .unwrap();

    // Open with an unavailable encryption key: both `read_workspace` and
    // `load_workspace_and_state` must fail without touching `workspace.qe`.
    let locked = crate::store::Store::open_locked_for_test(dir.clone()).unwrap();
    assert!(
        locked.read_workspace().is_err(),
        "read_workspace must propagate unavailable key error"
    );
    assert!(
        crate::model::load_workspace_and_state(&locked).is_err(),
        "load_workspace_and_state must propagate unavailable key error"
    );
    assert!(
        dir.join("workspace.qe").is_file(),
        "workspace.qe must not be moved aside when the key is unavailable"
    );
    let unreadable: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("unreadable"))
        .collect();
    assert!(
        unreadable.is_empty(),
        "no workspace.unreadable-* backup may be created on key error; found {unreadable:?}"
    );

    // Reopening with the real key loads the intact workspace cleanly with `rebuilt == false`.
    let unlocked = crate::store::Store::open_for_test(dir.clone(), key).unwrap();
    let (_ws, loaded, rebuilt) = crate::model::load_workspace_and_state(&unlocked).unwrap();
    assert!(!rebuilt, "intact workspace must not be rebuilt");
    assert_eq!(loaded.windows.len(), 1);
    assert_eq!(
        loaded.windows[0]
            .tabs
            .iter()
            .map(|t| t.id)
            .collect::<Vec<_>>(),
        vec![101, 102]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Property test: `byte_edits` produced from concurrent multi-byte UTF-8 Loro text diffs,
/// when coalesced contiguously (as `language::Buffer::edit` does) and applied to a real
/// `text::Buffer`, must always produce the exact `LoroText` string without falling back.
#[hegel::test(test_cases = 60)]
fn hegel_byte_edits_and_coalescing_match_loro_diff_on_concurrent_utf8(tc: TestCase) {
    use loro::ContainerTrait as _;

    let alphabet = "abcéü🚀\n ";
    let base_text = tc.draw(gs::text().alphabet(alphabet).min_size(0).max_size(24));
    let local_ops = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
    let remote_ops = tc.draw(gs::integers::<usize>().min_value(1).max_value(8));

    let doc_local = LoroDoc::new();
    doc_local.set_peer_id(1).unwrap();
    if !base_text.is_empty() {
        doc_local.get_text("text").insert(0, &base_text).unwrap();
        doc_local.commit();
    }
    let snapshot = doc_local.export(ExportMode::Snapshot).unwrap();

    let doc_remote = LoroDoc::new();
    doc_remote.set_peer_id(2).unwrap();
    doc_remote.import(&snapshot).unwrap();

    let apply_random_text_ops = |doc: &LoroDoc, count: usize| {
        let text = doc.get_text("text");
        for _ in 0..count {
            let cur = text.to_string();
            let char_len = cur.chars().count();
            let do_delete = char_len > 0 && tc.draw(gs::booleans());
            if do_delete {
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(char_len - 1));
                let del = tc.draw(
                    gs::integers::<usize>()
                        .min_value(1)
                        .max_value((char_len - pos).min(6)),
                );
                let byte_start = cur.char_indices().nth(pos).map_or(cur.len(), |(i, _)| i);
                let byte_end = cur
                    .char_indices()
                    .nth(pos + del)
                    .map_or(cur.len(), |(i, _)| i);
                text.delete_utf8(byte_start, byte_end - byte_start).unwrap();
            } else {
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(char_len));
                let ins = tc.draw(gs::text().alphabet(alphabet).min_size(1).max_size(6));
                let byte_pos = cur.char_indices().nth(pos).map_or(cur.len(), |(i, _)| i);
                text.insert_utf8(byte_pos, &ins).unwrap();
            }
            doc.commit();
        }
    };

    apply_random_text_ops(&doc_local, local_ops);
    apply_random_text_ops(&doc_remote, remote_ops);

    let old = doc_local.get_text("text").to_string();
    let mut buffer = text::Buffer::new(
        text::ReplicaId::LOCAL,
        text::BufferId::new(1).unwrap(),
        old.as_str(),
    );

    let before = doc_local.state_frontiers();
    let remote_update = doc_remote.export(ExportMode::Snapshot).unwrap();
    doc_local.import(&remote_update).unwrap();

    let text_id = doc_local.get_text("text").id();
    let diff = doc_local
        .diff(&before, &doc_local.state_frontiers())
        .unwrap();
    let raw_edits: Vec<(std::ops::Range<usize>, String)> = diff
        .iter()
        .filter(|(id, _)| **id == text_id)
        .flat_map(|(_, d)| match d {
            loro::event::Diff::Text(deltas) => crate::model::byte_edits(&old, deltas),
            _ => Vec::new(),
        })
        .collect();

    // Coalesce contiguous edits exactly as `language::Buffer::edit` does before `text::Buffer::edit`.
    let mut coalesced: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for (range, new_text) in raw_edits {
        if range.is_empty() && new_text.is_empty() {
            continue;
        }
        if let Some((prev_range, prev_text)) = coalesced.last_mut()
            && prev_range.end >= range.start
        {
            prev_range.end = prev_range.end.max(range.end);
            prev_text.push_str(&new_text);
        } else {
            coalesced.push((range, new_text));
        }
    }

    if !coalesced.is_empty() {
        buffer.edit(coalesced);
    }

    assert_eq!(
        buffer.text(),
        doc_local.get_text("text").to_string(),
        "byte_edits + coalescing must match LoroText exactly after concurrent UTF-8 merges"
    );
}

/// Property test: `bucket::transient` must treat permanent `ureq::Error` variants (oversized
/// response headers, body limit exceeded, bad URI, invalid proxy URL, redirect errors, HTTPS/TLS
/// requirement errors, and non-transient HTTP 4xx status codes) as non-transient (`Status::Failed`),
/// while keeping network/timeout/5xx/408/409/429 errors transient (`Status::Unreachable`), even
/// when wrapped in `anyhow::Error::context`.
#[hegel::test(test_cases = 60)]
fn hegel_transient_error_classification_separates_permanent_ureq_and_http_errors(tc: TestCase) {
    let status = tc.draw(gs::integers::<u16>().min_value(100).max_value(599));
    let header_size = tc.draw(gs::integers::<usize>().min_value(65_537).max_value(200_000));
    let body_limit = tc.draw(gs::integers::<u64>().min_value(1).max_value(10_000_000));
    let wrap_context = tc.draw(gs::booleans());

    let check = |err: ureq::Error, expected_transient: bool, label: &str| {
        let err = if wrap_context {
            anyhow::Error::from(err).context("reading head")
        } else {
            anyhow::Error::from(err)
        };
        assert_eq!(
            crate::bucket::transient(&err),
            expected_transient,
            "unexpected transient classification for {label} (wrap_context={wrap_context})"
        );
    };

    // Permanent / misconfiguration / size-limit ureq errors must NOT be masked as "Offline".
    check(ureq::Error::BadUri("not a uri".into()), false, "BadUri");
    check(ureq::Error::InvalidProxyUrl, false, "InvalidProxyUrl");
    check(
        ureq::Error::LargeResponseHeader(header_size, 65_536),
        false,
        "LargeResponseHeader",
    );
    check(
        ureq::Error::BodyExceedsLimit(body_limit),
        false,
        "BodyExceedsLimit",
    );
    check(ureq::Error::TooManyRedirects, false, "TooManyRedirects");
    check(ureq::Error::RedirectFailed, false, "RedirectFailed");
    check(
        ureq::Error::RequireHttpsOnly("http://example.com".into()),
        false,
        "RequireHttpsOnly",
    );
    check(ureq::Error::TlsRequired, false, "TlsRequired");

    // Transient transport / network errors must stay classified as transient.
    check(
        ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        )),
        true,
        "Io(ConnectionReset)",
    );
    check(ureq::Error::HostNotFound, true, "HostNotFound");
    check(ureq::Error::ConnectionFailed, true, "ConnectionFailed");
    check(
        ureq::Error::Timeout(ureq::Timeout::Global),
        true,
        "Timeout(Global)",
    );
    check(
        ureq::Error::ConnectProxyFailed("502".into()),
        true,
        "ConnectProxyFailed",
    );
    check(ureq::Error::Tls("handshake"), true, "Tls");

    // `StatusCode(code)` must match the exact transient HTTP status policy (5xx, 408, 409, 429).
    let expected_status_transient =
        status >= 500 || status == 408 || status == 409 || status == 429;
    check(
        ureq::Error::StatusCode(status),
        expected_status_transient,
        &format!("StatusCode({status})"),
    );
}

/// Property test: `record_received_range` must advance `vv` for contiguous or overlapping
/// ranges (`start <= current < end`) without signaling a gap, and must refuse to jump past
/// a causal gap (`start > current`, returning `has_gap = true`) so a device holding `[0..start)`
/// locally still exports `[current..end)` to repair a bucket that only received `[start..end)`.
#[hegel::test(test_cases = 50)]
fn hegel_record_received_range_preserves_causal_gaps_and_heals_missing_prefixes(tc: TestCase) {
    let prefix_a = tc.draw(gs::text().alphabet("abcdef123 \n").min_size(1).max_size(24));
    let delta_a = tc.draw(gs::text().alphabet("ghijkl456 \n").min_size(1).max_size(24));
    let peer2_text = tc.draw(gs::text().alphabet("mnopqr789 \n").min_size(1).max_size(24));

    // Peer 1 creates prefix `[0..N)` and then incremental delta `[N..N+M)`.
    let peer1 = LoroDoc::new();
    peer1.set_peer_id(1).unwrap();
    peer1.get_text("text").insert(0, &prefix_a).unwrap();
    peer1.commit();
    let vv_after_prefix = peer1.oplog_vv();
    let prefix_bytes = peer1.export(ExportMode::Snapshot).unwrap();

    let cur_len = peer1.get_text("text").len_unicode();
    peer1.get_text("text").insert(cur_len, &delta_a).unwrap();
    peer1.commit();
    let delta_only_bytes = peer1.export(ExportMode::updates(&vv_after_prefix)).unwrap();

    // Peer 2 creates independent contiguous history `[0..K)`.
    let peer2 = LoroDoc::new();
    peer2.set_peer_id(2).unwrap();
    peer2.get_text("text").insert(0, &peer2_text).unwrap();
    peer2.commit();
    let peer2_bytes = peer2.export(ExportMode::Snapshot).unwrap();

    // 1. Contiguous import on a fresh peer: `vv` advances cleanly, `has_gap == false`,
    //    and `vv.includes_vv(&doc.oplog_vv())` holds (no echo re-uploads).
    let fresh = LoroDoc::new();
    fresh.set_peer_id(10).unwrap();
    let mut fresh_vv = loro::VersionVector::new();
    let st1 = fresh.import_batch(&[prefix_bytes.clone()]).unwrap();
    assert!(st1.pending.is_none());
    assert!(
        !crate::model::record_received_range(&mut fresh_vv, &st1.success),
        "contiguous initial prefix must not report a gap"
    );
    assert!(fresh_vv.includes_vv(&fresh.oplog_vv()));

    let st2 = fresh.import_batch(&[delta_only_bytes.clone()]).unwrap();
    assert!(st2.pending.is_none());
    assert!(
        !crate::model::record_received_range(&mut fresh_vv, &st2.success),
        "contiguous incremental delta must not report a gap"
    );
    assert!(fresh_vv.includes_vv(&fresh.oplog_vv()));

    // Overlapping full snapshot re-import is an idempotent no-op with `has_gap == false`.
    let full_snap = peer1.export(ExportMode::Snapshot).unwrap();
    let st_overlap = fresh.import_batch(&[full_snap]).unwrap();
    assert!(st_overlap.pending.is_none());
    assert!(
        !crate::model::record_received_range(&mut fresh_vv, &st_overlap.success),
        "overlapping snapshot must not report a gap"
    );
    assert!(fresh_vv.includes_vv(&fresh.oplog_vv()));

    // 2. Causal gap scenario: Device A already has `[0..N)` locally, its `known`/`sent`
    //    was cleared (e.g. after a bucket wipe), and a batch arrives containing BOTH
    //    Peer 1's gapped delta `[N..N+M)` AND Peer 2's contiguous history `[0..K)`.
    let dev_a = LoroDoc::new();
    dev_a.set_peer_id(20).unwrap();
    dev_a.import(&prefix_bytes).unwrap();
    let mut dev_a_vv = loro::VersionVector::new();

    let st_mixed = dev_a
        .import_batch(&[delta_only_bytes.clone(), peer2_bytes.clone()])
        .unwrap();
    assert!(
        st_mixed.pending.is_none(),
        "dev_a already has prefix [0..N), so delta [N..N+M) imports cleanly"
    );
    assert!(
        crate::model::record_received_range(&mut dev_a_vv, &st_mixed.success),
        "non-contiguous range [N..N+M) on cleared vv must signal a causal gap"
    );

    // Peer 2 (contiguous from 0) advanced, while Peer 1 (gapped at N > 0) stayed at 0.
    assert_eq!(dev_a_vv.get(&1).copied().unwrap_or(0), 0);
    assert_eq!(
        dev_a_vv.get(&2).copied().unwrap_or(0),
        peer2.oplog_vv().get(&2).copied().unwrap_or(0)
    );
    assert!(
        !dev_a_vv.includes_vv(&dev_a.oplog_vv()),
        "dev_a must still see unsent ops for peer 1 so it repairs the bucket"
    );

    // Exporting `updates(&dev_a_vv)` repairs the bucket for a brand-new Device C that only
    // received `[N..N+M)` + `peer2_bytes` plus Device A's repair export.
    let repair_bytes = dev_a.export(ExportMode::updates(&dev_a_vv)).unwrap();
    let dev_c = LoroDoc::new();
    dev_c.set_peer_id(30).unwrap();
    let st_c = dev_c
        .import_batch(&[delta_only_bytes, peer2_bytes, repair_bytes])
        .unwrap();
    assert!(
        st_c.pending.is_none(),
        "new joiner must have zero causally pending updates after repair; pending={:?}",
        st_c.pending
    );
    assert_eq!(
        dev_c.get_text("text").to_string(),
        dev_a.get_text("text").to_string()
    );
    assert_eq!(dev_c.oplog_vv(), dev_a.oplog_vv());
}

/// Property test for the `Doc::apply_remote` failure-safety contract:
/// `mirror_buffer_edits` drains the `text::Subscription` before `import_batch` runs, so a
/// subsequent `mirror_buffer_edits` returns `Ok(false)` (which is why `Doc::apply_remote`
/// must mark dirty and schedule a save before calling `import_batch`).
/// Even when `import_batch` fails on arbitrary corrupt bytes, the local edits mirrored into
/// `LoroDoc` must remain completely intact, exportable, and cleanly mergeable with valid
/// concurrent remote updates.
#[hegel::test(test_cases = 40)]
fn hegel_mirror_buffer_edits_followed_by_corrupt_remote_preserves_local_edits_for_merge(
    tc: TestCase,
) {
    let initial = tc.draw(
        gs::text()
            .alphabet("abcXYZ012 \n—😀é中")
            .min_size(0)
            .max_size(30),
    );
    let num_edits = tc.draw(gs::integers::<usize>().min_value(1).max_value(8));
    let remote_text = tc.draw(
        gs::text()
            .alphabet("defUVW345 \n😀中")
            .min_size(1)
            .max_size(30),
    );
    let corrupt_payload = tc.draw(gs::binary().min_size(1).max_size(64));

    let base_note = LoroDoc::new();
    base_note.set_peer_id(1).unwrap();
    if !initial.is_empty() {
        base_note.get_text("text").insert(0, &initial).unwrap();
        base_note.commit();
    }
    let base_snap = base_note.export(ExportMode::Snapshot).unwrap();

    // Local peer starts from `base_snap` with a synced `text::Buffer`.
    let local_note = LoroDoc::new();
    local_note.set_peer_id(2).unwrap();
    local_note.import(&base_snap).unwrap();
    let mut buffer = text::Buffer::new(
        text::ReplicaId::LOCAL,
        text::BufferId::new(1).unwrap(),
        initial.as_str(),
    );
    let edits = buffer.subscribe();

    // Remote peer starts from the same `base_snap` and makes concurrent edits.
    let remote_note = LoroDoc::new();
    remote_note.set_peer_id(3).unwrap();
    remote_note.import(&base_snap).unwrap();
    let remote_pos = tc.draw(
        gs::integers::<usize>()
            .min_value(0)
            .max_value(remote_note.get_text("text").len_unicode()),
    );
    remote_note
        .get_text("text")
        .insert(remote_pos, &remote_text)
        .unwrap();
    remote_note.commit();
    let remote_update = remote_note
        .export(ExportMode::updates(&base_note.oplog_vv()))
        .unwrap();

    // Apply random local edits to `buffer`.
    let mut made_change = false;
    for _ in 0..num_edits {
        let cur = buffer.text();
        let char_offsets: Vec<usize> = cur
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(cur.len()))
            .collect();
        let start_idx = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(char_offsets.len() - 1),
        );
        let end_idx = tc.draw(
            gs::integers::<usize>()
                .min_value(start_idx)
                .max_value(char_offsets.len() - 1),
        );
        let insert = tc.draw(
            gs::text()
                .alphabet("xyz789 \n😀中")
                .min_size(0)
                .max_size(12),
        );
        let start = char_offsets[start_idx];
        let end = char_offsets[end_idx];
        if start == end && insert.is_empty() {
            continue;
        }
        buffer.edit([(start..end, insert.as_str())]);
        made_change = true;
    }

    // First mirror consumes the subscription and applies all local edits into `local_note`.
    let applied = crate::model::mirror_buffer_edits(&buffer, &edits, &local_note).unwrap();
    assert_eq!(applied, made_change);
    assert_eq!(local_note.get_text("text").to_string(), buffer.text());

    // Second mirror sees an already-drained subscription (the exact condition that previously
    // caused deferred `Doc::edited` to exit early if `import_batch` returned `Err`).
    assert!(
        !crate::model::mirror_buffer_edits(&buffer, &edits, &local_note).unwrap(),
        "subscription must be drained immediately after mirror_buffer_edits"
    );

    let text_before_corrupt = local_note.get_text("text").to_string();
    let vv_before_corrupt = local_note.oplog_vv();

    // Feed corrupt remote bytes (guarded against accidentally valid Loro headers).
    let mut bad_bytes = corrupt_payload;
    if bad_bytes.starts_with(b"loro") {
        bad_bytes[0] = 0xFF;
    }
    assert!(
        local_note.import_batch(&[bad_bytes]).is_err(),
        "corrupt payload must fail import_batch"
    );

    // Local edits remain intact and exportable after failed remote import.
    assert_eq!(local_note.get_text("text").to_string(), text_before_corrupt);
    assert_eq!(local_note.oplog_vv(), vv_before_corrupt);
    let saved_snap = local_note.export(ExportMode::Snapshot).unwrap();
    let reloaded = LoroDoc::new();
    reloaded.import(&saved_snap).unwrap();
    assert_eq!(reloaded.get_text("text").to_string(), text_before_corrupt);

    // Subsequent valid concurrent remote update merges cleanly and updates `buffer` via `byte_edits`.
    let before = local_note.state_frontiers();
    local_note.import_batch(&[remote_update]).unwrap();
    let diff = local_note
        .diff(&before, &local_note.state_frontiers())
        .unwrap();
    let old = buffer.text();
    let text_id = local_note.get_text("text").id();
    let buf_edits: Vec<_> = diff
        .iter()
        .filter(|(id, _)| **id == text_id)
        .flat_map(|(_, d)| match d {
            loro::event::Diff::Text(deltas) => crate::model::byte_edits(&old, deltas),
            _ => Vec::new(),
        })
        .collect();
    if !buf_edits.is_empty() {
        buffer.edit(buf_edits);
    }
    assert_eq!(buffer.text(), local_note.get_text("text").to_string());

    // Symmetric convergence on `remote_note` once it imports `local_note`'s saved snapshot.
    remote_note.import(&saved_snap).unwrap();
    assert_eq!(
        remote_note.get_text("text").to_string(),
        local_note.get_text("text").to_string()
    );
    assert_eq!(remote_note.oplog_vv(), local_note.oplog_vv());
}

/// Property tests pure helpers in `crate::window_view`:
///   - `suggested_filename`: always safe, non-empty `.md` name without path separators, NULs,
///     control chars, or leading dots; idempotent on its own output.
///   - `sync_status_label`: never panics on multi-byte UTF-8 truncation, strips control chars,
///     collapses whitespace, and bounds error detail length.
///   - `csd_frame_layout` & `resize_edge`: exact tiling, shadow, corner-radius, and resize-edge
///     invariants across all 16 `gpui::Tiling` combinations and arbitrary pointer coordinates.
#[hegel::test(test_cases = 60)]
fn hegel_window_chrome_helpers_invariants(tc: TestCase) {
    use crate::model::SyncStatus;
    use crate::window_view::{csd_frame_layout, resize_edge, suggested_filename, sync_status_label};
    use gpui::{ResizeEdge, Tiling, point, px, size};

    // 1. `suggested_filename` invariants.
    let raw_title = tc.draw(
        gs::text()
            .alphabet("abcMDmd./\\:\0\n\r\t …_-#é😀")
            .min_size(0)
            .max_size(64),
    );
    let fname = suggested_filename(&raw_title);
    assert!(!fname.is_empty());
    assert!(
        fname.to_ascii_lowercase().ends_with(".md"),
        "suggested_filename must end with .md: got {fname:?} for {raw_title:?}"
    );
    assert!(
        !fname.starts_with('.'),
        "suggested_filename must not produce a hidden dotfile: got {fname:?} for {raw_title:?}"
    );
    assert!(
        !fname
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control()),
        "suggested_filename must strip separators and control chars: got {fname:?}"
    );
    // Calling `suggested_filename` again on its own output must be idempotent.
    assert_eq!(
        suggested_filename(&fname),
        fname,
        "suggested_filename must be idempotent"
    );

    // 2. `sync_status_label` invariants across all variants and multi-byte error strings.
    let count = tc.draw(gs::integers::<usize>().min_value(0).max_value(100));
    let err_msg = tc.draw(
        gs::text()
            .alphabet("abc \t\n\r\0\x07é中😀…/\\:")
            .min_size(0)
            .max_size(140),
    );
    for status in [
        SyncStatus::Connecting,
        SyncStatus::UpToDate,
        SyncStatus::Uploading(count),
        SyncStatus::Offline(count),
        SyncStatus::Failed(err_msg.clone()),
    ] {
        let label = sync_status_label(&status);
        assert!(!label.is_empty());
        assert!(
            !label.chars().any(|c| c.is_control()),
            "sync_status_label must never contain control chars: {label:?}"
        );
        assert!(
            !label.contains("  "),
            "sync_status_label must collapse consecutive whitespace: {label:?}"
        );
        if let SyncStatus::Failed(_) = status {
            let detail = label
                .strip_prefix("Can't sync: ")
                .expect("Failed label prefix");
            assert!(
                detail.chars().count() <= 61,
                "Failed label detail must be <= 60 chars + ellipsis, got {}",
                detail.chars().count()
            );
        }
    }

    // 3. `csd_frame_layout` & `resize_edge` invariants across tiling and geometry.
    let tiling = Tiling {
        top: tc.draw(gs::booleans()),
        left: tc.draw(gs::booleans()),
        bottom: tc.draw(gs::booleans()),
        right: tc.draw(gs::booleans()),
    };
    let (shadow_inset, radii) = csd_frame_layout(tiling);
    assert_eq!(shadow_inset == px(0.), tiling.is_tiled());
    assert_eq!(radii.top_left > px(0.), !tiling.top && !tiling.left);
    assert_eq!(radii.top_right > px(0.), !tiling.top && !tiling.right);
    assert_eq!(radii.bottom_left > px(0.), !tiling.bottom && !tiling.left);
    assert_eq!(radii.bottom_right > px(0.), !tiling.bottom && !tiling.right);

    let shadow_val = tc.draw(gs::integers::<i32>().min_value(1).max_value(24)) as f32;
    let width_val = tc.draw(gs::integers::<i32>().min_value(1).max_value(1200)) as f32;
    let height_val = tc.draw(gs::integers::<i32>().min_value(1).max_value(900)) as f32;
    let pos_x = tc.draw(gs::integers::<i32>().min_value(-20).max_value(1220)) as f32;
    let pos_y = tc.draw(gs::integers::<i32>().min_value(-20).max_value(920)) as f32;

    let shadow = px(shadow_val);
    let win_size = size(px(width_val), px(height_val));
    let pos = point(px(pos_x), px(pos_y));

    let edge = resize_edge(pos, shadow, win_size, tiling);
    // Out-of-bounds coordinates always return None.
    if pos_x < 0.0 || pos_y < 0.0 || pos_x >= width_val || pos_y >= height_val {
        assert_eq!(edge, None);
    }
    // Strictly inside the inner non-border region always returns None.
    let inset = shadow_val * 1.5;
    if pos_x >= inset
        && pos_y >= inset
        && pos_x < width_val - inset
        && pos_y < height_val - inset
    {
        assert_eq!(edge, None);
    }
    // Returned edge must NEVER touch a tiled side.
    if let Some(e) = edge {
        match e {
            ResizeEdge::Top => assert!(!tiling.top),
            ResizeEdge::Bottom => assert!(!tiling.bottom),
            ResizeEdge::Left => assert!(!tiling.left),
            ResizeEdge::Right => assert!(!tiling.right),
            ResizeEdge::TopLeft => assert!(!tiling.top && !tiling.left),
            ResizeEdge::TopRight => assert!(!tiling.top && !tiling.right),
            ResizeEdge::BottomLeft => assert!(!tiling.bottom && !tiling.left),
            ResizeEdge::BottomRight => assert!(!tiling.bottom && !tiling.right),
        }
    }
    // Fully tiled window never offers any resize edge.
    assert_eq!(resize_edge(pos, shadow, win_size, Tiling::tiled()), None);
}

/// Property test: `Head::decode` must reject `epoch == 0` (both explicit `"epoch":0` and missing
/// `"epoch"` JSON) while accepting any non-zero `u64` epoch.
#[hegel::test(test_cases = 50)]
fn hegel_head_decode_rejects_zero_epoch_and_accepts_nonzero(tc: TestCase) {
    let epoch = tc.draw(gs::integers::<u64>().min_value(1));
    let device = tc.draw(gs::integers::<u64>().min_value(1));
    let seq = tc.draw(gs::integers::<u64>().min_value(1));

    // Omitted `"epoch"` defaults to 0 and must be rejected.
    let missing_epoch = format!(r#"{{"logs":{{"{device}":{seq}}},"snapshot":null}}"#);
    assert!(
        crate::bucket::Head::decode(missing_epoch.as_bytes()).is_err(),
        "Head::decode must reject missing epoch field"
    );

    // Explicit `"epoch": 0` must be rejected.
    let zero_epoch = format!(r#"{{"epoch":0,"logs":{{"{device}":{seq}}},"snapshot":null}}"#);
    assert!(
        crate::bucket::Head::decode(zero_epoch.as_bytes()).is_err(),
        "Head::decode must reject epoch == 0"
    );

    // Non-zero epoch must decode cleanly and round-trip.
    let valid = crate::bucket::Head {
        epoch,
        logs: std::collections::BTreeMap::from([(device, seq)]),
        snapshot: None,
    };
    let encoded = serde_json::to_vec(&valid).unwrap();
    let decoded = crate::bucket::Head::decode(&encoded).unwrap();
    assert_eq!(decoded.epoch, epoch);
    assert_eq!(decoded.logs.get(&device).copied(), Some(seq));
}

/// Property test: `build_snapshot_batch` (run off the UI thread during compaction) must keep
/// `open_entries` intact without duplicating open IDs from disk, include all closed live and
/// archived notes with history, skip blank closed notes, and propagate errors on corrupt notes.
#[hegel::test(test_cases = 30)]
fn hegel_build_snapshot_batch_merges_open_closed_archived_and_rejects_corrupt(tc: TestCase) {
    let open_mem_text = tc.draw(gs::text().alphabet("abcdef🚀\n").min_size(1).max_size(32));
    let open_disk_text = tc.draw(gs::text().alphabet("ghijkl\n").min_size(1).max_size(32));
    let closed_live_text = tc.draw(gs::text().alphabet("mnopqr🎉\n").min_size(1).max_size(32));
    let closed_arch_text = tc.draw(gs::text().alphabet("stuvwx\n").min_size(1).max_size(32));

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-snap-batch-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let store = crate::store::Store::open_for_test(dir.clone(), [0x55; 32]).unwrap();

    let make_snap = |peer: u64, text: &str| {
        let doc = LoroDoc::new();
        doc.set_peer_id(peer).unwrap();
        if !text.is_empty() {
            doc.get_text("text").insert(0, text).unwrap();
            doc.commit();
        }
        doc.export(ExportMode::Snapshot).unwrap()
    };

    // Note 1 (open): stale copy on disk, fresher copy passed in `open_entries`.
    store.write_doc(1, &make_snap(10, &open_disk_text)).unwrap();
    let open_snap = make_snap(11, &open_mem_text);
    // Note 2 (closed, live, non-empty).
    store
        .write_doc(2, &make_snap(20, &closed_live_text))
        .unwrap();
    // Note 3 (closed, archived, non-empty).
    store
        .write_doc(3, &make_snap(30, &closed_arch_text))
        .unwrap();
    store.archive_doc(3).unwrap();
    // Note 4 (closed, blank LoroDoc with empty oplog_vv -> must be skipped).
    store.write_doc(4, &make_snap(40, "")).unwrap();

    let ws = Workspace::load(None).unwrap();
    let ws_snap = ws.snapshot().unwrap();
    let open_ids = std::collections::HashSet::from([1u64]);
    let open_entries = vec![
        (crate::bucket::DocKey::Workspace, ws_snap.clone()),
        (crate::bucket::DocKey::Note(1), open_snap),
    ];

    let batch = crate::model::build_snapshot_batch(&store, &open_ids, open_entries).unwrap();
    let mut seen_keys = std::collections::HashMap::new();
    for (key, bytes) in batch.0 {
        assert!(
            seen_keys.insert(key, bytes).is_none(),
            "duplicate DocKey {key:?} in snapshot batch"
        );
    }

    assert_eq!(seen_keys.len(), 4, "expected Workspace + Notes 1, 2, 3");
    assert!(seen_keys.contains_key(&crate::bucket::DocKey::Workspace));
    assert!(!seen_keys.contains_key(&crate::bucket::DocKey::Note(4)));

    for (id, expected) in [
        (1u64, &open_mem_text),
        (2u64, &closed_live_text),
        (3u64, &closed_arch_text),
    ] {
        let doc = LoroDoc::new();
        doc.import(&seen_keys[&crate::bucket::DocKey::Note(id)])
            .unwrap();
        assert_eq!(doc.get_text("text").to_string(), *expected);
    }

    // Corrupt closed note on disk must make `build_snapshot_batch` fail instead of silently
    // omitting it from the compaction snapshot.
    store.write_doc(5, b"corrupt-loro-payload").unwrap();
    let err = crate::model::build_snapshot_batch(
        &store,
        &open_ids,
        vec![(crate::bucket::DocKey::Workspace, ws_snap)],
    );
    assert!(
        err.is_err(),
        "corrupt closed note must fail build_snapshot_batch"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[hegel::test(test_cases = 20)]
fn hegel_store_concurrent_write_doc_archive_unarchive_and_snapshot_batch(tc: TestCase) {
    // Stress-test lock-free `Store::write_doc` (temp file + fsync outside `doc_moves`,
    // rename inside `doc_moves.write()`) concurrently with `archive_doc`, `unarchive_doc`,
    // `read_doc`, and `build_snapshot_batch` across multiple threads.
    let seed = tc.draw(gs::integers::<u64>());
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let num_threads = 4usize;
    let ops_per_thread = tc.draw(gs::integers::<usize>().min_value(8).max_value(20));

    // Pre-generate deterministic operation schedules per thread (Hegel TestCase isn't Sync).
    let mut schedules: Vec<Vec<(u8, u64, String)>> = Vec::with_capacity(num_threads);
    for t in 0..num_threads {
        let mut ops = Vec::with_capacity(ops_per_thread);
        for i in 0..ops_per_thread {
            let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(4));
            let note_id = tc.draw(gs::integers::<u64>().min_value(1).max_value(4));
            let payload = format!("t{t}-op{i}-n{note_id}");
            ops.push((kind, note_id, payload));
        }
        schedules.push(ops);
    }

    let dir = std::env::temp_dir().join(format!(
        "quick-edit-hegel-conc-store-{}-{seed:016x}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = crate::store::Store::open_for_test(dir.clone(), key).expect("open store");

    // Seed each note with a valid initial Loro snapshot.
    for id in 1u64..=4 {
        let doc = LoroDoc::new();
        doc.set_peer_id(1000 + id).unwrap();
        doc.get_text("text").insert(0, &format!("init-{id}")).unwrap();
        doc.commit();
        store
            .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
            .expect("seed write_doc");
    }

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(num_threads));
    std::thread::scope(|s| {
        for (t_idx, ops) in schedules.into_iter().enumerate() {
            let store = store.clone();
            let barrier = barrier.clone();
            s.spawn(move || {
                barrier.wait();
                for (op_idx, (kind, note_id, payload)) in ops.into_iter().enumerate() {
                    match kind {
                        0 => {
                            let doc = LoroDoc::new();
                            doc.set_peer_id(
                                ((t_idx as u64 + 1) * 10_000) + (op_idx as u64 * 10) + note_id,
                            )
                            .unwrap();
                            doc.get_text("text").insert(0, &payload).unwrap();
                            doc.commit();
                            let bytes = doc.export(ExportMode::Snapshot).unwrap();
                            store.write_doc(note_id, &bytes).expect("concurrent write_doc");
                        }
                        1 => {
                            store.archive_doc(note_id).expect("concurrent archive_doc");
                        }
                        2 => {
                            store
                                .unarchive_doc(note_id)
                                .expect("concurrent unarchive_doc");
                        }
                        3 => {
                            let bytes = store
                                .read_doc(note_id)
                                .expect("concurrent read_doc")
                                .expect("seeded note must remain readable across moves");
                            let doc = LoroDoc::new();
                            doc.import(&bytes).expect("valid Loro snapshot on concurrent read");
                            assert!(!doc.get_text("text").to_string().is_empty());
                        }
                        _ => {
                            let batch = crate::model::build_snapshot_batch(
                                &store,
                                &std::collections::HashSet::new(),
                                Vec::new(),
                            )
                            .expect("concurrent build_snapshot_batch");
                            let mut seen = std::collections::HashSet::new();
                            for (dk, bytes) in batch.0 {
                                assert!(
                                    seen.insert(dk),
                                    "duplicate key {dk:?} in concurrent snapshot batch"
                                );
                                let doc = LoroDoc::new();
                                doc.import(&bytes)
                                    .expect("valid Loro snapshot in concurrent batch");
                            }
                            for id in 1u64..=4 {
                                assert!(
                                    seen.contains(&DocKey::Note(id)),
                                    "seeded note {id} missing from concurrent snapshot batch"
                                );
                            }
                        }
                    }
                }
            });
        }
    });

    // Post-conditions:
    // 1. Zero leaked temp files in root, docs/, or archive/.
    for subdir in [dir.clone(), dir.join("docs"), dir.join("archive")] {
        for entry in std::fs::read_dir(&subdir).expect("read_dir") {
            let name = entry.expect("entry").file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.contains(".tmp"),
                "leaked temp file {name} in {}",
                subdir.display()
            );
        }
    }

    // 2. Every seeded note exists in *exactly one* of docs/ or archive/ and decodes cleanly.
    for id in 1u64..=4 {
        let in_docs = dir.join("docs").join(format!("{id}.qe")).exists();
        let in_arch = dir.join("archive").join(format!("{id}.qe")).exists();
        assert!(
            in_docs ^ in_arch,
            "note {id} must live in exactly one directory (docs={in_docs}, archive={in_arch})"
        );
        let bytes = store.read_doc(id).unwrap().unwrap();
        let doc = LoroDoc::new();
        doc.import(&bytes).expect("final read_doc decodes cleanly");
        assert!(!doc.get_text("text").to_string().is_empty());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[hegel::test(test_cases = 40)]
fn hegel_sync_code_endpoint_parsing_edge_cases(tc: TestCase) {
    let host = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789")
            .min_size(1)
            .max_size(12),
    );
    let port = tc.draw(gs::integers::<u16>().min_value(1).max_value(65535));
    let bucket = tc.draw(
        gs::text()
            .alphabet("abcdefghijklmnopqrstuvwxyz0123456789-")
            .min_size(1)
            .max_size(16),
    );
    let key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));

    let valid_endpoints = [
        format!("http://[::1]:{port}"),
        format!("https://[2001:db8::1]:{port}/s3/path"),
        format!("HTTP://{host}.example.com:{port}"),
        format!("HTTPS://{host}.example.com"),
        format!("https://{host}.example.com/path/@ok-in-path"),
        format!("https://{host}.example.com///"),
    ];
    for ep in &valid_endpoints {
        let code = SyncCode::for_test(ep.clone(), bucket.clone(), "qe/".into(), key);
        let parsed = SyncCode::parse(&code.encode());
        assert!(
            parsed.is_ok(),
            "expected valid endpoint {ep:?} to succeed, got {:?}",
            parsed.err()
        );
    }

    let invalid_cases = [
        (format!("https://user@{host}.example.com"), bucket.as_str()),
        (
            format!("http://user:pass@{host}.example.com:{port}"),
            bucket.as_str(),
        ),
        (format!("https://user@[::1]:{port}"), bucket.as_str()),
        (format!("https://{host}.example.com?foo=bar"), bucket.as_str()),
        (format!("https://{host}.example.com#frag"), bucket.as_str()),
        (format!("ftp://{host}.example.com"), bucket.as_str()),
        (format!("file:///{host}"), bucket.as_str()),
        (format!("http:///{host}.example.com"), bucket.as_str()),
        (format!("http://:{port}"), bucket.as_str()),
        (format!("http://{host}.example.com:70000"), bucket.as_str()),
        (format!("https://{host}.example.com"), ""),
        (format!("https://{host}.example.com"), "bad/bucket"),
    ];
    for (ep, b) in invalid_cases {
        let code = SyncCode::for_test(ep.clone(), b.to_string(), "qe/".into(), key);
        assert!(
            SyncCode::parse(&code.encode()).is_err(),
            "expected invalid endpoint={ep:?}, bucket={b:?} to be rejected"
        );
    }
}

#[hegel::test(test_cases = 40)]
fn hegel_workspace_update_arbitrary_permutations_and_idempotency(tc: TestCase) {
    let mut ws = Workspace::load(None).expect("fresh workspace");
    ws.doc().set_peer_id(77).unwrap();

    let mut next_win_id = 1u64;
    let mut next_tab_id = 100u64;

    let initial_windows = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
    let mut state = State::default();
    for _ in 0..initial_windows {
        let win_id = next_win_id;
        next_win_id += 1;
        let tab_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(5));
        let mut tabs = Vec::with_capacity(tab_count);
        for _ in 0..tab_count {
            let id = next_tab_id;
            next_tab_id += 1;
            tabs.push(TabState {
                id,
                title: format!("tab-{id}"),
                ..Default::default()
            });
        }
        let active_tab = tabs[0].id;
        state.windows.push(WindowState {
            id: win_id,
            tabs,
            active_tab,
            open: tc.draw(gs::booleans()),
            bounds: None,
            last_activated: win_id,
        });
    }

    let check_projection_and_idempotency = |ws: &mut Workspace, state: &State| {
        ws.update(state).expect("workspace update");
        let projected = ws.project(State::default());

        let expected_windows: std::collections::BTreeMap<u64, Vec<u64>> = state
            .windows
            .iter()
            .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
            .collect();
        let actual_windows: std::collections::BTreeMap<u64, Vec<u64>> = projected
            .windows
            .iter()
            .map(|w| (w.id, w.tabs.iter().map(|t| t.id).collect()))
            .collect();
        assert_eq!(
            actual_windows, expected_windows,
            "projected windows/tabs order must match State exactly"
        );

        let expected_archived: std::collections::BTreeMap<u64, u64> = state
            .archived
            .iter()
            .map(|a| (a.id, a.archived_at))
            .collect();
        let actual_archived: std::collections::BTreeMap<u64, u64> = projected
            .archived
            .iter()
            .map(|a| (a.id, a.archived_at))
            .collect();
        assert_eq!(actual_archived, expected_archived);

        // Second identical `update` must be a strict no-op (zero new Loro ops).
        let vv_before = ws.doc().oplog_vv();
        ws.update(state).expect("idempotent workspace update");
        let vv_after = ws.doc().oplog_vv();
        assert_eq!(
            vv_before, vv_after,
            "idempotent Workspace::update must emit zero new Loro ops"
        );
    };

    check_projection_and_idempotency(&mut ws, &state);

    let rounds = tc.draw(gs::integers::<usize>().min_value(1).max_value(6));
    for round in 0..rounds {
        // Randomly permute windows order (Fisher-Yates).
        for i in (1..state.windows.len()).rev() {
            let j = tc.draw(gs::integers::<usize>().min_value(0).max_value(i));
            state.windows.swap(i, j);
        }
        // Randomly permute tabs within each window and toggle open.
        for w in &mut state.windows {
            for i in (1..w.tabs.len()).rev() {
                let j = tc.draw(gs::integers::<usize>().min_value(0).max_value(i));
                w.tabs.swap(i, j);
            }
            if tc.draw(gs::booleans()) {
                w.open = !w.open;
            }
        }
        // Move a tab across windows if >= 2 windows.
        if state.windows.len() >= 2 {
            let src = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(state.windows.len() - 1),
            );
            let dst = (src + 1) % state.windows.len();
            if state.windows[src].tabs.len() > 1 {
                let idx = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(state.windows[src].tabs.len() - 1),
                );
                let tab = state.windows[src].tabs.remove(idx);
                let dst_pos = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(state.windows[dst].tabs.len()),
                );
                state.windows[dst].tabs.insert(dst_pos, tab);
            }
        }
        // Occasionally add a new tab, archive an existing tab, or add a window.
        let extra = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
        match extra {
            0 => {
                let id = next_tab_id;
                next_tab_id += 1;
                let w = &mut state.windows[0];
                let pos = tc.draw(gs::integers::<usize>().min_value(0).max_value(w.tabs.len()));
                w.tabs.insert(
                    pos,
                    TabState {
                        id,
                        title: format!("tab-{id}"),
                        ..Default::default()
                    },
                );
            }
            1 => {
                if let Some(w) = state.windows.iter_mut().find(|w| w.tabs.len() > 1) {
                    let idx = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(w.tabs.len() - 1),
                    );
                    let removed = w.tabs.remove(idx);
                    state.archived.push(ArchivedTab {
                        id: removed.id,
                        archived_at: 1000 + round as u64,
                    });
                }
            }
            2 if state.windows.len() < 5 => {
                let win_id = next_win_id;
                next_win_id += 1;
                let tab_id = next_tab_id;
                next_tab_id += 1;
                state.windows.push(WindowState {
                    id: win_id,
                    tabs: vec![TabState {
                        id: tab_id,
                        title: format!("tab-{tab_id}"),
                        ..Default::default()
                    }],
                    active_tab: tab_id,
                    open: true,
                    bounds: None,
                    last_activated: win_id,
                });
            }
            _ => {
                if !state.archived.is_empty() {
                    let idx = tc.draw(
                        gs::integers::<usize>()
                            .min_value(0)
                            .max_value(state.archived.len() - 1),
                    );
                    let restored = state.archived.remove(idx);
                    state.windows[0].tabs.push(TabState {
                        id: restored.id,
                        title: format!("restored-{}", restored.id),
                        ..Default::default()
                    });
                }
            }
        }
        for w in &mut state.windows {
            if !w.tabs.iter().any(|t| t.id == w.active_tab) {
                w.active_tab = w.tabs[0].id;
            }
        }

        check_projection_and_idempotency(&mut ws, &state);
    }
}

#[hegel::test(test_cases = 60)]
fn hegel_suggested_filename_and_sync_status_label_invariants(tc: TestCase) {
    let raw = tc.draw(
        gs::text()
            .alphabet("abcXYZ0123 ./\\:\0\n\r\t\x1b\x07…mdMDé🦀")
            .min_size(0)
            .max_size(120),
    );
    let name = crate::window_view::suggested_filename(&raw);
    assert!(
        name.to_ascii_lowercase().ends_with(".md"),
        "suggested_filename must end with .md: {name:?} from {raw:?}"
    );
    assert!(
        name.len() > 3,
        "suggested_filename must have a non-empty stem: {name:?} from {raw:?}"
    );
    assert!(
        !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control()),
        "suggested_filename leaked unsafe or control char: {name:?} from {raw:?}"
    );
    assert!(
        !name.starts_with('.') && !name.starts_with(char::is_whitespace),
        "suggested_filename must not start with dot or whitespace: {name:?}"
    );
    assert_eq!(
        crate::window_view::suggested_filename(&name),
        name,
        "suggested_filename must be idempotent: {name:?}"
    );

    let pending = tc.draw(gs::integers::<usize>().min_value(0).max_value(10));
    for status in [
        crate::model::SyncStatus::Connecting,
        crate::model::SyncStatus::UpToDate,
        crate::model::SyncStatus::Uploading(pending.max(1)),
        crate::model::SyncStatus::Offline(pending),
        crate::model::SyncStatus::Failed(raw.clone()),
    ] {
        let label = crate::window_view::sync_status_label(&status);
        assert!(
            !label.chars().any(char::is_control),
            "sync_status_label leaked control char: {label:?}"
        );
        if matches!(status, crate::model::SyncStatus::Failed(_)) {
            let suffix = label
                .strip_prefix("Can't sync: ")
                .expect("Failed label prefix");
            assert!(
                suffix.chars().count() <= 61,
                "Failed label suffix exceeded 60 chars + ellipsis: {suffix:?}"
            );
            assert!(
                !suffix.contains("  "),
                "Failed label must collapse whitespace: {suffix:?}"
            );
        }
    }
}

#[hegel::test(test_cases = 50)]
fn hegel_state_normalize_idempotency_and_invariants(tc: TestCase) {
    use crate::state::{BoundsMode, SavedBounds};

    let mut state = State {
        activation_counter: tc.draw(gs::integers::<u64>().min_value(0).max_value(50)),
        windows: Vec::new(),
        archived: Vec::new(),
        last_save_dir: None,
    };

    let num_windows = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
    for _ in 0..num_windows {
        let win_id = tc.draw(gs::integers::<u64>().min_value(0).max_value(4));
        let num_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
        let mut tabs = Vec::with_capacity(num_tabs);
        for _ in 0..num_tabs {
            let tab_id = tc.draw(gs::integers::<u64>().min_value(0).max_value(6));
            let offset_kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
            let scroll_offset = match offset_kind {
                0 => (0.0, 0.0),
                1 => (f64::NAN, f64::INFINITY),
                2 => (f64::NEG_INFINITY, 12.5),
                _ => (4.0, -3.0),
            };
            tabs.push(TabState {
                id: tab_id,
                title: format!("t-{tab_id}"),
                selection: (0, 0),
                scroll_row: 0,
                scroll_offset,
            });
        }
        let bounds_kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
        let bounds = match bounds_kind {
            0 => None,
            1 => Some(SavedBounds {
                mode: BoundsMode::Windowed,
                x: 100.,
                y: 100.,
                width: 600.,
                height: 400.,
            }),
            2 => Some(SavedBounds {
                mode: BoundsMode::Maximized,
                x: f32::NAN,
                y: 0.,
                width: 600.,
                height: 400.,
            }),
            _ => Some(SavedBounds {
                mode: BoundsMode::Fullscreen,
                x: 10.,
                y: 10.,
                width: 50.,
                height: 30.,
            }),
        };
        state.windows.push(WindowState {
            id: win_id,
            tabs,
            active_tab: tc.draw(gs::integers::<u64>().min_value(0).max_value(8)),
            open: tc.draw(gs::booleans()),
            bounds,
            last_activated: tc.draw(gs::integers::<u64>().min_value(0).max_value(100)),
        });
    }

    let num_archived = tc.draw(gs::integers::<usize>().min_value(0).max_value(6));
    for _ in 0..num_archived {
        state.archived.push(ArchivedTab {
            id: tc.draw(gs::integers::<u64>().min_value(0).max_value(8)),
            archived_at: tc.draw(gs::integers::<u64>().min_value(0).max_value(1000)),
        });
    }

    state.normalize();

    let mut seen_windows = std::collections::HashSet::new();
    let mut seen_tabs = std::collections::HashSet::new();
    for w in &state.windows {
        assert_ne!(w.id, 0, "normalized window id must be non-zero");
        assert!(seen_windows.insert(w.id), "duplicate window id {}", w.id);
        assert!(!w.tabs.is_empty(), "normalized window must have >= 1 tab");
        assert!(
            w.tabs.iter().any(|t| t.id == w.active_tab),
            "active_tab {} missing from window {}",
            w.active_tab,
            w.id
        );
        assert!(
            state.activation_counter >= w.last_activated,
            "activation_counter must be >= last_activated"
        );
        if let Some(bounds) = w.bounds {
            assert!(bounds.is_valid(), "invalid bounds survived normalize()");
        }
        for t in &w.tabs {
            assert_ne!(t.id, 0, "normalized tab id must be non-zero");
            assert!(seen_tabs.insert(t.id), "duplicate live tab id {}", t.id);
            assert!(t.scroll_offset.0.is_finite() && t.scroll_offset.1.is_finite());
        }
    }
    let mut seen_archived = std::collections::HashSet::new();
    for a in &state.archived {
        assert_ne!(a.id, 0, "normalized archived id must be non-zero");
        assert!(
            !seen_tabs.contains(&a.id),
            "tab {} is both live and archived",
            a.id
        );
        assert!(
            seen_archived.insert(a.id),
            "duplicate archived tab id {}",
            a.id
        );
    }

    // Strict idempotency: a second normalize() must leave the serialized State byte-identical.
    let before = serde_json::to_vec(&state).expect("serialize normalized state");
    state.normalize();
    let after = serde_json::to_vec(&state).expect("re-serialize normalized state");
    assert_eq!(before, after, "State::normalize must be strictly idempotent");
}

#[hegel::test(test_cases = 25)]
fn hegel_store_crash_recovery_workspace_state_sync_and_docs(tc: TestCase) {
    use crate::model::{load_workspace_and_state, note_from_text, stored_doc_status};
    use crate::store::Store;

    let tmp = std::env::temp_dir().join(format!(
        "quick-edit-store-recovery-{}-{}",
        std::process::id(),
        getrandom::u64().unwrap()
    ));
    let key = [0x6b; 32];
    let store = Store::open_for_test(tmp.clone(), key).expect("open store");

    let n_tabs = tc.draw(gs::integers::<usize>().min_value(1).max_value(5));
    let n_archived = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));
    let mut tabs = Vec::with_capacity(n_tabs);
    for i in 0..n_tabs {
        let id = (i + 1) as u64;
        tabs.push(TabState {
            id,
            title: format!("Note {id}"),
            ..Default::default()
        });
    }
    let mut archived = Vec::with_capacity(n_archived);
    for i in 0..n_archived {
        let id = (100 + i + 1) as u64;
        archived.push(ArchivedTab {
            id,
            archived_at: 1000 + i as u64,
        });
    }
    let state = State {
        windows: vec![WindowState {
            id: 10,
            active_tab: tabs[0].id,
            tabs: tabs.clone(),
            open: true,
            bounds: None,
            last_activated: 1,
        }],
        archived: archived.clone(),
        activation_counter: 1,
        last_save_dir: None,
    };

    let mut ws = Workspace::load(None).unwrap();
    ws.update(&state).unwrap();
    store
        .save_state(&serde_json::to_vec(&state).unwrap(), &ws.snapshot().unwrap())
        .unwrap();
    store.write_sync_state(b"initial-sync-state").unwrap();

    // Populate live and archived notes with a mix of Loro snapshots, legacy plain text with CRLF,
    // and cleared-history docs.
    let mut expected_texts = std::collections::BTreeMap::new();
    for &id in tabs
        .iter()
        .map(|t| &t.id)
        .chain(archived.iter().map(|a| &a.id))
    {
        let kind = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
        let body = tc.draw(
            gs::text()
                .alphabet("abcXYZ0123 \r\né🦀")
                .min_size(1)
                .max_size(16),
        );
        match kind {
            0 => {
                // Legacy plain text (should be migrated by convert_docs when workspace rebuilds).
                store.write_doc(id, body.as_bytes()).unwrap();
                let mut normalized = body.clone();
                text::LineEnding::normalize(&mut normalized);
                expected_texts.insert(id, (normalized, true));
            }
            1 => {
                // Already a Loro doc.
                let doc = LoroDoc::new();
                doc.get_text("text").insert(0, &body).unwrap();
                doc.commit();
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                expected_texts.insert(id, (body, false));
            }
            _ => {
                // Cleared-history Loro doc (empty text, non-empty oplog_vv).
                let doc = LoroDoc::new();
                doc.get_text("text").insert(0, &body).unwrap();
                doc.commit();
                let len = doc.get_text("text").len_unicode();
                doc.get_text("text").delete(0, len).unwrap();
                doc.commit();
                store
                    .write_doc(id, &doc.export(ExportMode::Snapshot).unwrap())
                    .unwrap();
                expected_texts.insert(id, (String::new(), false));
            }
        }
        if id >= 100 {
            store.archive_doc(id).unwrap();
        }
    }

    let fault = tc.draw(gs::integers::<u8>().min_value(0).max_value(3));
    let corrupt_bytes = tc.draw(gs::binary().min_size(0).max_size(64));
    match fault {
        0 => {
            // Corrupt `workspace.qe`: must quarantine it, rebuild from `state.qe`, delete `sync.qe`,
            // convert legacy plain-text docs, and persist repaired workspace so a 2nd boot does NOT rebuild.
            std::fs::write(tmp.join("workspace.qe"), &corrupt_bytes).unwrap();
            let (_ws1, loaded1, rebuilt1) = load_workspace_and_state(&store).unwrap();
            assert!(rebuilt1, "corrupt workspace.qe must trigger rebuild");
            assert!(
                store.read_sync_state().is_none(),
                "rebuilt workspace must clear sync.qe"
            );
            assert_eq!(loaded1.windows.len(), 1);
            assert_eq!(
                loaded1.windows[0]
                    .tabs
                    .iter()
                    .map(|t| t.id)
                    .collect::<Vec<_>>(),
                tabs.iter().map(|t| t.id).collect::<Vec<_>>()
            );
            assert_eq!(
                loaded1.archived.iter().map(|a| a.id).collect::<Vec<_>>(),
                archived.iter().map(|a| a.id).collect::<Vec<_>>()
            );

            // All legacy plain-text notes must have been converted to valid Loro snapshots.
            for (&id, (expected_text, _)) in &expected_texts {
                let bytes = store.read_doc(id).unwrap().expect("doc present");
                let doc = LoroDoc::new();
                doc.import(&bytes).expect("valid loro after convert_docs");
                assert_eq!(doc.get_text("text").to_string(), *expected_text);
                let (is_empty, has_history) = stored_doc_status(&store, id);
                assert_eq!(is_empty, expected_text.is_empty());
                assert!(has_history);
            }

            // Write a fresh sync.qe and reboot again: must NOT rebuild or wipe sync.qe!
            store.write_sync_state(b"post-repair-sync-state").unwrap();
            let (_ws2, loaded2, rebuilt2) = load_workspace_and_state(&store).unwrap();
            assert!(!rebuilt2, "second boot after repair must not rebuild again");
            assert_eq!(
                store.read_sync_state().as_deref(),
                Some(b"post-repair-sync-state".as_slice())
            );
            assert_eq!(loaded2.windows[0].tabs.len(), tabs.len());
        }
        1 => {
            // Corrupt `state.qe` with intact `workspace.qe`: must quarantine `state.qe`,
            // recover full window/tab/archived structure from `workspace.qe`, and keep `sync.qe`.
            std::fs::write(tmp.join("state.qe"), &corrupt_bytes).unwrap();
            let (_ws1, loaded1, rebuilt1) = load_workspace_and_state(&store).unwrap();
            assert!(
                !rebuilt1,
                "intact workspace.qe must recover structure without rebuilding"
            );
            assert_eq!(
                store.read_sync_state().as_deref(),
                Some(b"initial-sync-state".as_slice()),
                "corrupt state.qe alone must not wipe sync.qe"
            );
            assert_eq!(loaded1.windows.len(), 1);
            assert_eq!(
                loaded1.windows[0]
                    .tabs
                    .iter()
                    .map(|t| t.id)
                    .collect::<Vec<_>>(),
                tabs.iter().map(|t| t.id).collect::<Vec<_>>()
            );
            assert_eq!(
                loaded1.archived.iter().map(|a| a.id).collect::<Vec<_>>(),
                archived.iter().map(|a| a.id).collect::<Vec<_>>()
            );
        }
        2 => {
            // Corrupt `sync.qe`: must return None from `read_sync_state` without disturbing
            // `state.qe` or `workspace.qe`.
            std::fs::write(tmp.join("sync.qe"), &corrupt_bytes).unwrap();
            assert!(store.read_sync_state().is_none());
            let (_ws1, loaded1, rebuilt1) = load_workspace_and_state(&store).unwrap();
            assert!(!rebuilt1);
            assert_eq!(loaded1.windows[0].tabs.len(), tabs.len());
            assert_eq!(loaded1.archived.len(), archived.len());
        }
        _ => {
            // Explicit `convert_docs(note_from_text)` with an extra corrupt doc file present:
            // corrupt file must be skipped without preventing all valid legacy docs from migrating,
            // and a second `convert_docs` pass must be a strict no-op.
            std::fs::write(tmp.join("docs").join("999.qe"), &corrupt_bytes).unwrap();
            store.convert_docs(note_from_text).unwrap();
            assert_eq!(stored_doc_status(&store, 999), (false, true));
            for (&id, (expected_text, _)) in &expected_texts {
                let bytes = store.read_doc(id).unwrap().expect("doc present");
                let doc = LoroDoc::new();
                doc.import(&bytes).expect("valid loro after convert_docs");
                assert_eq!(doc.get_text("text").to_string(), *expected_text);
            }
            // Idempotency: second convert_docs leaves every valid doc readable and unchanged.
            store.convert_docs(note_from_text).unwrap();
            for (&id, (expected_text, _)) in &expected_texts {
                let bytes = store.read_doc(id).unwrap().expect("doc present");
                let doc = LoroDoc::new();
                doc.import(&bytes).expect("valid loro after 2nd convert_docs");
                assert_eq!(doc.get_text("text").to_string(), *expected_text);
            }
        }
    }

    // No `.tmp*` files left anywhere in store root, docs/, or archive/.
    for subdir in [tmp.clone(), tmp.join("docs"), tmp.join("archive")] {
        for entry in std::fs::read_dir(&subdir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp"), "leftover temp file in {subdir:?}: {name}");
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}


