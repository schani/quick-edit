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
    assert!(!title.starts_with('#'));

    // Plain-text migration produces a valid Loro snapshot with identical text,
    // and migrating a Loro snapshot is a no-op (`Ok(None)`).
    let migrated = note_from_text(text.as_bytes()).expect("migrate plain text");
    if let Some(snapshot) = migrated {
        let doc = LoroDoc::new();
        doc.import(&snapshot).expect("import migrated snapshot");
        assert_eq!(doc.get_text("text").to_string(), text);
        assert!(
            note_from_text(&snapshot).expect("idempotent check").is_none(),
            "already-Loro snapshot should not be re-migrated"
        );
    }
}

#[hegel::test]
fn state_normalize_establishes_invariants(tc: TestCase) {
    let num_windows = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
    let mut windows = Vec::with_capacity(num_windows);
    for w in 0..num_windows {
        let num_tabs = tc.draw(gs::integers::<usize>().min_value(0).max_value(5));
        let tabs: Vec<TabState> = (0..num_tabs)
            .map(|t| TabState {
                id: (w as u64 + 1) * 100 + t as u64 + 1,
                ..Default::default()
            })
            .collect();
        let active_tab = tc.draw(gs::integers::<u64>().min_value(0).max_value(600));
        windows.push(WindowState {
            id: w as u64 + 1,
            tabs,
            active_tab,
            open: tc.draw(gs::booleans()),
            bounds: None,
            last_activated: 0,
        });
    }
    let mut state = State {
        windows,
        ..Default::default()
    };
    state.normalize();
    for w in &state.windows {
        assert!(!w.tabs.is_empty(), "every window must have at least one tab");
        assert!(
            w.tabs.iter().any(|t| t.id == w.active_tab),
            "active_tab must belong to window"
        );
    }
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
