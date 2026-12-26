//! Platform-agnostic core of QuickEdit: encrypted storage primitives, Loro note &
//! workspace CRDTs, and S3 sync state machine. Shared between the native GPUI app
//! and the WASM iPad PWA.

pub mod bucket;
pub mod crypto;
pub mod note;
pub mod state;
pub mod sync_model;
pub mod workspace;

#[cfg(test)]
mod tests {
    use hegel::{TestCase, generators as gs};
    use loro::LoroDoc;

    use crate::{
        note::{Utf16Edit, apply_utf16_edits, normalize_line_endings, utf16_edits_from_diff},
        sync_model::VaultPayload,
    };

    /// Applies ordered, non-overlapping UTF-16 edits to a Rust string, mimicking CodeMirror 6.
    fn apply_utf16_reference(old: &str, edits: &[Utf16Edit]) -> String {
        let mut units: Vec<u16> = old.encode_utf16().collect();
        for edit in edits.iter().rev() {
            let mut insert = edit.insert.clone();
            normalize_line_endings(&mut insert);
            let replacement: Vec<u16> = insert.encode_utf16().collect();
            units.splice(edit.from..edit.to, replacement);
        }
        String::from_utf16(&units).expect("valid UTF-16")
    }

    #[hegel::test]
    fn utf16_local_edits_and_remote_diffs_stay_exact_across_unicode(tc: TestCase) {
        let alphabet = "abc\n\r éñ日本語🚀👨‍👩‍👧‍👦#*-`";
        let initial = tc.draw(gs::text().alphabet(alphabet).max_size(64));
        let mut normalized = initial.clone();
        normalize_line_endings(&mut normalized);

        let a = LoroDoc::new();
        a.set_peer_id(1).unwrap();
        let b = LoroDoc::new();
        b.set_peer_id(2).unwrap();

        if !normalized.is_empty() {
            a.get_text(crate::note::TEXT).insert(0, &normalized).unwrap();
            a.commit();
            let snap = a.export(loro::ExportMode::Snapshot).unwrap();
            b.import(&snap).unwrap();
        }

        let mut mirror_a = a.get_text(crate::note::TEXT).to_string();
        let mut mirror_b = b.get_text(crate::note::TEXT).to_string();

        let steps = tc.draw(gs::integers::<usize>().min_value(1).max_value(12));
        for _ in 0..steps {
            // Generate 1..=3 non-overlapping UTF-16 edits on valid char boundaries of `mirror_a`.
            let boundaries: Vec<usize> = mirror_a
                .char_indices()
                .map(|(byte_idx, _)| mirror_a[..byte_idx].encode_utf16().count())
                .chain(std::iter::once(mirror_a.encode_utf16().count()))
                .collect();

            let edit_count = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
            let mut edits = Vec::new();
            let mut cursor_idx = 0usize;
            for _ in 0..edit_count {
                if cursor_idx >= boundaries.len() {
                    break;
                }
                let from_idx = tc.draw(
                    gs::integers::<usize>()
                        .min_value(cursor_idx)
                        .max_value(boundaries.len() - 1),
                );
                let to_idx = tc.draw(
                    gs::integers::<usize>()
                        .min_value(from_idx)
                        .max_value(boundaries.len() - 1),
                );
                let insert = tc.draw(gs::text().alphabet(alphabet).max_size(12));
                edits.push(Utf16Edit {
                    from: boundaries[from_idx],
                    to: boundaries[to_idx],
                    insert,
                });
                cursor_idx = to_idx;
                if cursor_idx + 1 < boundaries.len() && tc.draw(gs::booleans()) {
                    cursor_idx += 1;
                }
            }

            apply_utf16_edits(&a, &edits).expect("apply_utf16_edits");
            mirror_a = apply_utf16_reference(&mirror_a, &edits);
            assert_eq!(a.get_text(crate::note::TEXT).to_string(), mirror_a);

            // Sync A -> B and verify `utf16_edits_from_diff` transforms `mirror_b` to exact match.
            let updates = a
                .export(loro::ExportMode::updates(&b.oplog_vv()))
                .expect("export updates");
            let before = b.state_frontiers();
            b.import(&updates).expect("import updates");
            let diff_edits = utf16_edits_from_diff(&b, &mirror_b, &before).expect("diff");
            mirror_b = apply_utf16_reference(&mirror_b, &diff_edits);
            assert_eq!(mirror_b, mirror_a);
            assert_eq!(b.get_text(crate::note::TEXT).to_string(), mirror_a);
        }
    }

    #[hegel::test]
    fn vault_seal_open_roundtrip_and_tamper_rejection(tc: TestCase) {
        let wrapping_key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
        let wrong_key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
        let local_key: [u8; 32] = tc.draw(gs::arrays(gs::integers::<u8>()));
        let has_sync = tc.draw(gs::booleans());
        let sync_code = has_sync.then(|| tc.draw(gs::text().max_size(128)));

        let payload = VaultPayload {
            local_key,
            sync_code,
        };
        let sealed = payload.seal(&wrapping_key).expect("seal vault");
        let opened = VaultPayload::open(&wrapping_key, &sealed).expect("open vault");
        assert_eq!(opened.local_key, payload.local_key);
        assert_eq!(opened.sync_code, payload.sync_code);

        if wrong_key != wrapping_key {
            assert!(VaultPayload::open(&wrong_key, &sealed).is_err());
        }
        let flip = tc.draw(gs::integers::<usize>().min_value(0).max_value(sealed.len() - 1));
        let mut tampered = sealed.clone();
        tampered[flip] ^= 0x01;
        assert!(VaultPayload::open(&wrapping_key, &tampered).is_err());
    }
}
