//! Note text helpers: title extraction, word count, line-ending normalization,
//! and incremental UTF-8 (Zed) / UTF-16 (CodeMirror 6) edit bridging for Loro.

use std::ops::Range;

use anyhow::{Result, bail};
use loro::{ContainerTrait as _, ExportMode, LoroDoc, TextDelta, event::Diff};
use serde::{Deserialize, Serialize};

/// The text container name in every QuickEdit note's Loro document.
pub const TEXT: &str = "text";
const TITLE_MAX_CHARS: usize = 40;

/// An edit specified in UTF-16 code unit offsets into the document *before* the batch
/// of edits (matching CodeMirror 6's `ChangeSet.iterChanges(fromA, toA, ...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utf16Edit {
    pub from: usize,
    pub to: usize,
    pub insert: String,
}

/// Normalizes `\r\n` and `\r` line endings in place to `\n`.
/// Returns `true` if any carriage return was present and normalized.
pub fn normalize_line_endings(text: &mut String) -> bool {
    if !text.contains('\r') {
        return false;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    *text = out;
    true
}

/// A note's title: its first non-empty line, without Markdown heading marks.
pub fn title_of(text: &str) -> String {
    let line = text
        .split(['\n', '\r'])
        .map(|l| {
            let clean: String = l
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            clean.trim().trim_start_matches('#').trim().to_string()
        })
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    let mut title: String = line.chars().take(TITLE_MAX_CHARS).collect();
    if line.chars().count() > TITLE_MAX_CHARS {
        title.push('…');
    }
    title
}

pub fn count_words(text: &str) -> usize {
    text.split_whitespace().count()
}

/// Notes used to be stored as plain text; converts legacy UTF-8 text into a Loro snapshot.
pub fn note_from_text(bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    if bytes.starts_with(b"loro") && LoroDoc::new().import(bytes).is_ok() {
        return Ok(None);
    }
    let mut text = std::str::from_utf8(bytes)?.to_string();
    normalize_line_endings(&mut text);
    let note = LoroDoc::new();
    note.get_text(TEXT).insert(0, &text)?;
    note.commit();
    Ok(Some(note.export(ExportMode::Snapshot)?))
}

/// Byte-range edits to `old` that a Loro text diff (in Unicode scalar values) makes.
pub fn byte_edits(old: &str, deltas: &[TextDelta]) -> Vec<(Range<usize>, String)> {
    let advance = |from: usize, chars: usize| {
        old[from..]
            .char_indices()
            .nth(chars)
            .map_or(old.len(), |(i, _)| from + i)
    };
    let mut pos = 0;
    let mut edits = Vec::new();
    for delta in deltas {
        match delta {
            TextDelta::Retain { retain, .. } => pos = advance(pos, *retain),
            TextDelta::Insert { insert, .. } => edits.push((pos..pos, insert.clone())),
            TextDelta::Delete { delete } => {
                let end = advance(pos, *delete);
                edits.push((pos..end, String::new()));
                pos = end;
            }
        }
    }
    edits
}

/// UTF-16 code-unit edits to `old` that a Loro text diff (in Unicode scalar values) makes.
/// Offsets are relative to `old`, matching CodeMirror 6's `state.update({ changes })`.
pub fn utf16_edits(old: &str, deltas: &[TextDelta]) -> Vec<Utf16Edit> {
    let mut chars = old.chars();
    let mut utf16_pos = 0usize;
    let advance = |chars: &mut std::str::Chars<'_>, pos: &mut usize, count: usize| {
        for _ in 0..count {
            if let Some(c) = chars.next() {
                *pos += c.len_utf16();
            } else {
                break;
            }
        }
    };
    let mut edits = Vec::new();
    for delta in deltas {
        match delta {
            TextDelta::Retain { retain, .. } => advance(&mut chars, &mut utf16_pos, *retain),
            TextDelta::Insert { insert, .. } => edits.push(Utf16Edit {
                from: utf16_pos,
                to: utf16_pos,
                insert: insert.clone(),
            }),
            TextDelta::Delete { delete } => {
                let start = utf16_pos;
                advance(&mut chars, &mut utf16_pos, *delete);
                edits.push(Utf16Edit {
                    from: start,
                    to: utf16_pos,
                    insert: String::new(),
                });
            }
        }
    }
    edits
}

/// Computes the CodeMirror 6 UTF-16 edits produced by a Loro `diff` on `note`'s text container.
pub fn utf16_edits_from_diff(
    note: &LoroDoc,
    old_text: &str,
    before: &loro::Frontiers,
) -> Result<Vec<Utf16Edit>> {
    let text = note.get_text(TEXT);
    let diff = note.diff(before, &note.state_frontiers())?;
    Ok(diff
        .iter()
        .filter(|(id, _)| **id == text.id())
        .flat_map(|(_, diff)| match diff {
            Diff::Text(deltas) => utf16_edits(old_text, deltas),
            _ => Vec::new(),
        })
        .collect())
}

/// Applies ordered, non-overlapping UTF-16 edits (relative to the pre-edit document,
/// as emitted by CodeMirror 6) into `note`'s Loro text container.
///
/// Normalizes any `\r\n` / `\r` in inserted text to `\n`. Returns `true` if any change
/// was applied and committed.
pub fn apply_utf16_edits(note: &LoroDoc, edits: &[Utf16Edit]) -> Result<bool> {
    if edits.is_empty() {
        return Ok(false);
    }
    let text = note.get_text(TEXT);
    let total_utf16 = text.len_utf16();
    let mut prev_to = 0usize;
    for edit in edits {
        if edit.from > edit.to || edit.from < prev_to || edit.to > total_utf16 {
            bail!(
                "invalid UTF-16 edit range {}..{} (prev_to={prev_to}, len={total_utf16})",
                edit.from,
                edit.to
            );
        }
        prev_to = edit.to;
    }

    // Apply in reverse order so earlier offsets stay valid without shifting.
    let mut changed = false;
    for edit in edits.iter().rev() {
        let mut insert = edit.insert.clone();
        normalize_line_endings(&mut insert);
        let delete_len = edit.to - edit.from;
        if delete_len == 0 && insert.is_empty() {
            continue;
        }
        if delete_len > 0 {
            text.delete_utf16(edit.from, delete_len)?;
        }
        if !insert.is_empty() {
            text.insert_utf16(edit.from, &insert)?;
        }
        changed = true;
    }
    if changed {
        note.commit();
    }
    Ok(changed)
}
