import { describe, expect, it, vi } from 'vitest';

import { applyRemoteDiff, createMarkdownEditor, extractUtf16Edits } from './codemirror';
import type { Utf16Edit } from '../types';

function applyEditsReference(doc: string, edits: Utf16Edit[]): string {
  let out = doc;
  for (let i = edits.length - 1; i >= 0; i--) {
    const e = edits[i];
    out = out.slice(0, e.from) + e.insert + out.slice(e.to);
  }
  return out;
}

describe('CodeMirror 6 <-> WASM UTF-16 bridge', () => {
  it('extracts exact UTF-16 edits across ASCII, CJK, and emoji surrogate pairs', () => {
    const host = document.createElement('div');
    document.body.appendChild(host);

    const captured: Utf16Edit[][] = [];
    const initial = '# Hello 🚀\n日本語 text';
    const view = createMarkdownEditor(host, initial, [0, 0], {
      onLocalEdits: (edits) => captured.push(edits),
    });

    // Replace "🚀" (2 UTF-16 code units at offsets 8..10) with "✨🎉" (3 UTF-16 units)
    // and insert "!" at the end in a single multi-range transaction.
    view.dispatch({
      changes: [
        { from: 8, to: 10, insert: '✨🎉' },
        { from: initial.length, to: initial.length, insert: '!' },
      ],
    });

    expect(captured).toHaveLength(1);
    expect(captured[0]).toEqual([
      { from: 8, to: 10, insert: '✨🎉' },
      { from: initial.length, to: initial.length, insert: '!' },
    ]);
    expect(applyEditsReference(initial, captured[0])).toBe(view.state.doc.toString());
    expect(view.state.doc.toString()).toBe('# Hello ✨🎉\n日本語 text!');

    view.destroy();
    host.remove();
  });

  it('extractUtf16Edits returns ascending non-overlapping ranges', () => {
    const host = document.createElement('div');
    const view = createMarkdownEditor(host, 'abcdef', [0, 0], { onLocalEdits: () => {} });
    const tr = view.state.update({
      changes: [
        { from: 4, to: 6, insert: 'XY' },
        { from: 0, to: 2, insert: 'Z' },
      ],
    });
    const edits = extractUtf16Edits(tr.changes);
    expect(edits).toEqual([
      { from: 0, to: 2, insert: 'Z' },
      { from: 4, to: 6, insert: 'XY' },
    ]);
    view.destroy();
  });

  it('applies remote diffs without echoing back to onLocalEdits and preserves selection', () => {
    const host = document.createElement('div');
    document.body.appendChild(host);

    const onLocalEdits = vi.fn();
    const view = createMarkdownEditor(host, 'Hello world', [6, 11], { onLocalEdits });

    // Remote peer inserts "🚀 " at the very beginning (3 UTF-16 units).
    // Leave `replace_all` undefined to mirror `serde-wasm-bindgen`'s `Option::None`.
    applyRemoteDiff(view, {
      tab_id: '1',
      edits: [{ from: 0, to: 0, insert: '🚀 ' }],
      replace_all: undefined,
      title: '🚀 Hello world',
      word_count: 3,
    });

    expect(view.state.doc.toString()).toBe('🚀 Hello world');
    expect(onLocalEdits).not.toHaveBeenCalled();
    // Selection should shift forward cleanly from 6..11 -> 9..14 ("world").
    expect(view.state.selection.main.from).toBe(9);
    expect(view.state.selection.main.to).toBe(14);

    // Full replacement fallback also must not echo back.
    applyRemoteDiff(view, {
      tab_id: '1',
      edits: [],
      replace_all: 'Replaced\ncontent',
      title: 'Replaced',
      word_count: 2,
    });
    expect(view.state.doc.toString()).toBe('Replaced\ncontent');
    expect(onLocalEdits).not.toHaveBeenCalled();

    view.destroy();
    host.remove();
  });
});
