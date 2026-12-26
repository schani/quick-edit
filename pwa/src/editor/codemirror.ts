import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands';
import { markdown } from '@codemirror/lang-markdown';
import { HighlightStyle, syntaxHighlighting } from '@codemirror/language';
import { Annotation, ChangeSet, EditorState, type Extension } from '@codemirror/state';
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from '@codemirror/view';
import { tags } from '@lezer/highlight';
import { GFM } from '@lezer/markdown';

import type { RemoteTabDiff, Utf16Edit } from '../types';

/** Marks transactions applied from remote CRDT merges so we never echo them back to WASM. */
export const RemoteAnnotation = Annotation.define<boolean>();

/**
 * Extracts ascending, non-overlapping UTF-16 edits relative to the pre-transaction
 * document from a CodeMirror 6 `ChangeSet`, matching `quick_edit_core::note::apply_utf16_edits`.
 */
export function extractUtf16Edits(changes: ChangeSet): Utf16Edit[] {
  const edits: Utf16Edit[] = [];
  changes.iterChanges((fromA, toA, _fromB, _toB, inserted) => {
    edits.push({
      from: fromA,
      to: toA,
      insert: inserted.toString(),
    });
  });
  return edits;
}

/**
 * Applies a remote CRDT diff to an open CodeMirror `EditorView` without losing the
 * user's cursor selection or scroll position, and annotated so it won't re-enter WASM.
 */
export function applyRemoteDiff(view: EditorView, diff: RemoteTabDiff): void {
  const docLen = view.state.doc.length;
  if (typeof diff.replace_all === 'string') {
    view.dispatch({
      changes: { from: 0, to: docLen, insert: diff.replace_all },
      annotations: RemoteAnnotation.of(true),
    });
    return;
  }
  if (diff.edits.length === 0) {
    return;
  }
  const valid = diff.edits.every(
    (e, idx) =>
      e.from >= 0 &&
      e.from <= e.to &&
      e.to <= docLen &&
      (idx === 0 || e.from >= diff.edits[idx - 1].to),
  );
  if (!valid) {
    return;
  }
  view.dispatch({
    changes: diff.edits.map((e) => ({ from: e.from, to: e.to, insert: e.insert })),
    annotations: RemoteAnnotation.of(true),
  });
}

const quickEditHighlight = HighlightStyle.define([
  { tag: tags.heading, color: 'var(--ink-text)', fontWeight: '700' },
  { tag: tags.strong, color: 'var(--ink-text)', fontWeight: '700' },
  { tag: tags.emphasis, color: 'var(--ink-text)', fontStyle: 'italic' },
  { tag: tags.strikethrough, color: 'var(--ink-strikethrough)', textDecoration: 'line-through' },
  { tag: tags.link, color: 'var(--ink-accent)' },
  { tag: tags.url, color: 'var(--ink-muted)', fontStyle: 'italic' },
  {
    tag: [tags.monospace, tags.literal],
    color: 'var(--ink-secondary)',
    backgroundColor: 'var(--wash-literal)',
    borderRadius: '3px',
  },
  {
    tag: [
      tags.processingInstruction,
      tags.punctuation,
      tags.list,
      tags.quote,
      tags.meta,
      tags.contentSeparator,
    ],
    color: 'var(--ink-accent)',
  },
]);

const quickEditTheme = EditorView.theme({
  '&': {
    backgroundColor: 'var(--surface-editor)',
    color: 'var(--ink-text)',
    fontFamily: 'var(--font-code)',
    fontSize: 'var(--text-touch-code)',
    lineHeight: 'var(--leading-touch-code)',
    height: '100%',
  },
  '.cm-content': {
    fontFamily: 'var(--font-code)',
    fontSize: 'var(--text-touch-code)',
    lineHeight: 'var(--leading-touch-code)',
    padding: '12px 24px 48vh 0',
    caretColor: 'var(--ink-accent)',
  },
  '.cm-line': {
    padding: '0 0 0 4px',
  },
  '.cm-gutters': {
    backgroundColor: 'var(--surface-editor)',
    color: 'var(--ink-line-number)',
    border: 'none',
    minWidth: '48px',
    paddingRight: '12px',
    userSelect: 'none',
  },
  '.cm-lineNumbers .cm-gutterElement': {
    minWidth: '36px',
    padding: '0 4px 0 8px',
    textAlign: 'right',
    fontFamily: 'var(--font-code)',
    fontSize: 'var(--text-touch-code)',
    lineHeight: 'var(--leading-touch-code)',
  },
  '.cm-activeLine': {
    backgroundColor: 'var(--wash-active-line)',
  },
  '.cm-activeLineGutter': {
    backgroundColor: 'var(--wash-active-line)',
    color: 'var(--ink-accent)',
  },
  '.cm-cursor, .cm-dropCursor': {
    borderLeftColor: 'var(--ink-accent)',
    borderLeftWidth: '2px',
  },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection': {
    backgroundColor: 'var(--wash-selection)',
  },
  '.cm-scroller': {
    fontFamily: 'var(--font-code)',
    lineHeight: 'var(--leading-touch-code)',
  },
});

export interface EditorCallbacks {
  onLocalEdits: (edits: Utf16Edit[]) => void;
  onSelectionChange?: (from: number, to: number, scrollTop: number) => void;
}

export function createMarkdownEditor(
  parent: HTMLElement,
  initialText: string,
  selection: [number, number],
  callbacks: EditorCallbacks,
): EditorView {
  const clampedStart = Math.max(0, Math.min(selection[0], initialText.length));
  const clampedEnd = Math.max(0, Math.min(selection[1], initialText.length));

  const extensions: Extension[] = [
    lineNumbers(),
    highlightActiveLineGutter(),
    highlightActiveLine(),
    history(),
    drawSelection(),
    EditorView.lineWrapping,
    markdown({ extensions: [GFM] }),
    syntaxHighlighting(quickEditHighlight),
    quickEditTheme,
    keymap.of([...defaultKeymap, ...historyKeymap, indentWithTab]),
    EditorView.updateListener.of((update) => {
      if (update.docChanged) {
        const isRemote = update.transactions.every((tr) => tr.annotation(RemoteAnnotation));
        if (!isRemote) {
          const edits = extractUtf16Edits(update.changes);
          if (edits.length > 0) {
            callbacks.onLocalEdits(edits);
          }
        }
      }
      if ((update.selectionSet || update.docChanged) && callbacks.onSelectionChange) {
        const main = update.state.selection.main;
        callbacks.onSelectionChange(main.anchor, main.head, update.view.scrollDOM.scrollTop);
      }
    }),
  ];

  const state = EditorState.create({
    doc: initialText,
    selection: { anchor: clampedStart, head: clampedEnd },
    extensions,
  });

  return new EditorView({ state, parent });
}
