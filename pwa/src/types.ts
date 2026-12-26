/**
 * TypeScript contract mirroring `crates/quick-edit-wasm/src/engine.rs`.
 * Every 64-bit Rust ID (`WindowId`, `TabId`) crosses the WASM boundary as a decimal string.
 */

export type SyncStatus =
  | 'Connecting'
  | 'UpToDate'
  | { Uploading: number }
  | { Offline: number }
  | { Failed: string };

export interface Utf16Edit {
  from: number;
  to: number;
  insert: string;
}

export interface EditAck {
  title_changed: boolean;
  title: string;
  word_count: number;
  dirty: boolean;
}

export interface OpenedTab {
  id: string;
  text: string;
  title: string;
  word_count: number;
  selection: [number, number];
  scroll_row: number;
  scroll_offset: [number, number];
}

export interface TabView {
  id: string;
  title: string;
}

export interface WindowView {
  id: string;
  title: string;
  active_tab_id: string;
  open: boolean;
  tabs: TabView[];
}

export interface WorkspaceSnapshot {
  active_window_id?: string | null;
  windows: WindowView[];
  sync_configured: boolean;
  sync_status: SyncStatus;
}

export interface RemoteTabDiff {
  tab_id: string;
  edits: Utf16Edit[];
  replace_all?: string | null;
  title: string;
  word_count: number;
}

export interface SyncStepReport {
  status: SyncStatus;
  structure_changed: boolean;
  remote_edits: RemoteTabDiff[];
  next_poll_ms: number;
}

export interface QuickEditBackend {
  has_vault(): Promise<boolean>;
  is_unlocked(): boolean;
  setup_vault(prfKey: Uint8Array, syncCode?: string): Promise<void>;
  unlock(prfKey: Uint8Array): Promise<void>;
  lock(): Promise<void>;
  join_sync(prfKey: Uint8Array, syncCode: string): Promise<void>;
  set_active(active: boolean): void;
  workspace_snapshot(): WorkspaceSnapshot;
  open_tab(tabId: string): Promise<OpenedTab>;
  apply_edits(tabId: string, edits: Utf16Edit[]): EditAck;
  flush_dirty(): Promise<void>;
  sync_step(): Promise<SyncStepReport>;
  new_window(): string;
  select_window(windowId: string): void;
  close_window(windowId: string): Promise<void>;
  new_tab(windowId: string): string;
  select_tab(windowId: string, tabId: string): void;
  close_tab(windowId: string, tabId: string): Promise<void>;
  reorder_tab(windowId: string, tabId: string, insertAt: number): void;
  move_tab_to_window(tabId: string, targetWindowId: string | undefined, insertAt?: number): string;
  record_view(
    windowId: string,
    tabId: string,
    selStart: number,
    selEnd: number,
    scrollRow: number,
    scrollX: number,
    scrollY: number,
  ): void;
}

export function formatSyncStatus(
  status: SyncStatus,
  configured: boolean,
): { label: string; kind: 'connecting' | 'up-to-date' | 'uploading' | 'offline' | 'failed' } {
  if (!configured) {
    return { label: 'Local only', kind: 'offline' };
  }
  if (status === 'Connecting') {
    return { label: 'Connecting…', kind: 'connecting' };
  }
  if (status === 'UpToDate') {
    return { label: 'Up to Date', kind: 'up-to-date' };
  }
  if ('Uploading' in status) {
    const n = status.Uploading;
    return {
      label: n === 1 ? 'Uploading 1 change…' : `Uploading ${n} changes…`,
      kind: 'uploading',
    };
  }
  if ('Offline' in status) {
    const n = status.Offline;
    return {
      label:
        n === 0
          ? 'Offline'
          : n === 1
            ? 'Offline · 1 change'
            : `Offline · ${n} changes`,
      kind: 'offline',
    };
  }
  return { label: `Can't sync: ${status.Failed}`, kind: 'failed' };
}
