import { afterEach, describe, expect, it } from 'vitest';

import { QuickEditApp } from './app';
import { GestureRequiredError, type PrfProvider } from './auth/webauthn';
import type {
  EditAck,
  OpenedTab,
  QuickEditBackend,
  SyncStepReport,
  Utf16Edit,
  WindowView,
  WorkspaceSnapshot,
} from './types';

class FakeBackend implements QuickEditBackend {
  private vaultKey: Uint8Array | null = null;
  private unlocked = false;
  private syncConfigured = false;
  private nextId = 100n;
  private windows: WindowView[] = [];
  private activeWindowId: string | null = null;
  private docs = new Map<string, string>();
  public flushedCount = 0;

  async has_vault(): Promise<boolean> {
    return this.vaultKey !== null;
  }

  is_unlocked(): boolean {
    return this.unlocked;
  }

  async setup_vault(prfKey: Uint8Array, syncCode?: string): Promise<void> {
    this.vaultKey = new Uint8Array(prfKey);
    this.syncConfigured = Boolean(syncCode);
    this.unlocked = true;
    const wid = this.allocId();
    const tid = this.allocId();
    this.windows = [
      { id: wid, title: 'Untitled', active_tab_id: tid, open: true, tabs: [{ id: tid, title: 'Untitled' }] },
    ];
    this.activeWindowId = wid;
    this.docs.set(tid, '');
  }

  async unlock(prfKey: Uint8Array): Promise<void> {
    if (!this.vaultKey || prfKey.length !== this.vaultKey.length) {
      throw new Error('decryption failed');
    }
    for (let i = 0; i < prfKey.length; i++) {
      if (prfKey[i] !== this.vaultKey[i]) {
        throw new Error('decryption failed (wrong key)');
      }
    }
    this.unlocked = true;
  }

  async lock(): Promise<void> {
    this.unlocked = false;
  }

  async join_sync(_prfKey: Uint8Array, _syncCode: string): Promise<void> {
    this.syncConfigured = true;
  }

  set_active(): void {}

  workspace_snapshot(): WorkspaceSnapshot {
    if (!this.unlocked) throw new Error('locked');
    return {
      active_window_id: this.activeWindowId,
      windows: this.windows.map((w) => ({
        ...w,
        tabs: w.tabs.map((t) => ({ ...t })),
      })),
      sync_configured: this.syncConfigured,
      sync_status: this.syncConfigured ? 'UpToDate' : 'Connecting',
    };
  }

  async open_tab(tabId: string): Promise<OpenedTab> {
    const text = this.docs.get(tabId) ?? '';
    const title = this.titleOf(text);
    const words = text.trim() ? text.trim().split(/\s+/).length : 0;
    return {
      id: tabId,
      text,
      title,
      word_count: words,
      selection: [0, 0],
      scroll_row: 0,
      scroll_offset: [0, 0],
    };
  }

  apply_edits(tabId: string, edits: Utf16Edit[]): EditAck {
    let text = this.docs.get(tabId) ?? '';
    const prevTitle = this.titleOf(text);
    for (let i = edits.length - 1; i >= 0; i--) {
      const e = edits[i];
      text = text.slice(0, e.from) + e.insert + text.slice(e.to);
    }
    this.docs.set(tabId, text);
    const title = this.titleOf(text);
    for (const w of this.windows) {
      for (const t of w.tabs) {
        if (t.id === tabId) {
          t.title = title || 'Untitled';
          if (w.active_tab_id === tabId) w.title = t.title;
        }
      }
    }
    const words = text.trim() ? text.trim().split(/\s+/).length : 0;
    return { title_changed: title !== prevTitle, title, word_count: words, dirty: true };
  }

  async flush_dirty(): Promise<void> {
    this.flushedCount++;
  }

  async sync_step(): Promise<SyncStepReport> {
    return { status: 'UpToDate', structure_changed: false, remote_edits: [], next_poll_ms: 2000 };
  }

  new_window(): string {
    const wid = this.allocId();
    const tid = this.allocId();
    this.windows.push({
      id: wid,
      title: 'Untitled',
      active_tab_id: tid,
      open: true,
      tabs: [{ id: tid, title: 'Untitled' }],
    });
    this.activeWindowId = wid;
    this.docs.set(tid, '');
    return wid;
  }

  select_window(windowId: string): void {
    const w = this.windows.find((win) => win.id === windowId);
    if (w) w.open = true;
    this.activeWindowId = windowId;
  }

  async close_window(windowId: string): Promise<void> {
    const w = this.windows.find((win) => win.id === windowId);
    if (w) w.open = false;
    const next = this.windows.find((win) => win.open) ?? this.windows[0];
    this.activeWindowId = next?.id ?? null;
  }

  new_tab(windowId: string): string {
    const w = this.windows.find((win) => win.id === windowId)!;
    const tid = this.allocId();
    w.tabs.push({ id: tid, title: 'Untitled' });
    w.active_tab_id = tid;
    this.docs.set(tid, '');
    return tid;
  }

  select_tab(windowId: string, tabId: string): void {
    const w = this.windows.find((win) => win.id === windowId)!;
    w.active_tab_id = tabId;
    const t = w.tabs.find((tab) => tab.id === tabId);
    if (t) w.title = t.title;
  }

  async close_tab(windowId: string, tabId: string): Promise<void> {
    const w = this.windows.find((win) => win.id === windowId)!;
    w.tabs = w.tabs.filter((t) => t.id !== tabId);
    if (w.tabs.length === 0) {
      const tid = this.allocId();
      w.tabs.push({ id: tid, title: 'Untitled' });
      this.docs.set(tid, '');
    }
    w.active_tab_id = w.tabs[0].id;
  }

  reorder_tab(): void {}
  move_tab_to_window(): string {
    return this.activeWindowId ?? '0';
  }
  record_view(): void {}

  private allocId(): string {
    this.nextId += 1n;
    return this.nextId.toString();
  }

  private titleOf(text: string): string {
    const first = text.split('\n').find((l) => l.trim().length > 0) ?? '';
    return first.replace(/^#+\s*/, '').trim();
  }
}

class FakePrf implements PrfProvider {
  public key = new Uint8Array(32).fill(0x42);
  public requireSecondTap = false;
  private enrolled = false;

  isSupported(): boolean {
    return true;
  }
  async hasPasskey(): Promise<boolean> {
    return this.enrolled;
  }
  async enrollAndDeriveKey(): Promise<Uint8Array> {
    this.enrolled = true;
    if (this.requireSecondTap) {
      this.requireSecondTap = false;
      throw new GestureRequiredError();
    }
    return new Uint8Array(this.key);
  }
  async deriveKey(): Promise<Uint8Array> {
    return new Uint8Array(this.key);
  }
  async clearPasskey(): Promise<void> {
    this.enrolled = false;
  }
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe('QuickEditApp 4-Frame UI & Face ID flow', () => {
  let root: HTMLElement;
  let app: QuickEditApp;

  afterEach(() => {
    app?.destroy();
    root?.remove();
  });

  it('handles two-tap Safari Face ID gesture onboarding, window/tab creation, and lock/unlock', async () => {
    root = document.createElement('div');
    document.body.appendChild(root);

    const backend = new FakeBackend();
    const prf = new FakePrf();
    prf.requireSecondTap = true;

    app = new QuickEditApp({
      root,
      backend,
      prf,
      validateSyncCode: (c) => c.startsWith('qesync1.'),
    });
    await app.mount();

    // Onboarding screen appears first.
    expect(root.querySelector('[data-screen="onboarding"]')).not.toBeNull();

    // First tap hits GestureRequiredError -> prompts second tap cleanly.
    root.querySelector<HTMLButtonElement>('[data-testid="start-local-btn"]')!.click();
    await flush();
    expect(root.textContent).toContain('Confirm Face ID');

    // Second tap completes enrollment and opens 4-Frame workspace.
    root.querySelector<HTMLButtonElement>('[data-testid="finish-faceid-setup-btn"]')!.click();
    await flush();
    expect(root.querySelector('[data-screen="workspace"]')).not.toBeNull();
    expect(root.querySelectorAll('.qe-window-tile')).toHaveLength(1);
    expect(root.querySelectorAll('.qe-note-tab')).toHaveLength(1);

    // Add a second tab and a second window.
    root.querySelector<HTMLButtonElement>('[data-testid="new-tab-btn"]')!.click();
    await flush();
    expect(root.querySelectorAll('.qe-note-tab')).toHaveLength(2);
    expect(root.querySelector('.qe-window-tile-count')?.textContent).toBe('2 tabs');

    root.querySelector<HTMLButtonElement>('[data-testid="new-window-btn"]')!.click();
    await flush();
    expect(root.querySelectorAll('.qe-window-tile')).toHaveLength(2);

    // Open App Sheet and lock the vault.
    root.querySelector<HTMLButtonElement>('[data-testid="sync-status-btn"]')!.click();
    await flush();
    document.querySelector<HTMLButtonElement>('[data-testid="lock-now-btn"]')!.click();
    await flush();
    expect(root.querySelector('[data-screen="lock"]')).not.toBeNull();
    expect(backend.is_unlocked()).toBe(false);

    // Wrong key shows an error and stays locked.
    prf.key = new Uint8Array(32).fill(0x99);
    root.querySelector<HTMLButtonElement>('[data-testid="unlock-faceid-btn"]')!.click();
    await flush();
    expect(root.querySelector('[role="alert"]')?.textContent).toContain('wrong key');
    expect(backend.is_unlocked()).toBe(false);

    // Correct key unlocks cleanly back to 4-Frame with both windows intact.
    prf.key = new Uint8Array(32).fill(0x42);
    root.querySelector<HTMLButtonElement>('[data-testid="unlock-faceid-btn"]')!.click();
    await flush();
    expect(root.querySelector('[data-screen="workspace"]')).not.toBeNull();
    expect(root.querySelectorAll('.qe-window-tile')).toHaveLength(2);
  });
});
