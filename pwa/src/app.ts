import type { EditorView } from '@codemirror/view';

import { GestureRequiredError, type PrfProvider } from './auth/webauthn';
import { applyRemoteDiff, createMarkdownEditor } from './editor/codemirror';
import { startQrScanner, type QrScannerHandle } from './qr/scanner';
import { SyncScheduler } from './sync/scheduler';
import {
  formatSyncStatus,
  type QuickEditBackend,
  type SyncStepReport,
  type Utf16Edit,
  type WindowView,
  type WorkspaceSnapshot,
} from './types';

export interface QuickEditAppOptions {
  root: HTMLElement;
  backend: QuickEditBackend;
  prf: PrfProvider;
  validateSyncCode: (code: string) => boolean;
}

const SAVE_DEBOUNCE_MS = 300;
const VIEW_RECORD_DEBOUNCE_MS = 400;

type IconName = 'plus' | 'close' | 'new-window' | 'sidebar';

const ICON_PATHS: Record<IconName, string> = {
  plus: 'M8 2.5v11M2.5 8h11',
  close: 'M4 4l8 8M12 4l-8 8',
  'new-window':
    'M14 7V4.5A1.5 1.5 0 0 0 12.5 3h-9A1.5 1.5 0 0 0 2 4.5v7A1.5 1.5 0 0 0 3.5 13H8M2 6h12M12 9.5v5M9.5 12h5',
  sidebar:
    'M3.5 3h9A1.5 1.5 0 0 1 14 4.5v7A1.5 1.5 0 0 1 12.5 13h-9A1.5 1.5 0 0 1 2 11.5v-7A1.5 1.5 0 0 1 3.5 3zM6.5 3v10',
};

function makeIcon(name: IconName, size = 18, strokeWidth = 1.3): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', ICON_PATHS[name]);
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', String(strokeWidth));
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(path);
  return svg;
}

export class QuickEditApp {
  private readonly root: HTMLElement;
  private readonly backend: QuickEditBackend;
  private readonly prf: PrfProvider;
  private readonly validateSyncCode: (code: string) => boolean;

  private snapshot: WorkspaceSnapshot | null = null;
  private activeTabId: string | null = null;
  private activeWindowId: string | null = null;
  private wordCount = 0;
  private dirty = false;
  private railExpanded = false;
  private pendingSyncCode: string | null = null;
  private pendingGestureSetup = false;

  private editorView: EditorView | null = null;
  private editorHost: HTMLElement | null = null;
  private shellEl: HTMLElement | null = null;
  private railListEl: HTMLElement | null = null;
  private tabsScrollEl: HTMLElement | null = null;
  private wordStatusTextEl: HTMLElement | null = null;
  private savedDotEl: HTMLElement | null = null;
  private syncDotEl: HTMLElement | null = null;
  private syncLabelEl: HTMLElement | null = null;

  private modalEl: HTMLElement | null = null;
  private activeScanner: QrScannerHandle | null = null;
  private saveTimer: ReturnType<typeof setTimeout> | null = null;
  private viewTimer: ReturnType<typeof setTimeout> | null = null;
  private scheduler: SyncScheduler | null = null;
  private readonly keydownHandler: (e: KeyboardEvent) => void;
  private readonly viewportHandler: () => void;

  constructor(options: QuickEditAppOptions) {
    this.root = options.root;
    this.backend = options.backend;
    this.prf = options.prf;
    this.validateSyncCode = options.validateSyncCode;

    this.keydownHandler = (e) => void this.handleKeydown(e);
    this.viewportHandler = () => this.updateViewportHeight();
  }

  async mount(): Promise<void> {
    this.updateViewportHeight();
    window.visualViewport?.addEventListener('resize', this.viewportHandler);
    window.addEventListener('resize', this.viewportHandler);
    window.addEventListener('keydown', this.keydownHandler);

    const hasVault = await this.backend.has_vault();
    if (hasVault) {
      this.renderLockScreen();
    } else {
      this.renderOnboardingScreen();
    }
  }

  destroy(): void {
    this.stopScanner();
    this.closeModal();
    this.scheduler?.stop();
    this.scheduler = null;
    this.clearTimers();
    this.editorView?.destroy();
    this.editorView = null;
    window.visualViewport?.removeEventListener('resize', this.viewportHandler);
    window.removeEventListener('resize', this.viewportHandler);
    window.removeEventListener('keydown', this.keydownHandler);
  }

  private updateViewportHeight(): void {
    const height = window.visualViewport?.height ?? window.innerHeight;
    document.documentElement.style.setProperty('--app-height', `${Math.round(height)}px`);
  }

  private clearTimers(): void {
    if (this.saveTimer !== null) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    if (this.viewTimer !== null) {
      clearTimeout(this.viewTimer);
      this.viewTimer = null;
    }
  }

  /* ===================== Gate Screens (Lock / Onboarding) ===================== */

  private renderLockScreen(errorMessage?: string): void {
    this.teardownEditorShell();
    this.root.replaceChildren();

    const gate = document.createElement('main');
    gate.className = 'qe-gate';
    gate.dataset.screen = 'lock';

    const card = document.createElement('div');
    card.className = 'qe-gate-card';

    const icon = document.createElement('img');
    icon.className = 'qe-gate-icon';
    icon.src = './icons/icon.svg';
    icon.alt = 'QuickEdit';

    const title = document.createElement('h1');
    title.className = 'qe-gate-title';
    title.textContent = 'QuickEdit';

    const subtitle = document.createElement('p');
    subtitle.className = 'qe-gate-subtitle';
    subtitle.textContent = 'Your notes are encrypted on this device.';

    card.append(icon, title, subtitle);

    if (errorMessage) {
      const err = document.createElement('div');
      err.className = 'qe-error';
      err.setAttribute('role', 'alert');
      err.textContent = errorMessage;
      card.appendChild(err);
    }

    const actions = document.createElement('div');
    actions.className = 'qe-gate-actions';

    const unlockBtn = document.createElement('button');
    unlockBtn.type = 'button';
    unlockBtn.className = 'qe-btn qe-btn-primary';
    unlockBtn.dataset.testid = 'unlock-faceid-btn';
    unlockBtn.textContent = 'Unlock with Face ID';
    unlockBtn.addEventListener('click', () => void this.handleUnlock(unlockBtn));

    actions.appendChild(unlockBtn);
    card.appendChild(actions);
    gate.appendChild(card);
    this.root.appendChild(gate);
  }

  private renderOnboardingScreen(errorMessage?: string): void {
    this.teardownEditorShell();
    this.root.replaceChildren();

    const gate = document.createElement('main');
    gate.className = 'qe-gate';
    gate.dataset.screen = 'onboarding';

    const card = document.createElement('div');
    card.className = 'qe-gate-card';

    const icon = document.createElement('img');
    icon.className = 'qe-gate-icon';
    icon.src = './icons/icon.svg';
    icon.alt = 'QuickEdit';

    const title = document.createElement('h1');
    title.className = 'qe-gate-title';
    title.textContent = this.pendingGestureSetup
      ? 'Confirm Face ID'
      : this.pendingSyncCode
        ? 'Sync Code Ready'
        : 'Welcome to QuickEdit';

    const subtitle = document.createElement('p');
    subtitle.className = 'qe-gate-subtitle';
    subtitle.textContent = this.pendingGestureSetup
      ? 'Tap once more to complete Face ID encryption key setup.'
      : this.pendingSyncCode
        ? 'Protect your synced notes with Face ID on this device.'
        : 'Scan the QR code from QuickEdit on your Mac, or start locally.';

    card.append(icon, title, subtitle);

    if (errorMessage) {
      const err = document.createElement('div');
      err.className = 'qe-error';
      err.setAttribute('role', 'alert');
      err.textContent = errorMessage;
      card.appendChild(err);
    }

    const actions = document.createElement('div');
    actions.className = 'qe-gate-actions';

    if (this.pendingGestureSetup || this.pendingSyncCode) {
      const finishBtn = document.createElement('button');
      finishBtn.type = 'button';
      finishBtn.className = 'qe-btn qe-btn-primary';
      finishBtn.dataset.testid = 'finish-faceid-setup-btn';
      finishBtn.textContent = this.pendingGestureSetup
        ? 'Confirm Face ID'
        : 'Protect with Face ID';
      finishBtn.addEventListener('click', () =>
        void this.handleEnrollVault(this.pendingSyncCode ?? undefined, finishBtn),
      );
      actions.appendChild(finishBtn);

      if (!this.pendingGestureSetup) {
        const backBtn = document.createElement('button');
        backBtn.type = 'button';
        backBtn.className = 'qe-btn qe-btn-ghost';
        backBtn.textContent = 'Scan a different code';
        backBtn.addEventListener('click', () => {
          this.pendingSyncCode = null;
          this.openQrPairingModal((code) => {
            this.pendingSyncCode = code;
            this.renderOnboardingScreen();
          });
        });
        actions.appendChild(backBtn);
      }
    } else {
      const scanBtn = document.createElement('button');
      scanBtn.type = 'button';
      scanBtn.className = 'qe-btn qe-btn-primary';
      scanBtn.dataset.testid = 'scan-qr-btn';
      scanBtn.textContent = 'Scan Sync QR Code';
      scanBtn.addEventListener('click', () => {
        this.openQrPairingModal((code) => {
          this.pendingSyncCode = code;
          this.renderOnboardingScreen();
        });
      });

      const localBtn = document.createElement('button');
      localBtn.type = 'button';
      localBtn.className = 'qe-btn';
      localBtn.dataset.testid = 'start-local-btn';
      localBtn.textContent = 'Start Local Only with Face ID';
      localBtn.addEventListener('click', () => void this.handleEnrollVault(undefined, localBtn));

      actions.append(scanBtn, localBtn);
    }

    card.appendChild(actions);
    gate.appendChild(card);
    this.root.appendChild(gate);
  }

  private async handleEnrollVault(
    syncCode: string | undefined,
    button: HTMLButtonElement,
  ): Promise<void> {
    button.disabled = true;
    try {
      const key = this.pendingGestureSetup
        ? await this.prf.deriveKey()
        : await this.prf.enrollAndDeriveKey();
      await this.backend.setup_vault(key, syncCode);
      key.fill(0);
      this.pendingSyncCode = null;
      this.pendingGestureSetup = false;
      await this.enterUnlockedShell();
    } catch (err) {
      if (err instanceof GestureRequiredError) {
        this.pendingGestureSetup = true;
        this.renderOnboardingScreen();
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      this.renderOnboardingScreen(message);
    }
  }

  private async handleUnlock(button: HTMLButtonElement): Promise<void> {
    button.disabled = true;
    try {
      const key = await this.prf.deriveKey();
      await this.backend.unlock(key);
      key.fill(0);
      await this.enterUnlockedShell();
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.renderLockScreen(message);
    }
  }

  private async handleLock(): Promise<void> {
    this.closeModal();
    this.scheduler?.stop();
    this.scheduler = null;
    this.clearTimers();
    await this.backend.lock();
    this.renderLockScreen();
  }

  /* ===================== 4 - Frame Workspace Shell ===================== */

  private teardownEditorShell(): void {
    this.clearTimers();
    this.editorView?.destroy();
    this.editorView = null;
    this.editorHost = null;
    this.shellEl = null;
    this.railListEl = null;
    this.tabsScrollEl = null;
    this.wordStatusTextEl = null;
    this.savedDotEl = null;
    this.syncDotEl = null;
    this.syncLabelEl = null;
    this.activeTabId = null;
    this.activeWindowId = null;
    this.snapshot = null;
  }

  private async enterUnlockedShell(): Promise<void> {
    // Request persistent storage on iPadOS so Safari retains IndexedDB cleanly.
    void navigator.storage?.persist?.().catch(() => undefined);

    this.buildFrameShell();
    this.refreshSnapshot();
    await this.openActiveTab();

    this.scheduler?.stop();
    this.scheduler = new SyncScheduler(this.backend, {
      onReport: (report) => void this.handleSyncReport(report),
      onError: (err) => console.error('sync step failed:', err),
    });
    if (this.snapshot?.sync_configured) {
      this.scheduler.start();
    }
  }

  private buildFrameShell(): void {
    this.root.replaceChildren();

    const shell = document.createElement('div');
    shell.className = 'qe-shell';
    shell.dataset.screen = 'workspace';
    this.shellEl = shell;

    // ---- Left Window Rail (136px, collapses to 44px on narrow widths) ----
    const rail = document.createElement('aside');
    rail.className = 'qe-rail';
    rail.setAttribute('aria-label', 'Windows');

    const toggleBtn = document.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'qe-icon-btn qe-rail-toggle';
    toggleBtn.setAttribute('aria-label', 'Toggle windows rail');
    toggleBtn.dataset.testid = 'toggle-rail-btn';
    toggleBtn.appendChild(makeIcon('sidebar'));
    toggleBtn.addEventListener('click', () => {
      this.railExpanded = !this.railExpanded;
      this.shellEl?.classList.toggle('is-rail-expanded', this.railExpanded);
    });
    rail.appendChild(toggleBtn);

    const railList = document.createElement('div');
    railList.className = 'qe-rail-list';
    railList.dataset.testid = 'window-rail';
    this.railListEl = railList;
    rail.appendChild(railList);

    const newWinRow = document.createElement('div');
    newWinRow.className = 'qe-rail-new-row';
    const newWinBtn = document.createElement('button');
    newWinBtn.type = 'button';
    newWinBtn.className = 'qe-icon-btn';
    newWinBtn.setAttribute('aria-label', 'New Window');
    newWinBtn.title = 'New Window (⌘N)';
    newWinBtn.dataset.testid = 'new-window-btn';
    newWinBtn.appendChild(makeIcon('new-window'));
    newWinBtn.addEventListener('click', () => void this.handleNewWindow());
    newWinRow.appendChild(newWinBtn);
    rail.appendChild(newWinRow);

    const spacer = document.createElement('div');
    spacer.className = 'qe-rail-spacer';
    rail.appendChild(spacer);

    const footer = document.createElement('div');
    footer.className = 'qe-rail-footer';
    const syncBtn = document.createElement('button');
    syncBtn.type = 'button';
    syncBtn.className = 'qe-sync-btn';
    syncBtn.dataset.testid = 'sync-status-btn';
    syncBtn.setAttribute('aria-label', 'Sync & settings');
    syncBtn.addEventListener('click', () => this.openAppSheet());

    const syncDot = document.createElement('span');
    syncDot.className = 'qe-sync-dot';
    this.syncDotEl = syncDot;

    const syncLabel = document.createElement('span');
    syncLabel.className = 'qe-sync-label';
    this.syncLabelEl = syncLabel;

    syncBtn.append(syncDot, syncLabel);
    footer.appendChild(syncBtn);
    rail.appendChild(footer);

    // ---- Right Sheet (10px left frame + 44px top tab bar + editor surface) ----
    const sheet = document.createElement('section');
    sheet.className = 'qe-sheet';

    const tabBar = document.createElement('header');
    tabBar.className = 'qe-tab-bar';
    tabBar.setAttribute('aria-label', 'Tabs');

    const tabsScroll = document.createElement('div');
    tabsScroll.className = 'qe-tabs-scroll';
    tabsScroll.dataset.testid = 'tab-bar';
    this.tabsScrollEl = tabsScroll;

    const newTabBtn = document.createElement('button');
    newTabBtn.type = 'button';
    newTabBtn.className = 'qe-icon-btn';
    newTabBtn.setAttribute('aria-label', 'New Tab');
    newTabBtn.title = 'New Tab (⌘T)';
    newTabBtn.dataset.testid = 'new-tab-btn';
    newTabBtn.appendChild(makeIcon('plus'));
    newTabBtn.addEventListener('click', () => void this.handleNewTab());

    const wordStatus = document.createElement('div');
    wordStatus.className = 'qe-word-status';
    wordStatus.dataset.testid = 'word-status';
    const wordStatusText = document.createElement('span');
    this.wordStatusTextEl = wordStatusText;
    const savedDot = document.createElement('span');
    savedDot.className = 'qe-saved-dot';
    this.savedDotEl = savedDot;
    wordStatus.append(wordStatusText, savedDot);

    tabBar.append(tabsScroll, newTabBtn, wordStatus);

    const editorHost = document.createElement('div');
    editorHost.className = 'qe-editor-host';
    editorHost.dataset.testid = 'editor-host';
    this.editorHost = editorHost;

    sheet.append(tabBar, editorHost);
    shell.append(rail, sheet);
    this.root.appendChild(shell);
  }

  private refreshSnapshot(): void {
    this.snapshot = this.backend.workspace_snapshot();
    this.activeWindowId =
      this.snapshot.active_window_id ?? this.snapshot.windows[0]?.id ?? null;
    this.renderWindowRail();
    this.renderTabBar();
    this.renderSyncStatus();
  }

  private currentWindow(): WindowView | null {
    if (!this.snapshot) return null;
    return (
      this.snapshot.windows.find((w) => w.id === this.activeWindowId) ??
      this.snapshot.windows[0] ??
      null
    );
  }

  private renderWindowRail(): void {
    if (!this.railListEl || !this.snapshot) return;
    const openWindows = this.snapshot.windows.filter((w) => w.open);
    const visibleWindows = openWindows.length > 0 ? openWindows : this.snapshot.windows;

    const frag = document.createDocumentFragment();
    for (const win of visibleWindows) {
      const isActive = win.id === this.activeWindowId;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = isActive ? 'qe-window-tile is-active' : 'qe-window-tile';
      btn.dataset.windowId = win.id;
      btn.setAttribute('aria-current', isActive ? 'true' : 'false');

      const title = document.createElement('span');
      title.className = 'qe-window-tile-title';
      title.textContent = win.title || 'Untitled';

      const count = document.createElement('span');
      count.className = 'qe-window-tile-count';
      count.textContent = win.tabs.length === 1 ? '1 tab' : `${win.tabs.length} tabs`;

      btn.append(title, count);
      btn.addEventListener('click', () => {
        if (this.railExpanded) {
          this.railExpanded = false;
          this.shellEl?.classList.remove('is-rail-expanded');
        }
        void this.handleSelectWindow(win.id);
      });
      frag.appendChild(btn);
    }
    this.railListEl.replaceChildren(frag);
  }

  private renderTabBar(): void {
    if (!this.tabsScrollEl) return;
    const win = this.currentWindow();
    if (!win) {
      this.tabsScrollEl.replaceChildren();
      return;
    }

    const frag = document.createDocumentFragment();
    for (const tab of win.tabs) {
      const isActive = tab.id === win.active_tab_id;
      const el = document.createElement('div');
      el.className = isActive ? 'qe-note-tab is-active' : 'qe-note-tab';
      el.setAttribute('role', 'tab');
      el.setAttribute('aria-selected', isActive ? 'true' : 'false');
      el.dataset.tabId = tab.id;
      el.addEventListener('click', () => void this.handleSelectTab(win.id, tab.id));

      const title = document.createElement('span');
      title.className = 'qe-note-tab-title';
      title.textContent = tab.title || 'Untitled';
      el.appendChild(title);

      if (isActive) {
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'qe-tab-close';
        closeBtn.setAttribute('aria-label', `Close ${tab.title || 'Untitled'}`);
        closeBtn.dataset.testid = 'close-active-tab-btn';
        closeBtn.appendChild(makeIcon('close', 10, 1.8));
        closeBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          void this.handleCloseTab(win.id, tab.id);
        });
        el.appendChild(closeBtn);
      }

      frag.appendChild(el);
    }
    this.tabsScrollEl.replaceChildren(frag);
  }

  private renderSyncStatus(): void {
    if (!this.syncDotEl || !this.syncLabelEl || !this.snapshot) return;
    const { label, kind } = formatSyncStatus(
      this.snapshot.sync_status,
      this.snapshot.sync_configured,
    );
    this.syncDotEl.className = `qe-sync-dot is-${kind}`;
    this.syncLabelEl.textContent = label;
  }

  private renderWordStatus(): void {
    if (!this.wordStatusTextEl || !this.savedDotEl) return;
    const wordLabel = this.wordCount === 1 ? '1 word' : `${this.wordCount} words`;
    this.wordStatusTextEl.textContent = `${wordLabel} · ${this.dirty ? 'saving…' : 'saved'}`;
    this.savedDotEl.classList.toggle('is-saving', this.dirty);
  }

  private async openActiveTab(): Promise<void> {
    const win = this.currentWindow();
    if (!win || !this.editorHost) return;
    const tabId = win.active_tab_id;
    const opened = await this.backend.open_tab(tabId);
    this.activeTabId = opened.id;
    this.wordCount = opened.word_count;
    this.dirty = false;
    this.renderWordStatus();

    this.editorView?.destroy();
    this.editorHost.replaceChildren();
    this.editorView = createMarkdownEditor(this.editorHost, opened.text, opened.selection, {
      onLocalEdits: (edits) => this.handleLocalEdits(opened.id, edits),
      onSelectionChange: (from, to, scrollTop) =>
        this.scheduleRecordView(win.id, opened.id, from, to, scrollTop),
    });
    if (opened.scroll_offset[1] > 0) {
      this.editorView.scrollDOM.scrollTop = opened.scroll_offset[1];
    }
  }

  private handleLocalEdits(tabId: string, edits: Utf16Edit[]): void {
    if (!this.backend.is_unlocked()) return;
    const ack = this.backend.apply_edits(tabId, edits);
    this.wordCount = ack.word_count;
    this.dirty = ack.dirty;
    this.renderWordStatus();

    // Update active tab & active window tile titles in-place with zero full re-render!
    if (ack.title_changed) {
      const displayTitle = ack.title || 'Untitled';
      const activeTabTitle = this.tabsScrollEl?.querySelector(
        `.qe-note-tab[data-tab-id="${tabId}"] .qe-note-tab-title`,
      );
      if (activeTabTitle) activeTabTitle.textContent = displayTitle;
      if (this.activeWindowId) {
        const activeWinTitle = this.railListEl?.querySelector(
          `.qe-window-tile[data-window-id="${this.activeWindowId}"] .qe-window-tile-title`,
        );
        if (activeWinTitle) activeWinTitle.textContent = displayTitle;
      }
    }

    this.scheduleFlush();
  }

  private scheduleFlush(): void {
    if (this.saveTimer !== null) {
      clearTimeout(this.saveTimer);
    }
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      void this.flushNow();
    }, SAVE_DEBOUNCE_MS);
  }

  private async flushNow(): Promise<void> {
    if (!this.backend.is_unlocked()) return;
    await this.backend.flush_dirty();
    this.dirty = false;
    this.renderWordStatus();
    if (this.snapshot?.sync_configured) {
      this.scheduler?.triggerSoon(300);
    }
  }

  private scheduleRecordView(
    windowId: string,
    tabId: string,
    from: number,
    to: number,
    scrollTop: number,
  ): void {
    if (this.viewTimer !== null) {
      clearTimeout(this.viewTimer);
    }
    this.viewTimer = setTimeout(() => {
      this.viewTimer = null;
      if (!this.backend.is_unlocked()) return;
      this.backend.record_view(windowId, tabId, from, to, 0, 0, scrollTop);
    }, VIEW_RECORD_DEBOUNCE_MS);
  }

  /* ===================== Workspace Actions ===================== */

  private async handleNewWindow(): Promise<void> {
    await this.flushNow();
    this.backend.new_window();
    this.refreshSnapshot();
    await this.openActiveTab();
    this.editorView?.focus();
    this.scheduleFlush();
  }

  private async handleSelectWindow(windowId: string): Promise<void> {
    if (windowId === this.activeWindowId) return;
    await this.flushNow();
    this.backend.select_window(windowId);
    this.refreshSnapshot();
    await this.openActiveTab();
    this.editorView?.focus();
    this.scheduleFlush();
  }

  private async handleNewTab(): Promise<void> {
    const win = this.currentWindow();
    if (!win) return;
    await this.flushNow();
    this.backend.new_tab(win.id);
    this.refreshSnapshot();
    await this.openActiveTab();
    this.editorView?.focus();
    this.scheduleFlush();
  }

  private async handleSelectTab(windowId: string, tabId: string): Promise<void> {
    if (tabId === this.activeTabId) return;
    await this.flushNow();
    this.backend.select_tab(windowId, tabId);
    this.refreshSnapshot();
    await this.openActiveTab();
    this.editorView?.focus();
    this.scheduleFlush();
  }

  private async handleCloseTab(windowId: string, tabId: string): Promise<void> {
    await this.flushNow();
    await this.backend.close_tab(windowId, tabId);
    this.refreshSnapshot();
    await this.openActiveTab();
    await this.flushNow();
  }

  private async handleCloseWindow(windowId: string): Promise<void> {
    await this.flushNow();
    await this.backend.close_window(windowId);
    this.refreshSnapshot();
    await this.openActiveTab();
    if (this.snapshot?.sync_configured) {
      this.scheduler?.triggerNow();
    }
  }

  private async handleSyncReport(report: SyncStepReport): Promise<void> {
    if (!this.backend.is_unlocked()) return;

    // Apply incremental remote diffs to the active open CodeMirror editor immediately.
    for (const diff of report.remote_edits) {
      if (diff.tab_id === this.activeTabId && this.editorView) {
        applyRemoteDiff(this.editorView, diff);
        this.wordCount = diff.word_count;
        this.renderWordStatus();
      }
    }

    const prevTab = this.activeTabId;
    this.snapshot = this.backend.workspace_snapshot();
    this.renderSyncStatus();

    if (report.structure_changed || report.remote_edits.length > 0) {
      const currentWin = this.currentWindow();
      const stillHasActive = currentWin?.tabs.some((t) => t.id === prevTab) ?? false;
      this.activeWindowId =
        currentWin?.id ?? this.snapshot.active_window_id ?? this.snapshot.windows[0]?.id ?? null;
      this.renderWindowRail();
      this.renderTabBar();
      if (!stillHasActive) {
        await this.openActiveTab();
      }
    }
  }

  private async handleKeydown(e: KeyboardEvent): Promise<void> {
    if (!this.backend.is_unlocked() || this.modalEl) return;
    const mod = e.metaKey || e.ctrlKey;
    if (!mod) return;

    const win = this.currentWindow();
    if (!win) return;

    const key = e.key.toLowerCase();
    if (key === 't' && !e.shiftKey) {
      e.preventDefault();
      await this.handleNewTab();
    } else if (key === 'w' && !e.shiftKey) {
      e.preventDefault();
      await this.handleCloseTab(win.id, win.active_tab_id);
    } else if (key === 'w' && e.shiftKey) {
      e.preventDefault();
      await this.handleCloseWindow(win.id);
    } else if (key === 'n' && !e.shiftKey) {
      e.preventDefault();
      await this.handleNewWindow();
    } else if (key === 'l' && e.shiftKey) {
      e.preventDefault();
      await this.handleLock();
    } else if (key === 's' && e.shiftKey) {
      e.preventDefault();
      this.exportActiveNote();
    } else if ((key === ']' && e.shiftKey) || (e.ctrlKey && e.key === 'Tab' && !e.shiftKey)) {
      e.preventDefault();
      const idx = win.tabs.findIndex((t) => t.id === win.active_tab_id);
      if (idx >= 0 && win.tabs.length > 1) {
        await this.handleSelectTab(win.id, win.tabs[(idx + 1) % win.tabs.length].id);
      }
    } else if ((key === '[' && e.shiftKey) || (e.ctrlKey && e.key === 'Tab' && e.shiftKey)) {
      e.preventDefault();
      const idx = win.tabs.findIndex((t) => t.id === win.active_tab_id);
      if (idx >= 0 && win.tabs.length > 1) {
        const next = (idx - 1 + win.tabs.length) % win.tabs.length;
        await this.handleSelectTab(win.id, win.tabs[next].id);
      }
    } else if (/^[1-9]$/.test(key) && !e.shiftKey && !e.altKey) {
      const n = Number(key);
      const target = n === 9 ? win.tabs[win.tabs.length - 1] : win.tabs[n - 1];
      if (target) {
        e.preventDefault();
        await this.handleSelectTab(win.id, target.id);
      }
    }
  }

  private exportActiveNote(): void {
    const win = this.currentWindow();
    if (!win || !this.editorView) return;
    const tab = win.tabs.find((t) => t.id === this.activeTabId);
    const title = (tab?.title || 'Untitled').replace(/[/\\:*?"<>|]/g, '-');
    const blob = new Blob([this.editorView.state.doc.toString()], {
      type: 'text/markdown;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${title}.md`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /* ===================== Modals: App/Sync Sheet & QR Scanner ===================== */

  private closeModal(): void {
    this.stopScanner();
    this.modalEl?.remove();
    this.modalEl = null;
  }

  private stopScanner(): void {
    this.activeScanner?.stop();
    this.activeScanner = null;
  }

  private openAppSheet(): void {
    this.closeModal();
    if (!this.snapshot) return;

    const backdrop = document.createElement('div');
    backdrop.className = 'qe-modal-backdrop';
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) this.closeModal();
    });

    const modal = document.createElement('div');
    modal.className = 'qe-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-label', 'QuickEdit Sync & Windows');
    modal.dataset.testid = 'app-sheet';

    const header = document.createElement('div');
    header.className = 'qe-modal-header';
    const title = document.createElement('h2');
    title.className = 'qe-modal-title';
    title.textContent = 'QuickEdit';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'qe-icon-btn';
    closeBtn.setAttribute('aria-label', 'Close');
    closeBtn.appendChild(makeIcon('close', 14, 1.6));
    closeBtn.addEventListener('click', () => this.closeModal());
    header.append(title, closeBtn);
    modal.appendChild(header);

    // Sync section
    const syncSection = document.createElement('div');
    syncSection.className = 'qe-modal-section';
    const syncHeader = document.createElement('div');
    syncHeader.className = 'qe-modal-section-label';
    syncHeader.textContent = 'Sync';
    const { label } = formatSyncStatus(this.snapshot.sync_status, this.snapshot.sync_configured);
    const statusText = document.createElement('div');
    statusText.textContent = label;
    statusText.style.color = 'var(--ink-secondary)';
    statusText.style.fontStyle = 'italic';

    syncSection.append(syncHeader, statusText);

    if (this.snapshot.sync_configured) {
      const syncNowBtn = document.createElement('button');
      syncNowBtn.type = 'button';
      syncNowBtn.className = 'qe-btn';
      syncNowBtn.textContent = 'Sync Now';
      syncNowBtn.addEventListener('click', () => {
        this.scheduler?.triggerNow();
        this.closeModal();
      });
      syncSection.appendChild(syncNowBtn);
    }

    const pairBtn = document.createElement('button');
    pairBtn.type = 'button';
    pairBtn.className = 'qe-btn qe-btn-primary';
    pairBtn.dataset.testid = 'sheet-scan-qr-btn';
    pairBtn.textContent = this.snapshot.sync_configured
      ? 'Change Sync QR Code…'
      : 'Scan Sync QR Code…';
    pairBtn.addEventListener('click', () => {
      this.openQrPairingModal(async (code) => {
        try {
          const key = await this.prf.deriveKey();
          await this.backend.join_sync(key, code);
          key.fill(0);
          this.refreshSnapshot();
          this.scheduler?.start();
          this.scheduler?.triggerNow();
        } catch (err) {
          console.error('joining sync failed:', err);
        }
      });
    });
    syncSection.appendChild(pairBtn);
    modal.appendChild(syncSection);

    // Closed windows section (if any)
    const closedWindows = this.snapshot.windows.filter((w) => !w.open);
    if (closedWindows.length > 0) {
      const closedSection = document.createElement('div');
      closedSection.className = 'qe-modal-section';
      const closedHeader = document.createElement('div');
      closedHeader.className = 'qe-modal-section-label';
      closedHeader.textContent = 'Closed Windows';
      closedSection.appendChild(closedHeader);

      for (const cw of closedWindows) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'qe-row-item';
        const name = document.createElement('span');
        name.textContent = cw.title || 'Untitled';
        const meta = document.createElement('span');
        meta.className = 'qe-row-item-meta';
        meta.textContent = cw.tabs.length === 1 ? '1 tab' : `${cw.tabs.length} tabs`;
        row.append(name, meta);
        row.addEventListener('click', () => {
          this.closeModal();
          void this.handleSelectWindow(cw.id);
        });
        closedSection.appendChild(row);
      }
      modal.appendChild(closedSection);
    }

    // Actions section
    const actionsSection = document.createElement('div');
    actionsSection.className = 'qe-modal-section';

    const exportBtn = document.createElement('button');
    exportBtn.type = 'button';
    exportBtn.className = 'qe-btn';
    exportBtn.textContent = 'Export Current Note (.md)';
    exportBtn.addEventListener('click', () => {
      this.exportActiveNote();
      this.closeModal();
    });

    const curWin = this.currentWindow();
    if (curWin) {
      const closeWinBtn = document.createElement('button');
      closeWinBtn.type = 'button';
      closeWinBtn.className = 'qe-btn';
      closeWinBtn.dataset.testid = 'close-current-window-btn';
      const winLabel = curWin.title || 'Untitled';
      const shortLabel = winLabel.length > 24 ? `${winLabel.slice(0, 23)}…` : winLabel;
      closeWinBtn.textContent = `Close “${shortLabel}” Window`;
      closeWinBtn.addEventListener('click', () => {
        this.closeModal();
        void this.handleCloseWindow(curWin.id).catch((err) => {
          console.error('closing window failed:', err);
        });
      });
      actionsSection.appendChild(closeWinBtn);
    }

    const lockBtn = document.createElement('button');
    lockBtn.type = 'button';
    lockBtn.className = 'qe-btn qe-btn-danger';
    lockBtn.dataset.testid = 'lock-now-btn';
    lockBtn.textContent = 'Lock QuickEdit';
    lockBtn.addEventListener('click', () => void this.handleLock());

    actionsSection.append(exportBtn, lockBtn);
    modal.appendChild(actionsSection);

    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);
    this.modalEl = backdrop;
  }

  private openQrPairingModal(onSyncCode: (code: string) => void | Promise<void>): void {
    this.closeModal();

    const backdrop = document.createElement('div');
    backdrop.className = 'qe-modal-backdrop';
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) this.closeModal();
    });

    const modal = document.createElement('div');
    modal.className = 'qe-modal';
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-label', 'Scan Sync QR Code');
    modal.dataset.testid = 'qr-modal';

    const header = document.createElement('div');
    header.className = 'qe-modal-header';
    const title = document.createElement('h2');
    title.className = 'qe-modal-title';
    title.textContent = 'Scan Sync QR Code';
    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'qe-icon-btn';
    closeBtn.setAttribute('aria-label', 'Close');
    closeBtn.appendChild(makeIcon('close', 14, 1.6));
    closeBtn.addEventListener('click', () => this.closeModal());
    header.append(title, closeBtn);

    const hint = document.createElement('p');
    hint.className = 'qe-gate-subtitle';
    hint.style.textAlign = 'left';
    hint.textContent =
      'On your Mac, open QuickEdit → Show Sync QR Code… and point your camera here.';

    const viewport = document.createElement('div');
    viewport.className = 'qe-qr-viewport';
    const video = document.createElement('video');
    video.className = 'qe-qr-video';
    video.muted = true;
    const reticle = document.createElement('div');
    reticle.className = 'qe-qr-reticle';
    viewport.append(video, reticle);

    const errBox = document.createElement('div');
    errBox.className = 'qe-error';
    errBox.style.display = 'none';

    const pasteSection = document.createElement('div');
    pasteSection.className = 'qe-modal-section';
    const pasteLabel = document.createElement('div');
    pasteLabel.className = 'qe-modal-section-label';
    pasteLabel.textContent = 'Or paste sync code';

    const input = document.createElement('input');
    input.type = 'password';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.className = 'qe-input';
    input.placeholder = 'qesync1.…';
    input.dataset.testid = 'sync-code-input';

    const submitBtn = document.createElement('button');
    submitBtn.type = 'button';
    submitBtn.className = 'qe-btn';
    submitBtn.dataset.testid = 'sync-code-submit-btn';
    submitBtn.textContent = 'Use Sync Code';
    submitBtn.addEventListener('click', () => {
      const candidate = input.value.trim();
      if (!this.validateSyncCode(candidate)) {
        errBox.textContent = 'That does not look like a valid QuickEdit sync code.';
        errBox.style.display = 'block';
        return;
      }
      this.closeModal();
      void onSyncCode(candidate);
    });

    pasteSection.append(pasteLabel, input, submitBtn);
    modal.append(header, hint, viewport, errBox, pasteSection);
    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);
    this.modalEl = backdrop;

    void startQrScanner({
      video,
      validate: this.validateSyncCode,
      onDetected: (code) => {
        this.closeModal();
        void onSyncCode(code);
      },
      onError: (msg) => {
        viewport.style.display = 'none';
        errBox.textContent = msg;
        errBox.style.display = 'block';
      },
    }).then((handle) => {
      if (this.modalEl === backdrop) {
        this.activeScanner = handle;
      } else {
        handle.stop();
      }
    });
  }
}
