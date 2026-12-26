import type { QuickEditBackend, SyncStepReport } from '../types';

export interface SyncSchedulerCallbacks {
  onReport: (report: SyncStepReport) => void;
  onError?: (err: unknown) => void;
}

/**
 * Serializes `sync_step()` calls so at most one S3 poll/upload runs at a time,
 * debounces local-edit uploads, and reacts immediately to foreground / online transitions.
 */
export class SyncScheduler {
  private running = false;
  private inFlight = false;
  private queued = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private readonly onVisibilityChange: () => void;
  private readonly onOnline: () => void;
  private readonly onOffline: () => void;

  constructor(
    private readonly backend: QuickEditBackend,
    private readonly callbacks: SyncSchedulerCallbacks,
  ) {
    this.onVisibilityChange = () => {
      if (!this.running) return;
      const active = typeof document === 'undefined' ? true : !document.hidden;
      this.backend.set_active(active);
      if (active) {
        this.triggerNow();
      }
    };
    this.onOnline = () => {
      if (!this.running) return;
      this.triggerNow();
    };
    this.onOffline = () => {
      if (!this.running) return;
      this.triggerNow();
    };
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const active = typeof document === 'undefined' ? true : !document.hidden;
    this.backend.set_active(active);
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.onVisibilityChange);
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('online', this.onOnline);
      window.addEventListener('offline', this.onOffline);
    }
    this.triggerNow();
  }

  stop(): void {
    this.running = false;
    this.queued = false;
    this.clearTimer();
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.onVisibilityChange);
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('online', this.onOnline);
      window.removeEventListener('offline', this.onOffline);
    }
  }

  /** Requests an upload/poll soon (e.g. after debounced local edits). */
  triggerSoon(delayMs = 450): void {
    if (!this.running) return;
    if (this.inFlight) {
      this.queued = true;
      return;
    }
    this.clearTimer();
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.runOnce();
    }, delayMs);
  }

  /** Triggers an immediate sync step (coalesced if one is already running). */
  triggerNow(): void {
    if (!this.running) return;
    if (this.inFlight) {
      this.queued = true;
      return;
    }
    this.clearTimer();
    void this.runOnce();
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private async runOnce(): Promise<void> {
    if (!this.running || this.inFlight) return;
    if (!this.backend.is_unlocked()) return;

    this.inFlight = true;
    this.queued = false;
    let nextDelay = 5_000;
    try {
      const report = await this.backend.sync_step();
      if (!this.running) return;
      nextDelay = Math.max(250, report.next_poll_ms);
      this.callbacks.onReport(report);
    } catch (err) {
      if (this.running) {
        this.callbacks.onError?.(err);
      }
    } finally {
      this.inFlight = false;
    }

    if (!this.running) return;
    if (this.queued) {
      this.queued = false;
      void this.runOnce();
    } else {
      this.clearTimer();
      this.timer = setTimeout(() => {
        this.timer = null;
        void this.runOnce();
      }, nextDelay);
    }
  }
}
