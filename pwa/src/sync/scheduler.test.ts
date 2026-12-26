import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SyncScheduler } from './scheduler';
import type { QuickEditBackend, SyncStepReport } from '../types';

function makeStubBackend(syncImpl: () => Promise<SyncStepReport>): QuickEditBackend {
  return {
    has_vault: async () => true,
    is_unlocked: () => true,
    setup_vault: async () => {},
    unlock: async () => {},
    lock: async () => {},
    join_sync: async () => {},
    set_active: vi.fn(),
    workspace_snapshot: () => ({
      active_window_id: null,
      windows: [],
      sync_configured: true,
      sync_status: 'UpToDate',
    }),
    open_tab: async () => {
      throw new Error('unused');
    },
    apply_edits: () => {
      throw new Error('unused');
    },
    flush_dirty: async () => {},
    sync_step: vi.fn(syncImpl),
    new_window: () => '1',
    select_window: () => {},
    close_window: async () => {},
    new_tab: () => '1',
    select_tab: () => {},
    close_tab: async () => {},
    reorder_tab: () => {},
    move_tab_to_window: () => '1',
    record_view: () => {},
  };
}

describe('SyncScheduler', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('serializes overlapping triggers and runs exactly one trailing pass', async () => {
    let activeCalls = 0;
    let maxConcurrent = 0;
    let resolveFirst!: (r: SyncStepReport) => void;
    let callCount = 0;

    const backend = makeStubBackend(async () => {
      callCount++;
      activeCalls++;
      maxConcurrent = Math.max(maxConcurrent, activeCalls);
      if (callCount === 1) {
        const res = await new Promise<SyncStepReport>((r) => {
          resolveFirst = r;
        });
        activeCalls--;
        return res;
      }
      activeCalls--;
      return {
        status: 'UpToDate',
        structure_changed: false,
        remote_edits: [],
        next_poll_ms: 2000,
      };
    });

    const reports: SyncStepReport[] = [];
    const scheduler = new SyncScheduler(backend, {
      onReport: (r) => reports.push(r),
    });

    scheduler.start();
    // Fire multiple triggers while the first sync_step is still in flight.
    scheduler.triggerNow();
    scheduler.triggerSoon(100);
    scheduler.triggerNow();
    expect(callCount).toBe(1);

    resolveFirst({
      status: 'UpToDate',
      structure_changed: false,
      remote_edits: [],
      next_poll_ms: 2000,
    });
    await vi.advanceTimersByTimeAsync(0);

    expect(maxConcurrent).toBe(1);
    expect(callCount).toBe(2);
    expect(reports).toHaveLength(2);

    // Next scheduled poll fires after 2000ms.
    await vi.advanceTimersByTimeAsync(2000);
    expect(callCount).toBe(3);

    scheduler.stop();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(callCount).toBe(3);
  });

  it('triggers immediate sync when browser comes back online', async () => {
    let calls = 0;
    const backend = makeStubBackend(async () => {
      calls++;
      return {
        status: 'UpToDate',
        structure_changed: false,
        remote_edits: [],
        next_poll_ms: 30_000,
      };
    });

    const scheduler = new SyncScheduler(backend, { onReport: () => {} });
    scheduler.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(1);

    window.dispatchEvent(new Event('online'));
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(2);

    scheduler.stop();
  });
});
