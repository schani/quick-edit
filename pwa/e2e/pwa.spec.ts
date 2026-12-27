import { expect, test, type BrowserContext, type Page } from '@playwright/test';

import { startMockS3Server, type MockS3Server } from './mock-s3';

/**
 * Injects a deterministic WebAuthn PRF provider before app boot so Playwright tests
 * exercise the real WASM vault encryption, IndexedDB persistence, lock/unlock, and
 * wrong-key rejection in both Chromium and WebKit.
 */
async function injectPrf(context: BrowserContext, fillByte = 0x42): Promise<void> {
  await context.addInitScript((byte: number) => {
    const state = { enrolled: false, keyByte: byte };
    (window as unknown as Record<string, unknown>).__SET_PRF_KEY_BYTE__ = (b: number) => {
      state.keyByte = b;
    };
    (window as unknown as Record<string, unknown>).__QUICK_EDIT_PRF__ = {
      isSupported: () => true,
      hasPasskey: async () => state.enrolled,
      enrollAndDeriveKey: async () => {
        state.enrolled = true;
        return new Uint8Array(32).fill(state.keyByte);
      },
      deriveKey: async () => new Uint8Array(32).fill(state.keyByte),
      clearPasskey: async () => {
        state.enrolled = false;
      },
    };
  }, fillByte);
}

async function readEditorText(page: Page): Promise<string> {
  return page.locator('.cm-content').evaluate((el) => {
    const lines = Array.from(el.querySelectorAll('.cm-line')).map((l) => l.textContent ?? '');
    return lines.join('\n');
  });
}

test.describe('QuickEdit iPad PWA (4 - Frame + real WASM + IndexedDB)', () => {
  let s3: MockS3Server;

  test.beforeEach(async () => {
    s3 = await startMockS3Server();
  });

  test.afterEach(async () => {
    await s3.close();
  });

  test('onboards with Face ID, persists encrypted notes across reload, rejects wrong key, and matches 4-Frame metrics', async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1194, height: 834 } });
    await injectPrf(context, 0x3a);
    const page = await context.newPage();

    const t0 = Date.now();
    await page.goto('/index.html');
    await expect(page.locator('[data-screen="onboarding"]')).toBeVisible();
    const bootMs = Date.now() - t0;
    expect(bootMs).toBeLessThan(5000);

    // Start local-only with Face ID.
    await page.getByTestId('start-local-btn').click();
    await expect(page.locator('[data-screen="workspace"]')).toBeVisible();

    // Verify 4-Frame exact landscape geometry (136px rail, 44px tab bar, sidebar toggle hidden,
    // and top window tile sits flush with the top tab bar for the L-shaped Frame merge).
    const railWidth = await page.locator('.qe-rail').evaluate((el) => el.getBoundingClientRect().width);
    const tabBarRect = await page.locator('.qe-tab-bar').evaluate((el) => el.getBoundingClientRect());
    const firstTileRect = await page
      .locator('.qe-window-tile')
      .first()
      .evaluate((el) => el.getBoundingClientRect());
    expect(Math.round(railWidth)).toBe(136);
    expect(Math.round(tabBarRect.height)).toBe(44);
    expect(Math.round(firstTileRect.top)).toBe(Math.round(tabBarRect.top));
    await expect(page.getByTestId('toggle-rail-btn')).toBeHidden();

    // Type Markdown with emoji & verify live title + word count + saved transition.
    await page.locator('.cm-content').click();
    await page.keyboard.type('# Green threads 🚀\n\nFor **Thursday** meetup');

    await expect(page.locator('.qe-note-tab.is-active .qe-note-tab-title')).toHaveText(
      'Green threads 🚀',
    );
    await expect(page.locator('.qe-window-tile.is-active .qe-window-tile-title')).toHaveText(
      'Green threads 🚀',
    );
    await expect(page.getByTestId('word-status')).toContainText('saved');

    // Add a second tab and a second window.
    await page.getByTestId('new-tab-btn').click();
    await page.locator('.cm-content').click();
    await page.keyboard.type('# Demo script\nRun benchmark');
    await expect(page.getByTestId('word-status')).toContainText('saved');
    await expect(page.locator('.qe-window-tile.is-active .qe-window-tile-count')).toHaveText(
      '2 tabs',
    );

    await page.getByTestId('new-window-btn').click();
    await page.locator('.cm-content').click();
    await page.keyboard.type('# Lisbon in March\nFour nights');
    await expect(page.getByTestId('word-status')).toContainText('saved');
    await expect(page.locator('.qe-window-tile')).toHaveCount(2);

    // Reload page completely -> must land on lock screen with zero plaintext in DOM!
    await page.reload();
    await expect(page.locator('[data-screen="lock"]')).toBeVisible();
    await expect(page.locator('body')).not.toContainText('Green threads');
    await expect(page.locator('body')).not.toContainText('Lisbon in March');

    // Wrong PRF key must fail to unlock.
    await page.evaluate(() => {
      (window as unknown as { __SET_PRF_KEY_BYTE__: (b: number) => void }).__SET_PRF_KEY_BYTE__(0x99);
    });
    await page.getByTestId('unlock-faceid-btn').click();
    await expect(page.locator('[role="alert"]')).toBeVisible();
    await expect(page.locator('[data-screen="lock"]')).toBeVisible();

    // Right PRF key restores both windows and encrypted notes cleanly from IndexedDB!
    await page.evaluate(() => {
      (window as unknown as { __SET_PRF_KEY_BYTE__: (b: number) => void }).__SET_PRF_KEY_BYTE__(0x3a);
    });
    await page.getByTestId('unlock-faceid-btn').click();
    await expect(page.locator('[data-screen="workspace"]')).toBeVisible();
    await expect(page.locator('.qe-window-tile')).toHaveCount(2);
    await expect(page.locator('.cm-content')).toContainText('Lisbon in March');

    // Switch back to first window and verify its two tabs survived reload.
    await page.locator('.qe-window-tile', { hasText: 'Demo script' }).click();
    await expect(page.locator('.qe-note-tab')).toHaveCount(2);
    await expect(page.locator('.cm-content')).toContainText('Run benchmark');

    // Narrow Split View (< 700px) collapses the rail to 44px and toggles cleanly.
    await page.setViewportSize({ width: 520, height: 834 });
    await expect
      .poll(async () =>
        Math.round(await page.locator('.qe-rail').evaluate((el) => el.getBoundingClientRect().width)),
      )
      .toBe(44);
    await page.getByTestId('toggle-rail-btn').click();
    await expect
      .poll(async () =>
        Math.round(await page.locator('.qe-rail').evaluate((el) => el.getBoundingClientRect().width)),
      )
      .toBe(136);

    await context.close();
  });

  test('syncs concurrently across two isolated browsers over real CORS S3 and heals offline faults', async ({
    browser,
  }) => {
    const syncCode = s3.makeSyncCode('shared/');

    const ctxA = await browser.newContext({ viewport: { width: 1194, height: 834 } });
    const ctxB = await browser.newContext({ viewport: { width: 1194, height: 834 } });
    await injectPrf(ctxA, 0x11);
    await injectPrf(ctxB, 0x22);

    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();

    // Pair Device A via QR/paste onboarding flow.
    await pageA.goto('/index.html');
    await pageA.getByTestId('scan-qr-btn').click();
    await pageA.getByTestId('sync-code-input').fill(syncCode);
    await pageA.getByTestId('sync-code-submit-btn').click();
    await pageA.getByTestId('finish-faceid-setup-btn').click();
    await expect(pageA.locator('[data-screen="workspace"]')).toBeVisible();

    await pageA.locator('.cm-content').click();
    await pageA.keyboard.type('# Synced Note 🌍\nLine from A');
    await expect(pageA.getByTestId('word-status')).toContainText('saved');
    await expect.poll(() => s3.objectKeys().some((k) => k.endsWith('/head'))).toBe(true);
    await expect(pageA.getByTestId('sync-status-btn')).toContainText('Up to Date');

    // Pair Device B with the same sync code -> should replace its empty placeholder and
    // automatically display A's synced window & note!
    await pageB.goto('/index.html');
    await pageB.getByTestId('scan-qr-btn').click();
    await pageB.getByTestId('sync-code-input').fill(syncCode);
    await pageB.getByTestId('sync-code-submit-btn').click();
    await pageB.getByTestId('finish-faceid-setup-btn').click();
    await expect(pageB.locator('[data-screen="workspace"]')).toBeVisible();
    await expect(pageB.locator('.cm-content')).toContainText('Line from A');
    await expect(pageB.locator('.qe-window-tile')).toHaveCount(1);

    // Inject S3 outage (503) while both A and B edit concurrently!
    s3.setFault({ status: 503 });

    await pageA.locator('.cm-content').click();
    await pageA.keyboard.press('End');
    await pageA.keyboard.type('\nEdit A while offline 🚀');

    await pageB.locator('.cm-content').click();
    await pageB.keyboard.press('Home');
    await pageB.keyboard.type('Edit B while offline ✨\n');

    await expect(pageA.getByTestId('sync-status-btn')).toContainText('Offline');
    await expect(pageB.getByTestId('sync-status-btn')).toContainText('Offline');

    // Heal S3 -> both devices recover to Up to Date and converge to identical merged text!
    s3.setFault(null);
    await expect(pageA.getByTestId('sync-status-btn')).toContainText('Up to Date');
    await expect(pageB.getByTestId('sync-status-btn')).toContainText('Up to Date');

    await expect
      .poll(async () => {
        const a = await readEditorText(pageA);
        const b = await readEditorText(pageB);
        return {
          equal: a === b,
          hasA: a.includes('Edit A while offline 🚀'),
          hasB: a.includes('Edit B while offline ✨'),
          a,
          b,
        };
      })
      .toMatchObject({ equal: true, hasA: true, hasB: true });

    // Measure rapid typing burst responsiveness (50 characters in WASM + CodeMirror).
    const burstStart = Date.now();
    await pageA.locator('.cm-content').click();
    await pageA.keyboard.type(' fast-typing-benchmark-0123456789-abcdefghij');
    const burstMs = Date.now() - burstStart;
    expect(burstMs).toBeLessThan(2500);

    await ctxA.close();
    await ctxB.close();
  });

  test('closes an empty Untitled window cleanly and types without aliasing errors while slow S3 sync is in flight', async ({
    browser,
  }) => {
    const syncCode = s3.makeSyncCode('close-win/');
    const ctx = await browser.newContext({ viewport: { width: 1194, height: 834 } });
    await injectPrf(ctx, 0x55);
    const page = await ctx.newPage();

    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/index.html');
    // Real non-pseudo-element top cap exists for iPadOS 26 standalone blur suppression.
    await expect(page.locator('.qe-pwa-top-cap')).toHaveCount(1);

    await page.getByTestId('scan-qr-btn').click();
    await page.getByTestId('sync-code-input').fill(syncCode);
    await page.getByTestId('sync-code-submit-btn').click();
    await page.getByTestId('finish-faceid-setup-btn').click();
    await expect(page.locator('[data-screen="workspace"]')).toBeVisible();

    await page.locator('.cm-content').click();
    await page.keyboard.type('# Main Note\nBody text');
    await expect(page.getByTestId('sync-status-btn')).toContainText('Up to Date');

    // Create an extra empty "Untitled" window and let it sync.
    await page.getByTestId('new-window-btn').click();
    await expect(page.locator('.qe-window-tile')).toHaveCount(2);
    await expect(page.locator('.qe-window-tile.is-active .qe-window-tile-title')).toHaveText(
      'Untitled',
    );
    await expect(page.getByTestId('sync-status-btn')).toContainText('Up to Date');

    // Simulate real VPN / Cloudflare R2 latency so sync_step() stays in flight across UI actions.
    s3.setDelayMs(350);

    // Trigger Sync Now, then immediately close the Untitled window while sync_step() is in flight!
    await page.getByTestId('sync-status-btn').click();
    await page.getByRole('button', { name: 'Sync Now' }).click();
    await page.getByTestId('sync-status-btn').click();
    await expect(page.getByTestId('close-current-window-btn')).toHaveText(
      'Close “Untitled” Window',
    );
    await page.getByTestId('close-current-window-btn').click();

    // Untitled window must disappear immediately with zero WASM aliasing errors.
    await expect(page.locator('.qe-window-tile')).toHaveCount(1);
    await expect(page.locator('.qe-window-tile.is-active .qe-window-tile-title')).toHaveText(
      'Main Note',
    );

    // Also type concurrently while slow sync is active.
    await page.locator('.cm-content').click();
    await page.keyboard.press('End');
    await page.keyboard.type('\nTyped during slow sync');

    s3.setDelayMs(0);
    await expect(page.getByTestId('word-status')).toContainText('saved');
    await expect(page.getByTestId('sync-status-btn')).toContainText('Up to Date');

    // Reload and unlock -> Untitled window must stay gone!
    await page.reload();
    await page.getByTestId('unlock-faceid-btn').click();
    await expect(page.locator('[data-screen="workspace"]')).toBeVisible();
    await expect(page.locator('.qe-window-tile')).toHaveCount(1);
    await expect(page.locator('.cm-content')).toContainText('Typed during slow sync');

    expect(pageErrors).toEqual([]);
    await ctx.close();
  });
});
