import './styles/tokens.css';
import './styles/app.css';

import { QuickEditApp } from './app';
import { getDefaultPrfProvider } from './auth/webauthn';
import type { QuickEditBackend } from './types';
import initWasm, { WasmApp } from './wasm-pkg/quick_edit_wasm';

async function acquireInstanceLock(): Promise<boolean> {
  if (!navigator.locks?.request) return true;
  return new Promise((resolve) => {
    void navigator.locks.request(
      'quick-edit-instance-lock',
      { ifAvailable: true },
      (lock) => {
        if (!lock) {
          resolve(false);
          return;
        }
        resolve(true);
        // Hold the lock for the lifetime of the page.
        return new Promise<void>(() => {});
      },
    );
  });
}

function registerServiceWorker(): void {
  if ('serviceWorker' in navigator && import.meta.env.PROD) {
    window.addEventListener('load', () => {
      void navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => undefined);
    });
  }
}

async function boot(): Promise<void> {
  registerServiceWorker();

  const root = document.getElementById('app');
  if (!root) return;

  const acquired = await acquireInstanceLock();
  if (!acquired) {
    root.innerHTML = `
      <main class="qe-gate">
        <div class="qe-gate-card">
          <img class="qe-gate-icon" src="./icons/icon.svg" alt="QuickEdit" />
          <h1 class="qe-gate-title">QuickEdit is open in another tab</h1>
          <p class="qe-gate-subtitle">Close the other tab so local encrypted storage stays consistent.</p>
        </div>
      </main>
    `;
    return;
  }

  await initWasm();
  const wasmApp = await WasmApp.open();

  const app = new QuickEditApp({
    root,
    backend: wasmApp as unknown as QuickEditBackend,
    prf: getDefaultPrfProvider(),
    validateSyncCode: (code) => {
      try {
        WasmApp.validate_sync_code(code);
        return true;
      } catch {
        return false;
      }
    },
  });

  await app.mount();
}

void boot().catch((err) => {
  console.error('QuickEdit boot failed:', err);
  const root = document.getElementById('app');
  if (root) {
    root.textContent = `QuickEdit failed to start: ${err instanceof Error ? err.message : String(err)}`;
  }
});
