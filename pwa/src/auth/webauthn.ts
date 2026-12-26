/**
 * iOS 18+ WebAuthn Passkey PRF key derivation.
 *
 * Only the non-secret `{ credentialId, salt }` metadata is stored in IndexedDB.
 * The 32-byte wrapping key is never persisted — it is re-derived on each unlock
 * via Face ID / Touch ID through the platform authenticator's PRF extension.
 */

export interface PasskeyMeta {
  credentialId: Uint8Array;
  salt: Uint8Array;
}

export interface PrfProvider {
  isSupported(): boolean;
  hasPasskey(): Promise<boolean>;
  /**
   * Creates a new platform passkey (if none exists yet) and attempts to derive the 32-byte
   * PRF wrapping key. On Safari, if the user gesture expires between `create()` and `get()`,
   * throws `GestureRequiredError` after persisting the passkey so the UI can prompt a second tap.
   */
  enrollAndDeriveKey(): Promise<Uint8Array>;
  /** Derives the 32-byte PRF wrapping key from the enrolled passkey via Face ID / Touch ID. */
  deriveKey(): Promise<Uint8Array>;
  /** Clears enrolled passkey metadata (only when resetting local storage). */
  clearPasskey(): Promise<void>;
}

export class GestureRequiredError extends Error {
  constructor() {
    super('Tap once more to confirm Face ID and finish unlocking.');
    this.name = 'GestureRequiredError';
  }
}

const AUTH_DB_NAME = 'quick-edit-auth-v1';
const AUTH_STORE = 'passkey';
const AUTH_KEY = 'primary';

function openAuthDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(AUTH_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(AUTH_STORE)) {
        db.createObjectStore(AUTH_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open auth IndexedDB'));
  });
}

async function readPasskeyMeta(): Promise<PasskeyMeta | null> {
  const db = await openAuthDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(AUTH_STORE, 'readonly');
    const req = tx.objectStore(AUTH_STORE).get(AUTH_KEY);
    req.onsuccess = () => {
      db.close();
      const val = req.result as { credentialId?: ArrayBuffer | Uint8Array; salt?: ArrayBuffer | Uint8Array } | undefined;
      if (!val?.credentialId || !val?.salt) {
        resolve(null);
        return;
      }
      resolve({
        credentialId: val.credentialId instanceof Uint8Array ? val.credentialId : new Uint8Array(val.credentialId),
        salt: val.salt instanceof Uint8Array ? val.salt : new Uint8Array(val.salt),
      });
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error('Failed to read passkey metadata'));
    };
  });
}

async function writePasskeyMeta(meta: PasskeyMeta): Promise<void> {
  const db = await openAuthDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(AUTH_STORE, 'readwrite');
    const req = tx.objectStore(AUTH_STORE).put(
      { credentialId: meta.credentialId, salt: meta.salt },
      AUTH_KEY,
    );
    req.onsuccess = () => {
      db.close();
      resolve();
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error('Failed to save passkey metadata'));
    };
  });
}

async function deletePasskeyMeta(): Promise<void> {
  const db = await openAuthDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(AUTH_STORE, 'readwrite');
    const req = tx.objectStore(AUTH_STORE).delete(AUTH_KEY);
    req.onsuccess = () => {
      db.close();
      resolve();
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error('Failed to delete passkey metadata'));
    };
  });
}

interface PrfExtensionOutputs {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer;
    };
  };
}

function extractPrfBytes(cred: PublicKeyCredential): Uint8Array | null {
  const ext = cred.getClientExtensionResults() as PrfExtensionOutputs;
  const first = ext?.prf?.results?.first;
  if (!first || first.byteLength !== 32) {
    return null;
  }
  return new Uint8Array(first.slice(0));
}

function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export class WebAuthnPrfProvider implements PrfProvider {
  isSupported(): boolean {
    return (
      typeof window !== 'undefined' &&
      window.isSecureContext &&
      typeof navigator !== 'undefined' &&
      typeof navigator.credentials?.create === 'function' &&
      typeof navigator.credentials?.get === 'function' &&
      typeof PublicKeyCredential !== 'undefined'
    );
  }

  async hasPasskey(): Promise<boolean> {
    return (await readPasskeyMeta()) !== null;
  }

  async clearPasskey(): Promise<void> {
    await deletePasskeyMeta();
  }

  async enrollAndDeriveKey(): Promise<Uint8Array> {
    if (!this.isSupported()) {
      throw new Error('Face ID Passkey (WebAuthn PRF) requires HTTPS on iOS 18+.');
    }

    const existing = await readPasskeyMeta();
    if (existing) {
      return this.deriveFromMeta(existing);
    }

    const salt = randomBytes(32);
    const challenge = randomBytes(32);
    const userId = randomBytes(16);

    const created = (await navigator.credentials.create({
      publicKey: {
        challenge: toArrayBuffer(challenge),
        rp: {
          name: 'QuickEdit',
        },
        user: {
          id: toArrayBuffer(userId),
          name: 'quickedit-vault',
          displayName: 'QuickEdit',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 }, // ES256
          { type: 'public-key', alg: -257 }, // RS256
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
        },
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: toArrayBuffer(salt) },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!created) {
      throw new Error('Passkey creation was cancelled.');
    }

    const meta: PasskeyMeta = {
      credentialId: new Uint8Array(created.rawId.slice(0)),
      salt,
    };
    await writePasskeyMeta(meta);

    // Some browsers evaluate PRF during `create()`; Safari 18+ evaluates it during `get()`.
    const immediate = extractPrfBytes(created);
    if (immediate) {
      return immediate;
    }

    try {
      return await this.deriveFromMeta(meta);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'NotAllowedError') {
        throw new GestureRequiredError();
      }
      throw err;
    }
  }

  async deriveKey(): Promise<Uint8Array> {
    if (!this.isSupported()) {
      throw new Error('Face ID Passkey (WebAuthn PRF) requires HTTPS on iOS 18+.');
    }
    const meta = await readPasskeyMeta();
    if (!meta) {
      throw new Error('No QuickEdit passkey is enrolled on this device.');
    }
    return this.deriveFromMeta(meta);
  }

  private async deriveFromMeta(meta: PasskeyMeta): Promise<Uint8Array> {
    const challenge = randomBytes(32);
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(challenge),
        allowCredentials: [
          {
            id: toArrayBuffer(meta.credentialId),
            type: 'public-key',
          },
        ],
        userVerification: 'required',
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: toArrayBuffer(meta.salt) },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!assertion) {
      throw new Error('Face ID verification was cancelled.');
    }

    const key = extractPrfBytes(assertion);
    if (!key) {
      throw new Error(
        'This authenticator did not return a PRF key. Ensure iCloud Keychain passkeys are enabled on iOS 18+.',
      );
    }
    return key;
  }
}

declare global {
  interface Window {
    __QUICK_EDIT_PRF__?: PrfProvider;
  }
}

export function getDefaultPrfProvider(): PrfProvider {
  if (typeof window !== 'undefined' && window.__QUICK_EDIT_PRF__) {
    return window.__QUICK_EDIT_PRF__;
  }
  return new WebAuthnPrfProvider();
}
